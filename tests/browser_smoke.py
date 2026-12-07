"""Optional Playwright test against the Waitress command using sample SQLite data."""

import argparse
import csv
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright
from werkzeug.security import generate_password_hash

from lan_monitor.config import Config
from lan_monitor.mdns import Profile
from lan_monitor.reported_names import ReportedName
from lan_monitor.scanner import Observation
from lan_monitor.store import Store, timestamp

from .test_monitor import A, B, C, observed
from .test_web import PASSWORD

REPORTED_NAME = "家族の１台目のiPad"
LONG_NOTES = "省略を検証するための長い備考です。" * 10
TOTAL_DEVICES = 33


def prepare_fixture(directory, port):
    path = directory / "config.local.toml"
    path.write_text(
        f"""[monitor]
network = "127.0.0.0/24"
[web]
host = "127.0.0.1"
port = {port}
auth_file = "auth.json"
[storage]
database = "monitor.sqlite3"
""",
        encoding="utf-8",
    )
    (directory / "auth.json").write_text(json.dumps({
        "secret_key": secrets.token_urlsafe(48),
        "password_hash": generate_password_hash(PASSWORD),
    }), encoding="utf-8")
    store = Store(Config.load(path).database)
    store.initialize()
    now = timestamp()
    store.begin_monitor(now - 15, True)
    store.claim_scan(now - 15, 300)
    extra = {
        f"02:00:00:00:00:{number:02x}": Observation({f"192.168.3.{number + 30}"}, "Example Devices")
        for number in range(1, TOTAL_DEVICES - 2)
    }
    store.complete_scan(observed(A, B, C) | extra, now - 15, True)
    for index, mac in enumerate(extra, start=1):
        store.save_device(mac, f"検証機器 {index:02d}", "", "", "")
        store.approval(mac, True, now - 14)
    store.save_device(A, "スマートフォン", "リビング", "個人用", LONG_NOTES)
    store.save_device(B, "無線アクセスポイント", "廊下", "Wi-Fi", "")
    store.save_device(C, "ネットワークプリンター", "書斎", "印刷", "モックデータ")
    store.approval(B, True, now - 14)
    for delta in (11, 9, 7):
        store.complete_scan(extra | {
            A: Observation({"192.168.3.10", "192.168.3.11"}, "Example Devices"),
            B: observed(B)[B],
        }, now - delta, True)
    store.save_mdns_profiles({
        A: Profile(
            {"192.168.3.10": ("ipad.local",)}, ("ipad.local",), ("_companion-link._tcp",),
            "iPad", "Apple", "不明", "タブレット", "中", ("ホスト名からAppleを推定",),
            ReportedName(REPORTED_NAME, "サービスインスタンス名（_airplay._tcp）", 2),
        )
    }, now - 7)
    notice = store.due_notification(now)
    store.finish_notification(notice, now - 6)
    return path


def wait_for_server(process, base_url):
    deadline = time.monotonic() + 10
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with urlopen(f"{base_url}/login", timeout=1) as response:
                if response.status == 200:
                    return
        except (TimeoutError, URLError):
            time.sleep(0.15)
    raise RuntimeError("Waitress が起動しませんでした")


def grid_point(locator):
    locator.scroll_into_view_if_needed()
    point = locator.evaluate("""target => {
        const region = target.closest(".device-table-scroll");
        const header = region.querySelector("thead tr");
        const cell = target.closest("th, td");
        const viewport = region.getBoundingClientRect();
        const left = cell.cellIndex >= 3 ? header.cells[2].getBoundingClientRect().right : viewport.left;
        const top = cell.matches("th") ? viewport.top : header.getBoundingClientRect().bottom;
        let rect = target.getBoundingClientRect();
        if (cell.cellIndex >= 3) region.scrollLeft += rect.left - left - 4;
        if (cell.matches("td") && rect.top < top) region.scrollTop += rect.top - top - 4;
        rect = target.getBoundingClientRect();
        const x = (Math.max(rect.left, left) + Math.min(rect.right, viewport.left + region.clientWidth)) / 2;
        const y = (Math.max(rect.top, top, 0) + Math.min(rect.bottom, viewport.bottom, window.innerHeight)) / 2;
        return {x, y, hit: target.contains(document.elementFromPoint(x, y))};
    }""")
    assert point["hit"], point
    return point["x"], point["y"]


def click_grid(page, locator, profile):
    point = grid_point(locator)
    if profile.startswith(("phone", "tablet")):
        page.touchscreen.tap(*point)
    else:
        page.mouse.click(*point)


def check_frozen_columns(page, table):
    approval = page.locator('th[data-column-heading="approval"]')
    initial_width = approval.evaluate("(cell) => cell.getBoundingClientRect().width")
    page.get_by_role("button", name="承認状態の列幅変更").press("ArrowRight")
    assert approval.evaluate("(cell) => cell.getBoundingClientRect().width") > initial_width
    table.evaluate("(region) => { region.scrollLeft = 900; }")
    geometry = table.evaluate("""region => {
        const coordinates = elements => [...elements].slice(0, 3).map(cell => {
            const rect = cell.getBoundingClientRect();
            return [rect.left, rect.right];
        });
        return {
            start: region.getBoundingClientRect().left + region.clientLeft,
            end: region.getBoundingClientRect().left + region.clientLeft + region.clientWidth,
            headers: coordinates(region.querySelectorAll("thead th")),
            cells: coordinates(region.querySelector("tbody tr.device").cells)
        };
    }""")
    for group in (geometry["headers"], geometry["cells"]):
        assert abs(group[0][0] - geometry["start"]) < 2, geometry
        for first, second in zip(group, group[1:]):
            assert abs(first[1] - second[0]) < 2, geometry
        assert geometry["end"] - group[2][1] >= 72, geometry
    assert geometry["headers"] == geometry["cells"], geometry


def check_preferences(page, profile):
    click_grid(page, page.get_by_role("link", name="機器申告名称", exact=True), profile)
    heading = page.locator('th[data-column-heading="reported_name"]')
    expect(heading).to_have_attribute("aria-sort", "ascending")
    page.get_by_text("列フィルター", exact=True).click()
    page.get_by_label("機器申告名称のフィルター").fill("１台目")
    page.get_by_role("button", name="列フィルターを適用").click()
    expect(page.locator(".device")).to_have_count(1)
    page.goto("/")
    page.wait_for_function('new URL(location.href).searchParams.has("filter_reported_name")')
    expect(page.locator(".device")).to_have_count(1)
    expect(heading).to_have_attribute("aria-sort", "ascending")
    expect(page.locator('col[data-column="reported_name"]')).to_have_attribute("width", "244")
    click_grid(page, page.locator(".device").get_by_role("link", name="編集"), profile)
    page.get_by_label("手動登録名称").fill("キャンセルで破棄")
    page.get_by_role("link", name="キャンセル").click()
    expect(page.locator(".device")).to_have_count(1)
    expect(heading).to_have_attribute("aria-sort", "ascending")
    expect(page.get_by_role("heading", name="iPad（スマートフォン）")).to_be_visible()
    click_grid(page, page.locator(".device").get_by_role("link", name="編集"), profile)
    page.get_by_role("button", name="保存", exact=True).click()
    expect(page.get_by_text("機器情報を保存しました。", exact=True)).to_be_visible()
    expect(page.locator(".device")).to_have_count(1)
    expect(heading).to_have_attribute("aria-sort", "ascending")
    page.get_by_role("button", name="列幅を初期化").click()
    expect(page.locator('col[data-column="reported_name"]')).to_have_attribute("width", "232")
    expect(page.locator(".device")).to_have_count(1)
    expect(heading).to_have_attribute("aria-sort", "ascending")
    page.get_by_role("button", name="表示設定を初期化").click()
    expect(page.locator(".device")).to_have_count(TOTAL_DEVICES)
    expect(heading).not_to_have_attribute("aria-sort", "ascending")
    assert page.evaluate('localStorage.getItem("lanDeviceTablePreferences")') is None
    assert page.evaluate('localStorage.getItem("lanDeviceColumnWidths")') is None


def check_refresh(page, table, fixture, profile):
    requests = []
    page.on("request", lambda request: requests.append(request.url) if request.resource_type == "fetch" else None)
    field = page.get_by_label("検索", exact=True)
    field.fill("未適用の編集")
    page.clock.fast_forward(31000)
    assert not requests, f"{profile}: フィルター編集中に更新されました"
    field.fill("")
    field.blur()

    resize = page.get_by_role("button", name="機器申告名称の列幅変更")
    x, y = grid_point(resize)
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + 12, y)
    page.clock.fast_forward(31000)
    assert not requests, f"{profile}: 列幅のドラッグ中に更新されました"
    page.mouse.up()

    summary = fixture.get_by_text("mDNS・Bonjour情報", exact=True)
    click_grid(page, summary, profile)
    expect(fixture.get_by_text("ipad.local", exact=True)).to_be_visible()
    table.evaluate("(region) => { region.scrollTo(955, 85); window.scrollTo(0, 180); }")
    positions = "(region) => [window.scrollX, window.scrollY, region.scrollLeft, region.scrollTop]"
    before = table.evaluate(positions)
    assert all(value > 0 for value in before[1:]), (profile, before)
    table.locator("tbody").evaluate("(body) => { body.dataset.preRefresh = 'yes'; }")
    page.clock.fast_forward(31000)
    expect(table.locator("tbody[data-pre-refresh]")).to_have_count(0)
    assert len(requests) == 1, (profile, requests)
    assert table.evaluate(positions) == before, (profile, before, table.evaluate(positions))
    expect(fixture.locator("details[open]")).to_have_count(1)
    expect(fixture.get_by_text("機器申告名称の取得元", exact=True)).to_be_visible()
    click_grid(page, summary, profile)


def check_edit_information(page, profile):
    title = page.get_by_role("heading", name="機器情報の編集")
    expect(title).to_be_visible()
    edit_grid = page.locator(".acquired-section > .acquired-grid")
    assert edit_grid.evaluate(
        "grid => getComputedStyle(grid).gridTemplateColumns.split(' ').length"
    ) == (1 if profile.startswith("phone") else 2)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    expect(edit_grid.locator("dt")).to_have_count(12)
    expect(edit_grid.get_by_text("Apple", exact=True)).to_be_visible()
    expect(edit_grid.get_by_text(REPORTED_NAME, exact=True)).to_be_visible()
    details = page.locator(".device-edit-panel details")
    expect(details.get_by_text("ipad.local", exact=True)).to_be_hidden()
    details.locator("summary").click()
    expect(details.get_by_text("ipad.local", exact=True)).to_be_visible()
    expect(details.get_by_text("機器申告名称の取得元", exact=True)).to_be_visible()
    expect(details.get_by_text("mDNS情報の最終取得日時（JST）", exact=True)).to_be_visible()

    page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    status = page.locator("[data-copy-status]")
    for label, expected in (("現在のIPアドレス", "192.168.3.10, 192.168.3.11"), ("MACアドレス", A)):
        page.get_by_role("button", name=f"{label}をコピー").click()
        expect(status).to_have_text(f"{label}をコピーしました。")
        assert page.evaluate("navigator.clipboard.readText()") == expected

    # Loopback exposes the modern API even over HTTP. Remove it to exercise
    # the selection-based copy path used at the Raspberry Pi's LAN address.
    page.evaluate("""() => {
        window.readTestClipboard = navigator.clipboard.readText.bind(navigator.clipboard);
        Object.defineProperty(navigator, 'clipboard', {value: undefined, configurable: true});
    }""")
    for label, expected in (("機器申告名称", REPORTED_NAME), ("ホスト名", "ipad.local")):
        page.get_by_role("button", name=f"{label}をコピー").click()
        expect(status).to_have_text(f"{label}をコピーしました。")
        assert page.evaluate("window.readTestClipboard()") == expected

    page.evaluate("document.execCommand = () => false")
    page.get_by_role("button", name="ホスト名をコピー").click()
    expect(status).to_have_text("選択された文字を手動でコピーしてください。")
    assert page.evaluate("window.getSelection().toString()") == "ipad.local"
    details.locator("summary").click()


def check_page(browser, options, base_url, profile, screenshots):
    with browser.new_context(**options, base_url=base_url, accept_downloads=True) as context:
        page = context.new_page()
        page.clock.install()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto("/")
        expect(page.get_by_role("heading", name="管理画面にログイン")).to_be_visible()
        page.get_by_label("パスワード").fill(PASSWORD)
        page.get_by_role("button", name="ログイン", exact=True).click()
        expect(page.get_by_role("heading", name="ダッシュボード")).to_be_visible()
        expect(page.locator(".device")).to_have_count(TOTAL_DEVICES)
        expect(page.locator(".metric.attention strong")).to_have_text("2")
        expect(page.get_by_text("送信成功", exact=True)).to_be_visible()
        no_overflow = "() => document.documentElement.scrollWidth <= window.innerWidth"
        assert page.evaluate(no_overflow), f"{profile}: ページ全体に横スクロールが発生しました"
        expect(page.locator(".device-table th")).to_have_count(17)
        table = page.get_by_role("region", name="機器一覧テーブル")
        assert table.evaluate("(element) => element.scrollWidth > element.clientWidth")
        expect(page.locator(".device").nth(0)).to_have_attribute("data-device-mac", A)
        expect(page.locator(".device").nth(1)).to_have_attribute("data-device-mac", C)
        offline = page.locator(".device.offline.unapproved")
        expect(offline).to_have_count(1)
        assert offline.evaluate("(row) => getComputedStyle(row).color") == "rgb(86, 97, 116)"
        assert offline.locator("td").first.evaluate(
            "(cell) => getComputedStyle(cell).backgroundColor") == "rgb(255, 247, 223)"
        expect(offline.get_by_text("未確認", exact=True)).to_be_visible()
        expect(page.get_by_text(REPORTED_NAME, exact=True)).to_be_visible()
        if screenshots:
            page.screenshot(path=str(screenshots / f"{profile}.png"), full_page=True)

        check_frozen_columns(page, table)
        page.get_by_role("button", name="機器申告名称の列幅変更").press("ArrowRight")
        expect(page.locator('col[data-column="reported_name"]')).to_have_attribute("width", "244")
        check_preferences(page, profile)

        identified = page.locator(f'[data-device-mac="{A}"]')
        expect(identified.get_by_role("heading", name="iPad（スマートフォン）")).to_be_visible()
        expect(identified.get_by_text("タブレット", exact=True)).to_be_visible()
        expect(identified.get_by_text("ipad.local", exact=True)).to_be_hidden()
        notes = identified.locator('td[data-column="notes"]')
        expect(notes).to_have_attribute("title", LONG_NOTES)
        assert notes.locator(".cell-text").evaluate("(text) => text.scrollWidth > text.clientWidth")
        click_grid(page, notes.locator(".cell-text"), profile)
        expect(page.get_by_role("dialog").get_by_text(LONG_NOTES, exact=True)).to_be_visible()
        page.get_by_role("button", name="閉じる", exact=True).click()
        check_refresh(page, table, identified, profile)
        assert page.evaluate(no_overflow)

        click_grid(page, offline.get_by_role("link", name="編集"), profile)
        expect(page.get_by_text("最終検出IPアドレス", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="機器申告名称をコピー")).to_have_count(0)
        page.get_by_role("link", name="キャンセル").click()
        click_grid(page, identified.get_by_role("link", name="編集"), profile)
        check_edit_information(page, profile)
        if screenshots:
            page.screenshot(path=str(screenshots / f"{profile}-edit.png"), full_page=True)
        page.get_by_label("手動登録名称").fill("テスト用タブレット")
        page.clock.fast_forward(31000)
        expect(page.get_by_label("手動登録名称")).to_have_value("テスト用タブレット")
        page.get_by_role("button", name="保存", exact=True).click()
        expect(identified.get_by_role("heading", name="iPad（テスト用タブレット）")).to_be_visible()
        click_grid(page, identified.get_by_role("link", name="編集"), profile)
        page.get_by_label("手動登録名称").fill("スマートフォン")
        page.get_by_role("button", name="保存", exact=True).click()

        dialogs = []

        def dismiss(dialog):
            dialogs.append(dialog.message)
            dialog.dismiss()

        page.once("dialog", dismiss)
        click_grid(page, identified.get_by_role("button", name="承認する", exact=True), profile)
        expect(identified.get_by_text("未確認", exact=True)).to_be_visible()
        card = page.locator(f'[data-device-mac="{B}"]')
        page.once("dialog", dismiss)
        click_grid(page, card.get_by_role("button", name="承認解除", exact=True), profile)
        assert dialogs == ["この機器を承認しますか？", "この機器の承認を解除しますか？"]
        expect(card.get_by_text("承認済み", exact=True)).to_be_visible()

        page.locator(".metric.attention").click()
        expect(page.locator(".device")).to_have_count(2)
        with page.expect_download() as download:
            page.get_by_role("link", name="絞り込み結果CSV").click()
        assert download.value.suggested_filename == "home-lan-devices.csv"
        with download.value.path().open(encoding="utf-8-sig", newline="") as exported:
            rows = list(csv.DictReader(exported))
        assert len(rows) == 2
        assert rows[0]["名称"] == "iPad（スマートフォン）"
        assert rows[0]["機器種別"] == "タブレット"
        assert "機器申告名称" not in rows[0]
        page.get_by_text("CSV出力設定", exact=True).click()
        page.get_by_label("出力範囲").select_option("all")
        page.get_by_label("機器申告名称を含める", exact=False).check()
        with page.expect_download() as download:
            page.get_by_role("button", name="選択した項目でCSV出力").click()
        assert download.value.suggested_filename == "home-lan-devices-all.csv"
        with download.value.path().open(encoding="utf-8-sig", newline="") as exported:
            all_rows = list(csv.DictReader(exported))
        assert len(all_rows) == TOTAL_DEVICES
        assert REPORTED_NAME in {row["機器申告名称"] for row in all_rows}

        page.get_by_role("link", name="検出履歴").click()
        expect(page.get_by_role("heading", name="IPアドレス変更")).to_be_visible()
        assert page.evaluate(no_overflow)
        page.goto("/?q=検証機器+" + str({
            "PC-1920x1080": 1, "PC-1366x768": 2, "tablet-1024x768": 3, "phone-390x844": 4,
        }[profile]).zfill(2))
        expect(page.locator(".device")).to_have_count(1)
        selected = page.locator("[data-investigation-select]")
        click_grid(page, selected, profile)
        expect(selected).to_be_checked()
        page.clock.fast_forward(31000)
        expect(selected).to_be_checked()
        page.get_by_role("button", name="選択した機器を調査").click()
        page.get_by_role("link", name="調査結果一覧").click()
        expect(page.get_by_role("heading", name="詳細調査結果")).to_be_visible()
        expect(page.get_by_text("待機中", exact=False).first).to_be_visible()
        page.get_by_role("button", name="中止", exact=True).click()
        expect(page.get_by_text(" · 中止 · ", exact=False).last).to_be_visible()
        assert page.evaluate(no_overflow)
        assert not errors, errors
        print(f"{profile}: 固定列・設定復元・自動更新・編集・CSV・履歴・詳細調査の選択と中止 OK")



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", help="システム版 Chromium を使う場合の実行ファイル")
    parser.add_argument("--screenshots", type=Path, help="画面キャプチャを保存するディレクトリ")
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = prepare_fixture(Path(temporary), port)
        process = subprocess.Popen([sys.executable, "-m", "lan_monitor", "--config", str(config), "dashboard"])
        try:
            base_url = f"http://127.0.0.1:{port}"
            wait_for_server(process, base_url)
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=args.chromium)
                try:
                    for label, width, height, options in (
                        ("PC", 1920, 1080, {}),
                        ("PC", 1366, 768, {}),
                        ("tablet", 1024, 768, {"has_touch": True}),
                        ("phone", 390, 844, playwright.devices["iPhone 13"]),
                    ):
                        viewport = {"width": width, "height": height}
                        check_page(browser, options | {"viewport": viewport}, base_url,
                                   f"{label}-{width}x{height}", args.screenshots)
                finally:
                    browser.close()
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    main()
