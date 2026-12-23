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
    store.begin_monitor(now - 907, True)
    store.claim_scan(now - 907, 300)
    extra = {
        f"02:00:00:00:00:{number:02x}": Observation({f"192.168.3.{number + 30}"}, "Example Devices")
        for number in range(1, TOTAL_DEVICES - 2)
    }
    store.complete_scan(observed(A, B, C) | extra, now - 907, True)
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
        }, now - delta, True, auxiliary={B: next(iter(observed(B)[B].ips))})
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


def check_edit_information(page, profile):
    title = page.get_by_role("heading", name="機器情報の編集")
    expect(title).to_be_visible()
    edit_grid = page.locator(".acquired-section > .acquired-grid")
    assert edit_grid.evaluate(
        "grid => getComputedStyle(grid).gridTemplateColumns.split(' ').length"
    ) == (1 if profile.startswith("phone") else 2)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    expect(edit_grid.locator("dt")).to_have_count(13)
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


def check_page(browser, options, base_url, profile, screenshots, store):
    with browser.new_context(**options, base_url=base_url, accept_downloads=True) as context:
        page = context.new_page()
        page.clock.install()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto("/")
        expect(page.get_by_role("heading", name="管理画面にログイン")).to_be_visible()
        page.get_by_label("パスワード").fill(PASSWORD)
        page.get_by_role("button", name="ログイン", exact=True).click()
        expect(page.locator(".device")).to_have_count(TOTAL_DEVICES)
        expect(page.get_by_text("送信成功", exact=True)).to_be_visible()
        no_overflow = "() => document.documentElement.scrollWidth <= window.innerWidth"
        assert page.evaluate(no_overflow), f"{profile}: ページの横スクロール"
        assert page.locator(".device-list").evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
        expect(page.locator(".device-details:visible")).to_have_count(0)
        identified = page.locator(f'[data-device-mac="{A}"]')
        auxiliary = page.locator(f'[data-device-mac="{B}"]')
        offline = page.locator(f'[data-device-mac="{C}"]')
        first_details = page.locator(f'[id="device-details-{A}"]')
        expect(identified.get_by_role("heading", name="iPad（スマートフォン）")).to_be_visible()
        expect(offline.get_by_text("オフライン", exact=True)).to_be_visible()
        expect(auxiliary.get_by_text("補助オンライン", exact=True)).to_be_visible()
        expect(auxiliary.get_by_role("button", name="詳細調査", exact=True)).to_be_disabled()
        assert offline.evaluate("(row) => getComputedStyle(row).color") == "rgb(86, 97, 116)"
        expect(offline.get_by_role("button", name="詳細調査", exact=True)).to_be_disabled()
        expect(identified.locator('[data-column="outcome"] .badge')).to_have_attribute(
            "title", "調査はまだ実行されていません。"
        )
        help_panel = page.locator(".investigation-help")
        help_panel.locator("summary").click()
        expect(help_panel.get_by_text("製品名称または型式を取得しました。")).to_be_visible()
        help_panel.locator("summary").click()
        assert identified.locator(".device-controls").evaluate(
            "(element) => element.getBoundingClientRect().right <= innerWidth"
        )

        if profile.startswith("PC"):
            height = identified.evaluate("(row) => row.getBoundingClientRect().height")
            assert 44 <= height <= 54, f"{profile}: 一覧の行の高さ {height}px"
            assert identified.locator(".device-actions").evaluate("""(actions) =>
                new Set([...actions.querySelectorAll("button, a")]
                    .map((item) => Math.round(item.getBoundingClientRect().top))).size === 1
            """), f"{profile}: 操作ボタンが複数行"
            assert offline.locator('[data-column="online"] .badge').evaluate(
                "(badge) => getComputedStyle(badge).whiteSpace === 'nowrap'"
            )
            header = page.locator('th[data-column-heading="name"]')
            initial = header.evaluate("(cell) => cell.getBoundingClientRect().width")
            page.get_by_role("button", name="名称の列幅変更").press("ArrowRight")
            assert header.evaluate("(cell) => cell.getBoundingClientRect().width") > initial
            page.get_by_role("button", name="列幅を初期化").click()
            assert abs(initial - header.evaluate("(cell) => cell.getBoundingClientRect().width")) < 1
        else:
            assert identified.evaluate("(row) => getComputedStyle(row).display") == "grid"

        identified.locator(".accordion-toggle").click()
        offline.locator(".accordion-toggle").click()
        expect(page.locator(".device-details:visible")).to_have_count(2)
        expect(first_details.get_by_text(REPORTED_NAME, exact=True)).to_be_visible()
        expect(first_details.get_by_text(LONG_NOTES, exact=True)).to_be_visible()
        first_details.locator("summary").click()
        expect(first_details.get_by_text("ipad.local", exact=True)).to_be_visible()
        page.get_by_role("button", name="すべて展開").click()
        expect(page.locator(".device-details:visible")).to_have_count(TOTAL_DEVICES)
        page.get_by_role("button", name="すべて折りたたむ").click()
        expect(page.locator(".device-details:visible")).to_have_count(0)

        identified.locator(".accordion-toggle").click()
        page.get_by_role("button", name="表示中を全選択").click()
        expect(page.locator("[data-selection-count]")).to_have_text(f"{TOTAL_DEVICES} 台選択")
        page.get_by_role("button", name="未確認機器を選択").click()
        expect(page.locator("[data-selection-count]")).to_have_text("2 台選択")
        expect(offline.get_by_role("checkbox")).to_be_checked()
        page.evaluate("window.scrollTo(0, document.querySelector('.device-list').offsetTop + 15)")
        scroll_before = page.evaluate("window.scrollY")
        previous = store.device(A)
        marker = "自動更新確認 " + profile
        store.save_device(A, previous["name"], marker, previous["purpose"], previous["notes"])
        page.clock.fast_forward(31000)
        expect(first_details.get_by_text(marker, exact=True)).to_be_visible()
        expect(identified.locator(".accordion-toggle")).to_have_attribute("aria-expanded", "true")
        expect(first_details.get_by_text("ipad.local", exact=True)).to_be_visible()
        expect(identified.get_by_role("checkbox")).to_be_checked()
        expect(page.locator("[data-selection-count]")).to_have_text("2 台選択")
        assert abs(page.evaluate("window.scrollY") - scroll_before) < 5
        store.save_device(A, previous["name"], previous["location"], previous["purpose"], previous["notes"])
        if screenshots:
            page.screenshot(path=str(screenshots / f"{profile}.png"))

        dialogs = []
        def confirm(dialog, *, accept):
            dialogs.append(dialog.message)
            dialog.accept() if accept else dialog.dismiss()

        page.once("dialog", lambda dialog: confirm(dialog, accept=False))
        page.get_by_role("button", name="一括承認", exact=True).click()
        expect(offline.get_by_text("未確認", exact=True)).to_be_visible()
        page.once("dialog", lambda dialog: confirm(dialog, accept=True))
        page.get_by_role("button", name="一括承認", exact=True).click()
        expect(offline.get_by_text("承認済み", exact=True)).to_be_visible()
        offline.get_by_role("checkbox").check()
        identified.get_by_role("checkbox").check()
        page.once("dialog", lambda dialog: confirm(dialog, accept=True))
        page.get_by_role("button", name="一括承認解除", exact=True).click()
        expect(offline.get_by_text("未確認", exact=True)).to_be_visible()
        assert dialogs == ["2 台を一括承認しますか？", "2 台を一括承認しますか？", "2 台の承認を一括解除しますか？"]

        # Deletion confirmation is non-destructive until the second POST.
        # The shared fixture is preserved for the remaining screen sizes.
        offline.locator(".accordion-toggle").click()
        page.locator(f'[id="device-details-{C}"]').get_by_role("button", name="この機器を削除").click()
        expect(page.get_by_role("heading", name="機器削除の確認")).to_be_visible()
        expect(page.get_by_role("button", name="1 台を削除する")).to_be_visible()
        assert page.evaluate(no_overflow)
        page.get_by_role("link", name="キャンセル").click()
        expect(offline).to_be_visible()
        offline.get_by_role("checkbox").check()
        expect(page.get_by_role("button", name="一括削除")).to_be_enabled()
        page.get_by_role("button", name="一括削除").click()
        expect(page.get_by_role("heading", name="機器削除の確認")).to_be_visible()
        page.get_by_role("link", name="キャンセル").click()
        assert store.device(C) is not None

        offline.get_by_role("link", name="編集").click()
        expect(page.get_by_text("最終検出IPアドレス", exact=True)).to_be_visible()
        page.get_by_role("link", name="キャンセル").click()
        identified.get_by_role("link", name="編集").click()
        check_edit_information(page, profile)
        if screenshots:
            page.screenshot(path=str(screenshots / f"{profile}-edit.png"))
        page.get_by_label("手動登録名称").fill("テスト用タブレット")
        page.clock.fast_forward(31000)
        expect(page.get_by_label("手動登録名称")).to_have_value("テスト用タブレット")
        page.get_by_role("button", name="保存", exact=True).click()
        expect(identified.get_by_role("heading", name="iPad（テスト用タブレット）")).to_be_visible()
        store.save_device(A, previous["name"], previous["location"], previous["purpose"], previous["notes"])

        page.get_by_label("並べ替え", exact=True).select_option("reported_name")
        page.get_by_label("順序", exact=True).select_option("desc")
        page.get_by_role("button", name="適用", exact=True).click()
        expect(page.get_by_label("並べ替え", exact=True)).to_have_value("reported_name")
        page.goto("/")
        expect(page.get_by_label("順序", exact=True)).to_have_value("desc")
        page.locator(".metric.attention").click()
        expect(page.locator(".device")).to_have_count(2)
        with page.expect_download() as download:
            page.get_by_role("link", name="絞り込み結果CSV").click()
        with download.value.path().open(encoding="utf-8-sig", newline="") as exported:
            csv_rows = list(csv.DictReader(exported))
        assert len(csv_rows) == 2
        assert "機器申告名称" not in csv_rows[0]
        page.get_by_text("CSV出力設定", exact=True).click()
        page.get_by_label("出力範囲").select_option("all")
        page.get_by_label("機器申告名称を含める", exact=False).check()
        with page.expect_download() as download:
            page.get_by_role("button", name="選択した項目でCSV出力").click()
        with download.value.path().open(encoding="utf-8-sig", newline="") as exported:
            all_rows = list(csv.DictReader(exported))
        assert len(all_rows) == TOTAL_DEVICES
        assert REPORTED_NAME in {row["機器申告名称"] for row in all_rows}

        page.get_by_role("link", name="検出履歴").click()
        expect(page.get_by_role("heading", name="IPアドレス変更")).to_be_visible()
        fixture_number = {"PC-1920x1080": 1, "PC-1366x768": 2, "tablet-1024x768": 3, "phone-390x844": 4}
        page.goto(f"/?q=検証機器+{fixture_number[profile]:02d}")
        expect(page.locator(".device")).to_have_count(1)
        page.locator("[data-device-select]").check()
        page.get_by_role("button", name="選択した機器を調査").click()
        page.get_by_role("link", name="調査結果一覧").click()
        expect(page.get_by_role("heading", name="詳細調査結果")).to_be_visible()
        page.get_by_role("button", name="中止", exact=True).click()
        expect(page.get_by_text(" · 中止 · ", exact=False).last).to_be_visible()
        assert page.evaluate(no_overflow)
        if profile.startswith("phone"):
            page.set_viewport_size({"width": 375, "height": 812})
            page.goto("/wifi")
            expect(page.get_by_role("heading", name="アクセス制限", exact=True)).to_be_visible()
            expect(page.get_by_role("button", name="アクセス制限を解除", exact=True)).to_be_visible()
            expect(page.get_by_role("button", name="アクセス制限を有効化", exact=True)).to_be_visible()
            assert page.evaluate(no_overflow)
            assert page.get_by_role("button", name="アクセス制限を有効化", exact=True).bounding_box()["height"] >= 44
            page.get_by_role("button", name="ログアウト", exact=True).click()
            expect(page.get_by_role("heading", name="ログイン", exact=True)).to_be_visible()
            page.get_by_label("管理パスワード").fill(PASSWORD)
            page.get_by_role("button", name="ログイン", exact=True).click()
            expect(page.get_by_role("heading", name="アクセス制限", exact=True)).to_be_visible()
            assert page.evaluate(no_overflow)
            if screenshots:
                page.screenshot(path=str(screenshots / "iphone-wifi.png"))
        assert not errors, errors
        print(f"{profile}: アコーディオン・自動更新・一括承認・編集・CSV・詳細調査 OK")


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
                                   f"{label}-{width}x{height}", args.screenshots, Store(Config.load(config).database))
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
