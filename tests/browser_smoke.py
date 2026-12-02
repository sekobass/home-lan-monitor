"""Optional Playwright test against the Waitress command using sample SQLite data."""

import argparse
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
from lan_monitor.scanner import Observation
from lan_monitor.store import Store, timestamp

from .test_monitor import A, B, C, observed
from .test_web import PASSWORD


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
    store.complete_scan(observed(A, B, C), now - 15, True)
    store.save_device(A, "スマートフォン", "リビング", "個人用", "プライベートMACを使用")
    store.save_device(B, "無線アクセスポイント", "廊下", "Wi-Fi", "")
    store.save_device(C, "ネットワークプリンター", "書斎", "印刷", "モックデータ")
    store.approval(B, True, now - 14)
    for delta in (11, 9, 7):
        store.complete_scan({
            A: Observation({"192.168.3.10", "192.168.3.11"}, "Example Devices"),
            B: observed(B)[B],
        }, now - delta, True)
    store.save_mdns_profiles({
        A: Profile(
            {"192.168.3.10": ("ipad.local",)}, ("ipad.local",), ("_companion-link._tcp",),
            "iPad", "Apple", "不明", "タブレット", "中", ("ホスト名からAppleを推定",),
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


def check_page(browser, options, base_url, profile, screenshots):
    with browser.new_context(**options, base_url=base_url, accept_downloads=True) as context:
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto("/")
        expect(page.get_by_role("heading", name="管理画面にログイン")).to_be_visible()
        page.get_by_label("パスワード").fill(PASSWORD)
        page.get_by_role("button", name="ログイン", exact=True).click()
        expect(page.get_by_role("heading", name="ダッシュボード")).to_be_visible()
        expect(page.locator(".device")).to_have_count(3)
        expect(page.locator(".metric.attention strong")).to_have_text("2")
        expect(page.get_by_text("送信成功", exact=True)).to_be_visible()
        no_overflow = "() => document.documentElement.scrollWidth <= window.innerWidth"
        assert page.evaluate(no_overflow), f"{profile}: ダッシュボードに横スクロールが発生しました"
        assert page.locator(".device-grid").evaluate(
            "(grid) => getComputedStyle(grid).gridTemplateColumns.split(' ').length"
        ) == (3 if profile == "desktop" else 1)
        if screenshots:
            page.screenshot(path=str(screenshots / f"{profile}.png"), full_page=True)
        identified = page.locator(".device").filter(
            has=page.get_by_role("heading", name="iPad（スマートフォン）"))
        expect(identified.get_by_text("タブレット", exact=True)).to_be_visible()
        expect(identified.get_by_text("ipad.local", exact=True)).to_be_hidden()
        identified.get_by_text("mDNS・Bonjour情報", exact=True).click()
        expect(identified.get_by_text("ipad.local", exact=True)).to_be_visible()
        expect(identified.get_by_text("_companion-link._tcp", exact=True)).to_be_visible()
        assert page.evaluate(no_overflow), f"{profile}: mDNS 詳細表示に横スクロールが発生しました"
        identified.get_by_text("mDNS・Bonjour情報", exact=True).click()

        identified.get_by_role("link", name="編集").click()
        expect(page.get_by_text("自動識別名称", exact=True)).to_be_visible()
        page.get_by_label("手動登録名称").fill("テスト用タブレット")
        page.get_by_role("button", name="保存", exact=True).click()
        expect(page.get_by_role("heading", name="iPad（テスト用タブレット）")).to_be_visible()
        page.locator(".device").filter(has=page.get_by_role("heading", name="iPad（テスト用タブレット）")).get_by_role(
            "link", name="編集").click()
        page.get_by_label("手動登録名称").fill("スマートフォン")
        page.get_by_role("button", name="保存", exact=True).click()

        page.locator(".metric.attention").click()
        expect(page.locator(".device")).to_have_count(2)
        page.get_by_role("link", name="解除", exact=True).click()
        card = page.locator(".device").filter(has_text="無線アクセスポイント")
        dialogs = []

        def dismiss(dialog):
            dialogs.append(dialog.message)
            dialog.dismiss()

        page.once("dialog", dismiss)
        card.get_by_role("button", name="承認解除").click()
        assert dialogs == ["この機器の承認を解除しますか？"]
        expect(card.get_by_text("承認済み", exact=True)).to_be_visible()
        card.get_by_role("link", name="編集").click()
        expect(page.get_by_role("heading", name="機器情報の編集")).to_be_visible()
        page.get_by_label("設置場所").fill("廊下")
        page.get_by_role("button", name="保存", exact=True).click()
        expect(page.get_by_text("機器情報を保存しました。")).to_be_visible()

        with page.expect_download() as download:
            page.get_by_role("link", name="機器CSV").click()
        assert download.value.suggested_filename == "home-lan-devices.csv"
        page.get_by_role("link", name="検出履歴").click()
        expect(page.get_by_role("heading", name="IPアドレス変更")).to_be_visible()
        assert page.evaluate(no_overflow), f"{profile}: 検出履歴に横スクロールが発生しました"
        assert not errors, errors
        print(f"{profile}: ログイン・カード表示・mDNS詳細・絞り込み・確認ダイアログ・編集・CSV・履歴 OK")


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
                    check_page(browser, {"viewport": {"width": 1440, "height": 960}}, base_url, "desktop", args.screenshots)
                    check_page(browser, playwright.devices["iPhone 13"], base_url, "iphone", args.screenshots)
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
