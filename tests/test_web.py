import csv
import html
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from werkzeug.security import generate_password_hash

from lan_monitor.auth import Auth
from lan_monitor.lan_probe import Evidence
from lan_monitor.mdns import Profile
from lan_monitor.reported_names import ReportedName
from lan_monitor.store import Store, timestamp
from lan_monitor.web import create_app

from .test_monitor import A, B, config_at, observed

PASSWORD = "test-only dashboard password"
TOKEN = re.compile(r'name="_csrf" value="([^"]+)"')


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth = Auth("test-only-session-secret-of-sufficient-length", generate_password_hash(PASSWORD))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.config = config_at(Path(temp.name))
        self.store = Store(self.config.database)
        app = create_app(self.config, self.auth)
        app.testing = True
        self.client = app.test_client()
        self.base = f"http://{self.config.host}:{self.config.port}"
        now = timestamp()
        self.address = "192.168.3.100"
        self.store.begin_monitor(now, True)
        self.store.complete_scan(observed(A, B), now, True)

    def request(self, url, method="GET", data=None, address=None, base=None):
        return self.client.open(
            url, method=method, data=data, base_url=base or self.base,
            environ_overrides={"REMOTE_ADDR": address or self.address},
        )

    def csrf(self, page):
        match = TOKEN.search(self.request(page).get_data(as_text=True))
        self.assertIsNotNone(match)
        return match[1]

    def login(self):
        token = self.csrf("/login")
        response = self.request("/login", "POST", {"password": PASSWORD, "_csrf": token})
        self.assertEqual(response.status_code, 303)
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", response.headers["Set-Cookie"])
        return self.csrf("/")

    def test_all_management_routes_require_login(self):
        for url in ("/", "/history", "/devices.csv", "/history.csv", "/investigations", f"/devices/{A}/edit"):
            response = self.request(url)
            self.assertEqual((response.status_code, response.location), (303, "/login"))
        for url in ("/scan", "/notifications/test", "/investigations/request", "/investigations/cancel", f"/devices/{A}/approve"):
            self.assertEqual(self.request(url, "POST").status_code, 303)
        self.assertEqual(self.store.status()["scan_requested"], 0)
        self.assertEqual(self.store.device(A)["approved"], 0)

    def test_investigation_requests_results_cancel_and_names_in_csv(self):
        token = self.login()
        self.store.approval(B, True, timestamp())
        self.assertEqual(self.request("/investigations/request", "POST", {"scope": "unapproved"}).status_code, 400)
        self.assertEqual(self.request("/investigations/request", "POST", {
            "_csrf": token, "scope": "unapproved",
        }).status_code, 303)
        states, _ = self.store.investigation_data()
        self.assertEqual(set(states), {A})
        now = timestamp()
        job = self.store.claim_investigation(now)
        self.store.finish_investigation(job, "192.168.3.170", now, [
            Evidence("spotify", 4070, "Echo", "Amazon", "Echo Dot", "スピーカー", "高", "所有者のリビング"),
        ], "取得完了")
        self.assertEqual(self.request("/investigations/request", "POST", {
            "_csrf": token, "scope": "insufficient",
        }).status_code, 303)
        self.assertEqual(self.store.investigation_data()[0][B]["state"], "queued")
        self.assertEqual(self.request("/investigations/cancel", "POST", {
            "_csrf": token, "mac": B,
        }).status_code, 303)
        self.assertEqual(self.store.investigation_data()[0][B]["state"], "canceled")
        result = self.request("/investigations?sort=model").get_data(as_text=True)
        for label in ("調査結果", "Echo Dot", "取得完了", "中止"):
            self.assertIn(label, result)
        detail = self.request(f"/devices/{A}/edit").get_data(as_text=True)
        for label in ("Spotify Connect", "所有者のリビング", "最終取得成功日時", "4070/TCP"):
            self.assertIn(label, detail)
        exported = self.request("/devices.csv").data
        self.assertTrue(exported.startswith(b"\xef\xbb\xbf"))
        self.assertIn("Echo Dot".encode(), exported)
        self.assertNotIn("所有者のリビング".encode(), exported)
        self.assertIn("所有者のリビング".encode(), self.request("/devices.csv", "POST", {
            "_csrf": token, "include_reported_name": "1",
        }).data)

    def test_login_logout_and_client_network_and_host_restrictions(self):
        self.assertEqual(self.request("/login", address="10.10.0.4").status_code, 403)
        self.assertEqual(self.request("/login", base="http://unknown.test:8081").status_code, 400)
        token = self.login()
        self.assertEqual(self.request("/").status_code, 200)
        self.assertEqual(self.request("/logout", "POST", {"_csrf": token}).status_code, 303)
        self.assertEqual(self.request("/history").location, "/login")

    def test_login_attempts_are_throttled(self):
        token = self.csrf("/login")
        for _ in range(5):
            self.assertEqual(self.request("/login", "POST", {"_csrf": token, "password": "wrong"}).status_code, 401)
        self.assertEqual(self.request("/login", "POST", {"_csrf": token, "password": PASSWORD}).status_code, 429)

    def test_csrf_applies_to_login_and_every_mutation(self):
        self.assertEqual(self.request("/login", "POST", {"password": PASSWORD}).status_code, 400)
        token = self.login()
        for url in ("/logout", "/scan", "/notifications/test", f"/devices/{A}/edit",
                    f"/devices/{A}/approve", f"/devices/{A}/revoke"):
            for invalid in ("", "bad-token", "全角"):
                self.assertEqual(self.request(url, "POST", {"_csrf": invalid}).status_code, 400)
        self.assertEqual(self.request("/scan").status_code, 405)
        self.assertEqual(self.request("/scan", "POST", {"_csrf": token}).status_code, 303)
        self.assertEqual(self.store.status()["scan_requested"], 1)
        self.assertEqual(self.request("/notifications/test", "POST", {"_csrf": token}).status_code, 303)
        self.assertEqual(self.store.due_notification(timestamp())["kind"], "initial")
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM notifications WHERE kind = 'test'").fetchone()[0], 1)

    def test_edit_approval_confirmation_and_search(self):
        token = self.login()
        note = '<script>alert("test")</script>'
        response = self.request(f"/devices/{A}/edit", "POST", {
            "_csrf": token, "name": "テスト機器", "location": "居間", "purpose": "検証", "notes": note,
        })
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.store.device(A)["notes"], note)
        response = self.request(f"/devices/{A}/approve", "POST", {"_csrf": token})
        self.assertEqual(response.status_code, 303)
        response = self.request("/?approval=1&q=%E5%B1%85%E9%96%93&sort=ip")
        body = response.get_data(as_text=True)
        self.assertIn("テスト機器", body)
        self.assertIn("data-confirm=", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertNotIn(note, body)
        self.assertNotIn(B, body)
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(self.request(f"/devices/{A}/revoke", "POST", {"_csrf": token}).status_code, 303)
        self.assertEqual(self.store.device(A)["approved"], 0)

    def test_csv_is_downloadable_filtered_and_spreadsheet_safe(self):
        self.login()
        self.store.save_device(A, '=HYPERLINK("https://example.invalid")', "居間", "", "+1")
        self.store.approval(B, True, timestamp())
        response = self.request("/devices.csv?approval=0")
        self.assertIn('attachment; filename="home-lan-devices.csv"', response.headers["Content-Disposition"])
        rows = list(csv.reader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][4], "MACアドレス")
        self.assertEqual(rows[1][4], A)
        self.assertTrue(rows[1][2].startswith("'="))
        self.assertEqual(rows[1][-1], "'+1")
        response = self.request("/history.csv?kind=approve")
        history = list(csv.reader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual(history[1][1:3], ["承認", B])
        self.assertEqual(len(history), 2)

    def test_edit_uses_the_same_acquired_values_and_mdns_details_as_dashboard(self):
        now = timestamp()
        self.store.approval(A, True, now)
        self.store.save_device(A, "リビング", "１階", "視聴", "備考")
        ip = next(iter(observed(A)[A].ips))
        names = ("tv.local", "streaming.local")
        self.store.save_mdns_profiles({
            A: Profile({ip: names}, names, ("_amzn-wplay._tcp",), "Fire TV Stick",
                       "Amazon", "Fire TV Stick 4K Max", "ストリーミング端末", "高", ("製品識別子",),
                       ReportedName("１台目 & リビング", "TXT n（_amzn-wplay._tcp）", 3))
        }, now)
        with self.store.connection(write=True) as db:
            raw = json.loads(db.execute("SELECT data FROM mdns_profiles WHERE mac = ?", (A,)).fetchone()["data"])
            raw["raw_txt"] = "token=credential-fixture"
            db.execute("UPDATE mdns_profiles SET data = ? WHERE mac = ?", (json.dumps(raw), A))
        self.login()
        edit = self.request(f"/devices/{A}/edit").get_data(as_text=True)
        dashboard = self.request("/").get_data(as_text=True)
        for value in (ip, A, "オンライン", "承認済み", "Fire TV Stick", "１台目 &amp; リビング", "Amazon",
                      "Fire TV Stick 4K Max", "ストリーミング端末", "高", "tv.local, streaming.local",
                      "_amzn-wplay._tcp", "製品識別子", "TXT n（_amzn-wplay._tcp）"):
            self.assertIn(value, edit)
            self.assertIn(value, dashboard)
        self.assertIn("<dt>初回検出日時（JST）</dt>", edit)
        self.assertIn("<dt>最終検出日時（JST）</dt>", edit)
        self.assertIn("<dt>機器申告名称の最終取得日時（JST）</dt>", edit)
        self.assertIn("<dt>mDNS情報の最終取得日時（JST）</dt>", edit)
        self.assertNotIn("credential-fixture", edit)
        self.assertLess(edit.index("取得済みの情報"), edit.index("手動登録情報"))
        self.assertIn('<details class="device-discovery">', edit)
        copyable = re.findall(r'data-copy="([^"]+)"', edit)
        self.assertCountEqual(copyable, ["現在のIPアドレス", "MACアドレス", "機器申告名称", "ホスト名"])

    def test_edit_marks_offline_ip_as_last_seen_and_missing_fields_as_unknown(self):
        for index in range(3):
            self.store.complete_scan(observed(A), timestamp() + index, False)
        self.login()
        edit = self.request(f"/devices/{B}/edit").get_data(as_text=True)
        self.assertIn("<dt>最終検出IPアドレス</dt>", edit)
        self.assertNotIn("現在のIPアドレス", edit)
        self.assertIn(next(iter(observed(B)[B].ips)), edit)
        self.assertIn("オフライン", edit)
        for label in ("機器申告名称", "ホスト名", "機器申告名称の取得元", "機器申告名称の最終取得日時（JST）",
                      "mDNS情報の最終取得日時（JST）"):
            self.assertRegex(edit, rf"<dt>{re.escape(label)}</dt>\s*<dd[^>]*>\s*<span[^>]*>不明</span>")
        self.assertCountEqual(re.findall(r'data-copy="([^"]+)"', edit), ["最終検出IPアドレス", "MACアドレス"])

    def test_edit_saves_only_manual_values_and_keeps_list_settings(self):
        token = self.login()
        filters = {"sort": "reported_name", "direction": "desc", "approval": "0", "q": "リビング & テレビ",
                   "filter_model": "4K"}
        path = f"/devices/{A}/edit?{urlencode(filters)}"
        edit = self.request(path).get_data(as_text=True)
        inputs = re.findall(r'<(?:input|textarea)\b[^>]*\bname="([^"]+)"', edit)
        self.assertEqual(set(inputs), {"_csrf", "name", "location", "purpose", "notes"})
        cancel = re.search(r'href="([^"]+)">キャンセル</a>', edit)
        self.assertIsNotNone(cancel)
        return_url = urlsplit(html.unescape(cancel[1]))
        self.assertEqual((return_url.path, return_url.fragment), ("/", "devices"))
        self.assertEqual({key: value[0] for key, value in parse_qs(return_url.query).items()}, filters)
        before = self.store.device(A)
        response = self.request(path, "POST", {
            "_csrf": token, "name": "居間のテレビ", "location": "居間", "purpose": "視聴", "notes": "確認済み",
            "reported_name": "上書き禁止", "vendor": "変更", "approved": "1", "online": "0", "ips": '["0.0.0.0"]',
        })
        self.assertEqual(response.status_code, 303)
        self.assertEqual(parse_qs(urlsplit(response.location).query), parse_qs(return_url.query))
        after = self.store.device(A)
        self.assertEqual((after["name"], after["location"], after["purpose"], after["notes"]),
                         ("居間のテレビ", "居間", "視聴", "確認済み"))
        for field in ("ips", "vendor", "approved", "online"):
            self.assertEqual(after[field], before[field])
        self.assertIsNone(self.store.reported_name(A))
