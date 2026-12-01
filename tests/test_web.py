import csv
import io
import re
import tempfile
import unittest
from pathlib import Path

from werkzeug.security import generate_password_hash

from lan_monitor.auth import Auth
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
        for url in ("/", "/history", "/devices.csv", "/history.csv", f"/devices/{A}/edit"):
            response = self.request(url)
            self.assertEqual((response.status_code, response.location), (303, "/login"))
        for url in ("/scan", "/notifications/test", f"/devices/{A}/approve"):
            self.assertEqual(self.request(url, "POST").status_code, 303)
        self.assertEqual(self.store.status()["scan_requested"], 0)
        self.assertEqual(self.store.device(A)["approved"], 0)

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
