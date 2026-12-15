import html
import re
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from werkzeug.security import generate_password_hash

from lan_monitor.auth import Auth
from lan_monitor.buffalo import AP_MODELS, Jobs
from lan_monitor.store import Store
from lan_monitor.web import create_app
from .test_monitor import config_at

MAC = "02:00:00:00:16:01"
OTHER = "02:00:00:00:16:02"
PASSWORD = "dashboard-test-password"


class ApWebTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config = replace(config_at(Path(tmp.name)), ap_sources=tuple(AP_MODELS))
        self.store = Store(self.config.database)
        auth = Auth("test-only-session-secret-of-sufficient-length", generate_password_hash(PASSWORD))
        self.app = create_app(self.config, auth)
        self.app.testing = True
        self.client = self.app.test_client()
        self.base = f"http://{self.config.host}:{self.config.port}"
        with self.client.session_transaction(base_url=self.base) as session:
            session["authenticated"] = True
            session["_csrf"] = "test-csrf"

    def post(self, path, **data):
        return self.client.post(path, data={"_csrf": "test-csrf", **data},
                                base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})

    def rows(self, table):
        with self.store.connection() as db:
            return [dict(row) for row in db.execute(f"SELECT * FROM {table} ORDER BY 1")]

    def preview(self, path="/ap-access/request", **fields):
        response = self.post(path, **fields)
        self.assertEqual(response.status_code, 200)
        self.assertIn("AP登録削除の確認", response.get_data(as_text=True))
        return html.unescape(re.search(r'name="confirmation" value="([^"]+)"',
                                       response.get_data(as_text=True))[1])

    def test_registration_one_click_and_atomic_busy_rejection(self):
        response = self.post("/ap-access/request", mac=MAC, name="TEST", desired="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.rows("ap_requests")[0]["mac"], MAC)
        jobs = self.rows("ap_jobs")
        self.assertEqual(len(jobs), 1)
        self.assertEqual((jobs[0]["mac"], jobs[0]["desired"], jobs[0]["state"]), (MAC, 1, "queued"))
        self.post("/ap-access/request", mac=OTHER, name="OTHER", desired="1")
        self.post("/ap-access/request", mac=MAC, name="changed", desired="1")
        self.assertEqual(len(self.rows("ap_jobs")), 1)
        self.assertEqual(len(self.rows("ap_requests")), 1)
        self.assertEqual(self.rows("ap_requests")[0]["name"], "TEST")

    def test_delete_preview_no_mutation_and_one_use(self):
        signed = self.preview(mac=MAC, name="TEST", desired="0")
        self.assertEqual(self.rows("ap_requests"), [])
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/ap-access/delete", confirmation=signed + "x")
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/ap-access/delete", confirmation=signed)
        self.assertEqual(self.rows("ap_requests")[0]["desired"], 0)
        self.assertEqual(self.rows("ap_jobs")[0]["desired"], 0)
        self.post("/ap-access/cancel")
        self.post("/ap-access/delete", confirmation=signed)
        self.assertEqual(len(self.rows("ap_jobs")), 1)

    def test_existing_delete_requires_confirmation(self):
        from lan_monitor.ap_access import ApAccess
        ApAccess(self.store, tuple(AP_MODELS)).set_request(MAC, "TEST", 0, 1)
        signed = self.preview("/ap-access/apply", mac=MAC, desired="0")
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/ap-access/delete", confirmation=signed)
        self.assertEqual(self.rows("ap_jobs")[0]["desired"], 0)

    def test_delete_preview_stale_after_new_registration(self):
        signed = self.preview(mac=MAC, name="TEST", desired="0")
        self.post("/ap-access/request", mac=MAC, name="TEST", desired="1")
        self.post("/ap-access/cancel")
        self.post("/ap-access/delete", confirmation=signed)
        self.assertEqual(len(self.rows("ap_jobs")), 1)
        self.assertEqual(self.rows("ap_requests")[0]["desired"], 1)

    def test_protected_and_invalid_never_queue(self):
        for mac, desired in (("c4:3c:ea:e6:c8:40", "0"), ("bad", "1")):
            self.assertEqual(self.post("/ap-access/request", mac=mac, name="TEST", desired=desired).status_code, 303)
        self.assertEqual(self.rows("ap_requests"), [])
        self.assertEqual(self.rows("ap_jobs"), [])

    def test_delete_requires_csrf(self):
        response = self.client.post("/ap-access/delete", data={"confirmation": "bad"},
                                    base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 400)
