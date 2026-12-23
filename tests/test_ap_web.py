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

    def seed_approval_devices(self):
        from lan_monitor.store import timestamp
        from .test_monitor import observed
        now = timestamp()
        self.store.begin_monitor(now, True)
        self.store.complete_scan(observed(MAC, OTHER), now, True)

    def test_approval_choice_is_read_only_and_plain_approval_does_not_queue(self):
        self.seed_approval_devices()
        response = self.post(f"/devices/{MAC}/approve_choice")
        self.assertEqual(response.status_code, 200)
        self.assertIn("承認のみ", response.get_data(as_text=True))
        self.assertIn("承認＋両AP登録", response.get_data(as_text=True))
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post(f"/devices/{MAC}/approve")
        self.assertTrue(self.store.device(MAC)["approved"])
        self.assertEqual(self.rows("ap_jobs"), [])

    def test_approval_with_ap_queues_once_and_revocation_is_independent(self):
        self.seed_approval_devices()
        self.store.save_device(MAC, "学校PC", "", "", "")
        for _ in range(2):
            self.assertEqual(self.post(f"/devices/{MAC}/approve_ap").status_code, 303)
        self.assertTrue(self.store.device(MAC)["approved"])
        jobs = self.rows("ap_jobs")
        self.assertEqual([(j["mac"], j["desired"], j["state"]) for j in jobs], [(MAC, 1, "queued")])
        self.assertEqual(self.rows("ap_requests")[0]["name"], "学校PC")
        self.post(f"/devices/{MAC}/revoke")
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertEqual(len(self.rows("ap_jobs")), 1)

    def test_bulk_approval_with_ap_is_atomic_on_conflict(self):
        self.seed_approval_devices()
        self.post("/ap-access/request", mac=OTHER, desired="1", name="existing")
        self.post("/devices/approval", mac=[MAC, OTHER], action="approve_ap")
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertFalse(self.store.device(OTHER)["approved"])
        self.assertEqual([j["mac"] for j in self.rows("ap_jobs")], [OTHER])
        self.assertEqual([j["mac"] for j in self.rows("ap_requests")], [OTHER])
        self.post("/ap-access/cancel")
        self.post("/devices/approval", mac=[MAC, OTHER, MAC, "missing"], action="approve_ap")
        self.assertTrue(self.store.device(MAC)["approved"])
        self.assertTrue(self.store.device(OTHER)["approved"])
        self.assertEqual([j["mac"] for j in self.rows("ap_jobs") if j["state"] == "queued"], [MAC, OTHER])

    def test_approval_with_ap_requires_csrf_and_known_device(self):
        self.seed_approval_devices()
        response = self.client.post(f"/devices/{MAC}/approve_ap", data={},
                                    base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.post("/devices/02:00:00:00:16:03/approve_ap").status_code, 404)
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertEqual(self.rows("ap_jobs"), [])

    def revoke_preview(self, macs):
        response = self.post("/devices/approval", mac=macs, action="revoke_ap")
        self.assertEqual(response.status_code, 200)
        self.assertIn("承認解除・AP登録削除の確認", response.get_data(as_text=True))
        return html.unescape(re.search(r'name="confirmation" value="([^"]+)"',
                                       response.get_data(as_text=True))[1])

    def test_revoke_choice_and_confirmed_ap_removal(self):
        self.seed_approval_devices()
        self.post(f"/devices/{MAC}/approve")
        response = self.post(f"/devices/{MAC}/revoke_choice")
        self.assertIn("承認解除のみ", response.get_data(as_text=True))
        self.assertIn("承認解除＋両AP登録削除", response.get_data(as_text=True))
        signed = self.revoke_preview([MAC])
        self.assertTrue(self.store.device(MAC)["approved"])
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/devices/approval", action="revoke_ap_confirm", confirmation=signed + "x")
        self.assertTrue(self.store.device(MAC)["approved"])
        for _ in range(2):
            self.post("/devices/approval", action="revoke_ap_confirm", confirmation=signed)
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertEqual([(j["mac"], j["desired"], j["state"]) for j in self.rows("ap_jobs")],
                         [(MAC, 0, "queued")])

    def test_bulk_revoke_with_ap_is_atomic_on_stale_confirmation(self):
        self.seed_approval_devices()
        self.post("/devices/approval", mac=[MAC, OTHER], action="approve")
        signed = self.revoke_preview([MAC, OTHER])
        self.post("/ap-access/request", mac=OTHER, name="existing", desired="1")
        self.post("/ap-access/cancel")
        self.post("/devices/approval", action="revoke_ap_confirm", confirmation=signed)
        self.assertTrue(self.store.device(MAC)["approved"])
        self.assertTrue(self.store.device(OTHER)["approved"])
        self.assertEqual(len(self.rows("ap_jobs")), 1)
        signed = self.revoke_preview([MAC, OTHER])
        self.post("/devices/approval", action="revoke_ap_confirm", confirmation=signed)
        self.assertFalse(self.store.device(MAC)["approved"])
        self.assertFalse(self.store.device(OTHER)["approved"])
        self.assertEqual({j["mac"] for j in self.rows("ap_jobs") if j["desired"] == 0}, {MAC, OTHER})

    def test_protected_device_cannot_be_revoked_with_ap_removal(self):
        from lan_monitor.buffalo import PROTECTED
        from lan_monitor.store import timestamp
        from .test_monitor import observed
        protected = sorted(PROTECTED)[0]
        now = timestamp()
        self.store.begin_monitor(now, True)
        self.store.complete_scan(observed(protected), now, True)
        self.store.approval(protected, True, now)
        response = self.post("/devices/approval", mac=protected, action="revoke_ap")
        self.assertEqual(response.status_code, 303)
        self.assertTrue(self.store.device(protected)["approved"])
        self.assertEqual(self.rows("ap_jobs"), [])
        with self.assertRaises(ValueError):
            Jobs(self.store, tuple(AP_MODELS)).revoke_and_remove({protected: "管理機器"}, {protected: (now, 0)}, now)
        self.assertTrue(self.store.device(protected)["approved"])

    def test_registration_one_click_fifo_and_duplicate_rejection(self):
        response = self.post("/ap-access/request", mac=MAC, name="TEST", desired="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.rows("ap_requests")[0]["mac"], MAC)
        jobs = self.rows("ap_jobs")
        self.assertEqual(len(jobs), 1)
        self.assertEqual((jobs[0]["mac"], jobs[0]["desired"], jobs[0]["state"]), (MAC, 1, "queued"))
        self.post("/ap-access/request", mac=OTHER, name="OTHER", desired="1")
        self.post("/ap-access/request", mac=MAC, name="changed", desired="1")
        self.assertEqual([r["mac"] for r in self.rows("ap_jobs")], [MAC, OTHER])
        self.assertEqual(len(self.rows("ap_requests")), 2)
        self.assertEqual(self.rows("ap_requests")[0]["name"], "TEST")
        self.post("/ap-access/cancel", job_id=str(self.rows("ap_jobs")[1]["id"]))
        self.assertEqual([r["state"] for r in self.rows("ap_jobs")], ["queued", "cancelled"])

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

    def test_filter_release_confirmation_and_replay(self):
        response = self.post("/ap-access/filter", action="disable", minutes="10")
        self.assertEqual(response.status_code, 200)
        self.assertIn("アクセス制限解除の確認", response.get_data(as_text=True))
        signed = html.unescape(re.search(r'name="confirmation" value="([^"]+)"',
                                         response.get_data(as_text=True))[1])
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/ap-access/filter", confirmation=signed + "x")
        self.assertEqual(self.rows("ap_jobs"), [])
        self.assertEqual(self.post("/ap-access/filter", confirmation=signed).status_code, 303)
        self.assertEqual(self.rows("ap_jobs")[0]["desired"], 0)
        self.assertEqual(self.rows("ap_filter_jobs")[0]["minutes"], 10)
        self.post("/ap-access/cancel")
        self.post("/ap-access/filter", confirmation=signed)
        self.assertEqual(len(self.rows("ap_jobs")), 1)
        self.post("/ap-access/filter", action="enable")
        self.assertEqual(self.rows("ap_jobs")[1]["desired"], 1)

    def test_filter_status_and_invalid_minutes(self):
        response = self.client.get("/ap-access", base_url=self.base,
                                   environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("MACアクセス制限管理", response.get_data(as_text=True))
        for minutes in ("-1", "100", "bad"):
            self.assertEqual(self.post("/ap-access/filter", action="disable", minutes=minutes).status_code, 303)
        self.assertEqual(self.rows("ap_jobs"), [])
        response = self.client.post("/ap-access/filter", data={"action": "enable"},
                                    base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 400)

    def test_mobile_view_and_filter_confirmation(self):
        response = self.client.get("/wifi", base_url=self.base,
                                   environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("自宅Wi-Fi管理", response.get_data(as_text=True))
        self.assertIn("制限状態：不明", response.get_data(as_text=True))
        response = self.post("/ap-access/filter", action="disable", minutes="5", view="mobile")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("wifi.css", body)
        self.assertIn('name="view" value="mobile"', body)
        self.assertIn('href="/wifi"', body)
        signed = html.unescape(re.search(r'name="confirmation" value="([^"]+)"', body)[1])
        self.assertEqual(self.rows("ap_jobs"), [])
        response = self.post("/ap-access/filter", confirmation=signed, view="mobile")
        self.assertEqual((response.status_code, response.location), (303, "/wifi"))
        self.assertEqual(self.rows("ap_filter_jobs")[0]["minutes"], 5)
        self.post("/ap-access/cancel")
        response = self.post("/ap-access/filter", action="enable", view="mobile")
        self.assertEqual((response.status_code, response.location), (303, "/wifi"))
        self.assertEqual(self.rows("ap_jobs")[1]["desired"], 1)

    def test_mobile_refresh_and_authentication(self):
        response = self.post("/wifi/refresh")
        self.assertEqual((response.status_code, response.location), (303, "/wifi"))
        self.assertIsNone(self.rows("ap_jobs")[0]["desired"])
        response = self.client.post("/wifi/refresh", data={}, base_url=self.base,
                                    environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual(response.status_code, 400)
        self.post("/logout", view="mobile")
        response = self.client.get("/wifi", base_url=self.base,
                                   environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual((response.status_code, response.location), (303, "/login?view=mobile"))
        response = self.client.get(response.location, base_url=self.base,
                                   environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        body = response.get_data(as_text=True)
        self.assertIn("wifi.css", body)
        csrf = html.unescape(re.search(r'name="_csrf" value="([^"]+)"', body)[1])
        response = self.client.post("/login?view=mobile", data={"_csrf": csrf, "password": PASSWORD},
                                    base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
        self.assertEqual((response.status_code, response.location), (303, "/wifi"))

    def test_mobile_does_not_accept_external_access(self):
        response = self.client.get("/wifi", base_url=self.base,
                                   environ_overrides={"REMOTE_ADDR": "203.0.113.1"})
        self.assertEqual(response.status_code, 403)

    def test_optional_name_uses_discovered_name_and_unknown_fallback(self):
        from .test_monitor import observed
        from lan_monitor.store import timestamp
        from lan_monitor.mdns import Profile
        from lan_monitor.reported_names import ReportedName
        now = timestamp()
        self.store.begin_monitor(now, True)
        self.store.complete_scan(observed(MAC, OTHER), now, True)
        self.store.save_device(MAC, "リビングの端末", "", "", "")
        self.assertEqual(self.post("/ap-access/request", mac=MAC, desired="1").status_code, 303)
        self.assertEqual(self.rows("ap_requests")[0]["name"], "リビングの端末")
        self.post("/ap-access/cancel")
        self.store.save_mdns_profiles({
            OTHER: Profile(
                {"192.168.3.2": ("test.local",)}, ("test.local",), ("_airplay._tcp",),
                "iPad", "Apple", "不明", "タブレット", "中", ("テスト",),
                ReportedName("家族のiPad", "サービスインスタンス名（_airplay._tcp）", 2),
            )
        }, now)
        response = self.post("/ap-access/request", mac=OTHER, desired="1", view="mobile", name="")
        self.assertEqual((response.status_code, response.location), (303, "/wifi"))
        self.assertEqual(self.rows("ap_requests")[1]["name"], "家族のiPad")
        self.post("/ap-access/cancel")
        unknown = "02:00:00:00:16:03"
        self.post("/ap-access/request", mac=unknown, desired="1", view="mobile")
        self.assertEqual(self.rows("ap_requests")[2]["name"], "名称不明 (" + unknown.upper() + ")")
        self.assertEqual(len(self.rows("ap_jobs")), 3)

    def test_blank_name_preserves_existing_ap_label_and_manual_override(self):
        from lan_monitor.ap_access import ApAccess
        ApAccess(self.store, tuple(AP_MODELS)).set_request(MAC, "既存の名称", 1, 1)
        self.post("/ap-access/request", mac=MAC, desired="1", name="   ")
        self.assertEqual(self.rows("ap_requests")[0]["name"], "既存の名称")
        self.post("/ap-access/cancel")
        self.post("/ap-access/request", mac=MAC, desired="1", name="新しい名称")
        self.assertEqual(self.rows("ap_requests")[0]["name"], "新しい名称")
        self.post("/ap-access/cancel")
        signed = self.preview(mac=MAC, desired="0")
        self.post("/ap-access/delete", confirmation=signed)
        self.assertEqual(self.rows("ap_requests")[0]["name"], "新しい名称")

    def test_release_authentication_candidates_require_explicit_registration(self):
        from lan_monitor.store import timestamp
        now = timestamp()
        worker = Jobs(self.store, tuple(AP_MODELS))
        ips = tuple(AP_MODELS)
        worker.snapshot(ips[0], [OTHER])
        worker.snapshot(ips[1], [OTHER])
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_release_periods(id,started_at) VALUES(1,?)", (now - 100,))
            for mac, received in ((MAC, now), (OTHER, now), ("02:00:00:00:16:03", now - 90000)):
                db.execute("INSERT INTO ap_events(received_at,source_ip,ap_mac,category,kind,station_mac,interface,message) VALUES(?,?,?,?,?,?,?,?)",
                           (received, ips[0], "c4:3c:ea:e6:c8:40", "AUTH", "authenticated", mac, "wlan1", "test"))
        for path in ("/wifi", "/ap-access"):
            response = self.client.get(path, base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"})
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn("制限解除期間の未登録機器", body)
            self.assertIn('name="mac" value="' + MAC + '"', body)
            self.assertNotIn('name="mac" value="' + OTHER + '"', body)
            self.assertNotIn('name="mac" value="02:00:00:00:16:03"', body)
        self.assertEqual(self.rows("ap_requests"), [])
        self.assertEqual(self.rows("ap_jobs"), [])
        self.post("/ap-access/request", mac=MAC, desired="1", view="mobile")
        self.assertEqual(self.rows("ap_jobs")[0]["mac"], MAC)

    def test_candidate_dismissal_is_confirmed_persistent_and_non_destructive(self):
        from lan_monitor.store import timestamp
        now = timestamp()
        worker = Jobs(self.store, tuple(AP_MODELS))
        ips = tuple(AP_MODELS)
        for ip in ips:
            worker.snapshot(ip, [OTHER])
        def auth(db, when):
            db.execute("INSERT INTO ap_events(received_at,source_ip,ap_mac,category,kind,station_mac,interface,message) VALUES(?,?,?,?,?,?,?,?)",
                       (when, ips[0], "c4:3c:ea:e6:c8:40", "AUTH", "authenticated", MAC, "wlan1", "test"))
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_release_periods(id,started_at) VALUES(1,?)", (now-100000,))
            auth(db, now-90000)
        def mobile_page():
            return self.client.get("/wifi", base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.100"}).get_data(as_text=True)
        self.assertIn('name="mac" value="' + MAC + '"', mobile_page())
        preview = self.post("/ap-access/candidate-dismiss", mac=MAC, view="mobile")
        self.assertEqual(preview.status_code, 200)
        signed = html.unescape(re.search(r'name="confirmation" value="([^"]+)"', preview.get_data(as_text=True))[1])
        self.assertIn('name="mac" value="' + MAC + '"', mobile_page())
        self.post("/ap-access/candidate-dismiss", confirmation=signed+"x", view="mobile")
        self.assertIn('name="mac" value="' + MAC + '"', mobile_page())
        result = self.post("/ap-access/candidate-dismiss", confirmation=signed, view="mobile")
        self.assertEqual((result.status_code, result.location), (303, "/wifi"))
        with self.store.connection(write=True) as db:
            auth(db, now)
            db.execute("UPDATE ap_release_periods SET ended_at=? WHERE id=1", (now,))
        self.assertNotIn('name="mac" value="' + MAC + '"', mobile_page())
        self.assertEqual(len(self.rows("ap_events")), 2)
        self.assertEqual(self.rows("ap_jobs"), [])
        self.assertEqual(self.rows("ap_requests"), [])
        with self.store.connection(write=True) as db:
            auth(db, now+1)  # after restoration: not captured
            db.execute("INSERT INTO ap_release_periods(id,started_at) VALUES(2,?)", (now+2,))
            auth(db, now+3)
            db.execute("UPDATE ap_release_periods SET ended_at=? WHERE id=2", (now+4,))
            db.execute("DELETE FROM ap_events")  # source retention expiry
        self.assertIn('name="mac" value="' + MAC + '"', mobile_page())
        self.post("/ap-access/candidate-dismiss", confirmation=signed, view="mobile")
        self.assertIn('name="mac" value="' + MAC + '"', mobile_page())

    def test_migrate_existing_open_release_and_close_after_restore(self):
        from lan_monitor.store import timestamp
        from lan_monitor.ap_access import migrate_release_history
        from .test_buffalo import FakeAp
        now = timestamp()
        ips = tuple(AP_MODELS)
        worker = Jobs(self.store, ips)
        worker.enqueue_filter(0, 0, expected_last=0)
        job = worker.claim()
        with self.store.connection(write=True) as db:
            db.execute("DELETE FROM ap_release_migration")
            db.execute("INSERT INTO ap_filter_window VALUES(1,NULL,'active')")
            for ip in ips:
                db.execute("INSERT INTO ap_job_backups VALUES(?,?,?,?)", (job["id"], ip, now-100, '["02:00:00:00:16:02"]'))
            db.execute("UPDATE ap_jobs SET state='done',finished_at=? WHERE id=?", (now-30,job["id"]))
            db.execute("INSERT INTO ap_events(received_at,source_ip,ap_mac,category,kind,station_mac,interface,message) VALUES(?,?,?,?,?,?,?,?)",
                       (now-20, ips[0], "c4:3c:ea:e6:c8:40", "AUTH", "authenticated", MAC, "wlan1", "test"))
            migrate_release_history(db)
        self.assertEqual(self.rows("ap_release_periods")[0]["estimated"], 1)
        self.assertIsNone(self.rows("ap_release_periods")[0]["ended_at"])
        self.assertEqual(self.rows("ap_release_candidates")[0]["mac"], MAC)
        worker.enqueue_filter(1)
        worker.run(worker.claim(), {ip: FakeAp([OTHER]) for ip in ips})
        self.assertIsNotNone(self.rows("ap_release_periods")[0]["ended_at"])
        self.store.initialize()
        self.assertEqual(len(self.rows("ap_release_candidates")), 1)
