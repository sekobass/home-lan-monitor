import csv
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from lan_monitor.auth import Auth
from lan_monitor.config import NotificationConfig
from lan_monitor.mdns import DiscoveryError, discover
from lan_monitor.monitor import Monitor, notice_content
from lan_monitor.reported_names import safe_reported_name
from lan_monitor.store import Store
from lan_monitor.web import create_app

from .test_mdns import IP, NEXT_IP, browse, observation
from .test_monitor import A, B, C, config_at

EARLY_NAME = "あさの  １台目のFireTVStick"
LATE_NAME = "よるの２台目のFireTVStick"
SERVICES = "_amzn-wplay._tcp"


def amazon(ip, label):
    return browse(ip=ip, host=ip.replace(".", "-") + ".local", service=SERVICES, txt=f'"n={label}"')


class ReportedNameTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = config_at(Path(temporary.name))
        self.store = Store(self.config.database)
        self.store.initialize()
        self.observations = {A: observation(IP), B: observation(NEXT_IP)}

    def scan(self, lines, now, observations=None):
        observations = self.observations if observations is None else observations
        targets = self.store.complete_scan(observations, now, True)
        with patch("lan_monitor.mdns._command", return_value="\n".join(lines)):
            profiles = discover(self.config, observations, *targets, now)
        self.store.save_mdns_profiles(profiles, now)
        return profiles

    def client(self, authenticated=True):
        app = create_app(self.config, Auth("test-only-session-secret-of-sufficient-length", "unused"))
        client = app.test_client()
        self.base = f"http://{self.config.host}:{self.config.port}"
        if authenticated:
            with client.session_transaction(base_url=self.base) as session:
                session["authenticated"] = True
                session["_csrf"] = "test-csrf"
        return client

    def request(self, client, path="/", **kwargs):
        return client.open(path, base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.9"}, **kwargs)

    def test_same_model_names_are_preserved_independently_and_visible_only_to_authenticated_users(self):
        profiles = self.scan([amazon(IP, EARLY_NAME), amazon(NEXT_IP, LATE_NAME)], 1000)
        self.assertEqual({profile.name for profile in profiles.values()}, {"Fire TV Stick"})
        self.assertEqual(self.store.reported_names()[A]["name"], EARLY_NAME)
        self.assertEqual(self.store.reported_names()[B]["name"], LATE_NAME)
        self.assertEqual((self.store.device(A)["approved"], self.store.device(B)["approved"]), (0, 0))
        self.assertNotIn(EARLY_NAME, repr(self.store.mdns_profile(A)))
        self.assertNotIn(EARLY_NAME, repr(profiles[A]))
        self.store.save_device(A, "リビング", "", "", "")
        anonymous = self.client(False)
        for path in ("/", "/devices.csv"):
            response = self.request(anonymous, path)
            self.assertEqual(response.status_code, 303)
            self.assertNotIn(EARLY_NAME, response.get_data(as_text=True))
        html = self.request(self.client()).get_data(as_text=True)
        for text in (EARLY_NAME, LATE_NAME, "Fire TV Stick（リビング）", "TXT n（_amzn-wplay._tcp）", "名称の最終取得"):
            self.assertIn(text, html)

    def test_renames_and_retries_update_timestamp_without_changing_assets_or_notifications(self):
        self.scan([amazon(IP, EARLY_NAME)], 1000, {A: self.observations[A]})
        self.store.save_device(A, "手動名", "居間", "視聴", "備考")
        self.store.approval(A, True, 1001)
        worker = Monitor(self.config, NotificationConfig(False), scanner=lambda _: {A: self.observations[A]},
                         clock=lambda: 1300)
        self.store.begin_monitor(1300, False)
        with patch("lan_monitor.mdns._command", side_effect=DiscoveryError("mock timeout")):
            with self.assertLogs("lan_monitor.monitor", level="WARNING") as logs:
                self.assertTrue(worker.tick())
        self.assertNotIn(EARLY_NAME, "\n".join(logs.output))
        self.assertEqual(self.store.reported_names()[A]["observed_at"], 1000)
        self.scan([browse(ip=IP, host="temporary.local", service="_amzn-wplay._tcp")], 1400, {A: self.observations[A]})
        self.assertEqual(self.store.reported_names()[A]["name"], EARLY_NAME)
        self.assertEqual(self.store.reported_names()[A]["observed_at"], 1000)
        self.scan([amazon(IP, LATE_NAME)], 1600, {A: self.observations[A]})
        for now in (1900, 2200, 2500):
            self.store.complete_scan({}, now, True)
        self.assertEqual((self.store.reported_names()[A]["name"], self.store.reported_names()[A]["observed_at"]), (LATE_NAME, 1600))
        device = self.store.device(A)
        self.assertEqual((device["name"], device["approved"], device["online"]), ("手動名", 1, 0))
        queued = self.store.due_notification(2500)
        self.assertEqual(queued["kind"], "initial")
        self.store.finish_notification(queued, 2500)
        self.assertIsNone(self.store.due_notification(2505))
        for kind in ("initial", "new", "return", "test"):
            self.assertNotIn(LATE_NAME, repr(notice_content({"kind": kind, "initial_count": 1, "name": LATE_NAME})))

    def test_only_known_name_fields_and_device_instances_are_used(self):
        rows = [
            browse(ip=IP, host="tv.local", service="_googlecast._tcp", instance="別の名前", txt='"fn=寝室のテレビ" "token=ignore"'),
            browse(ip=NEXT_IP, host="nas.local", service="_smb._tcp", instance="共有サーバー"),
        ]
        self.scan(rows, 1000)
        names = self.store.reported_names()
        self.assertEqual((names[A]["name"], names[A]["source"]), ("寝室のテレビ", "TXT fn（_googlecast._tcp）"))
        self.assertEqual((names[B]["name"], names[B]["source"]), ("共有サーバー", "サービスインスタンス名（_smb._tcp）"))
        other = self.scan([browse(ip=IP, host="raspi-main.local", service="_example._tcp",
                                  instance="任意フィールド", txt='"n=未知の名前" "fn=未知の名前" "name=任意の名称"')], 1001, {A: self.observations[A]})
        self.assertEqual((other[A].reported_name.name, other[A].reported_name.source), ("raspi-main.local", "ホスト名"))

    def test_rejects_credentials_urls_email_and_xss_without_storing_raw_txt(self):
        bad = (
            "alice＠example.jp", "https://example.com/MyDevice", "www.example.jp", "api_key=hidden",
            "password: hidden", "password-hidden", "token123", "amzn1.ask.account.example", "tk_abcdefghijklmnop",
            "0123456789abcdef0123456789abcdef", "<script>alert(1)</script>", "x" * 257,
        )
        for value in bad:
            with self.subTest(value=value):
                self.assertEqual(safe_reported_name(value), "")
        self.assertEqual(safe_reported_name("台所\x00の\u200b 端末"), "台所の 端末")
        self.assertEqual(safe_reported_name("台" * 256), "台" * 256)
        self.scan([browse(ip=IP, host="192-168-3-101.local", service=SERVICES,
                          txt='"n=alice@example.jp" "auth=fixture-secret"')], 1000, {A: self.observations[A]})
        self.assertEqual(self.store.reported_names(), {})
        with self.store.connection(write=True) as db:
            dump = "\n".join(db.iterdump())
            self.assertNotIn("fixture-secret", dump)
            self.assertNotIn("alice@example.jp", dump)
            # Verify the rendering boundary even if a DBA imports untrusted data.
            db.execute("INSERT INTO device_reported_names VALUES (?, ?, ?, ?, ?)", (A, "<script>alert(1)</script>", "fixture", 3, 1000))
        client = self.client()
        for path in ("/", f"/devices/{A}/edit"):
            html = self.request(client, path).get_data(as_text=True)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_migration_can_run_twice_without_losing_legacy_data(self):
        self.store.complete_scan({A: self.observations[A]}, 1000, True)
        self.store.save_device(A, "既存の手動名", "居間", "視聴", "備考")
        self.store.approval(A, True, 1001)
        with self.store.connection(write=True) as db:
            db.execute("DROP TABLE device_reported_names")
        for _ in range(2):
            self.store.initialize()
        self.assertEqual(self.store.reported_names(), {})
        self.scan([amazon(IP, EARLY_NAME)], 1300, {A: self.observations[A]})
        device = self.store.device(A)
        self.assertEqual((device["name"], device["approved"], device["first_seen"]), ("既存の手動名", 1, 1000))
        self.assertEqual(len(self.store.events("approve")), 1)
        self.assertEqual(self.store.reported_names()[A]["name"], EARLY_NAME)

    def test_table_has_17_columns_and_reported_name_search_sort_and_filter(self):
        self.scan([amazon(IP, LATE_NAME), amazon(NEXT_IP, EARLY_NAME)], 1000)
        client = self.client()
        html = self.request(client, "/?sort=reported_name").get_data(as_text=True)
        self.assertEqual(html.count('scope="col"'), 17)
        self.assertLess(html.index('data-column-heading="mac"'), html.index('data-column-heading="reported_name"'))
        self.assertLess(html.index('data-column-heading="reported_name"'), html.index('data-column-heading="maker"'))
        self.assertLess(html.index(EARLY_NAME), html.index(LATE_NAME))
        self.assertIn('data-column-heading="reported_name" aria-sort="ascending"', html)
        html = self.request(client, "/?sort=reported_name&direction=desc").get_data(as_text=True)
        self.assertLess(html.index(LATE_NAME), html.index(EARLY_NAME))
        for key in ("q", "filter_reported_name"):
            html = self.request(client, "/?" + urlencode({key: "あさの"})).get_data(as_text=True)
            self.assertIn(EARLY_NAME, html)
            self.assertNotIn(LATE_NAME, html)

    def test_csv_opt_in_requires_a_checked_field_and_csrf(self):
        self.scan([amazon(IP, EARLY_NAME), amazon(NEXT_IP, LATE_NAME)], 1000)
        client = self.client()
        without_opt_in = (
            self.request(client, "/devices.csv"),
            self.request(client, "/devices.csv?include_reported_name=1"),
            self.request(client, "/devices.csv", method="POST", data={"_csrf": "test-csrf"}),
        )
        for response in without_opt_in:
            self.assertEqual(response.status_code, 200)
            text = response.data.decode("utf-8-sig")
            self.assertNotIn("機器申告名称", text)
            self.assertNotIn(EARLY_NAME, text)
        self.assertEqual(self.request(client, "/devices.csv", method="POST",
                                     data={"include_reported_name": "1"}).status_code, 400)
        response = self.request(client, "/devices.csv?" + urlencode({"filter_reported_name": "あさの"}),
                                method="POST", data={"_csrf": "test-csrf", "include_reported_name": "1"})
        rows = list(csv.reader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual(rows[0][5], "機器申告名称")
        self.assertEqual(rows[1][5], EARLY_NAME)
        self.assertEqual(len(rows), 2)

    def test_initial_sort_prioritizes_unapproved_then_online_then_numeric_ip(self):
        approved = "02:11:22:33:44:55"
        observations = {
            A: observation("192.168.3.10"), B: observation("192.168.3.2"),
            C: observation("192.168.3.3"), approved: observation("192.168.3.1"),
        }
        self.store.complete_scan(observations, 1000, True)
        self.store.approval(approved, True, 1001)
        del observations[C]
        for now in (1300, 1600, 1900):
            self.store.complete_scan(observations, now, True)
        client = self.client()
        for path, expected in (("/", [B, A, C, approved]), ("/?sort=ip&direction=asc", [approved, B, C, A])):
            html = self.request(client, path).get_data(as_text=True)
            positions = [html.index(f'data-device-mac="{mac}"') for mac in expected]
            self.assertEqual(positions, sorted(positions))
        self.assertIn(f'class="device unapproved offline" data-device-mac="{C}"', html)
        self.assertIn('data-confirm="この機器を承認しますか？"', html)
        self.assertIn('data-confirm="この機器の承認を解除しますか？"', html)

    def test_csv_matches_table_columns_and_supports_all_and_filtered_scopes(self):
        self.scan([amazon(IP, "所有者の FireTVStick4KMax"), amazon(NEXT_IP, LATE_NAME)], 1000)
        self.store.save_device(A, "リビング", "", "", "")
        client = self.client()
        filter_query = urlencode({"filter_reported_name": "所有者"})
        path = "/devices.csv?" + filter_query
        default = self.request(client, path)
        filtered = list(csv.DictReader(io.StringIO(default.data.decode("utf-8-sig"))))
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["名称"], "Fire TV Stick（リビング）")
        self.assertEqual(filtered[0]["推定型式"], "Fire TV Stick 4K Max")
        self.assertEqual(filtered[0]["機器種別"], "ストリーミング端末")
        self.assertEqual(filtered[0]["識別確度"], "中")
        self.assertNotIn("機器申告名称", filtered[0])
        self.assertNotIn("操作", filtered[0])
        all_devices = self.request(client, path, method="POST",
                                   data={"_csrf": "test-csrf", "scope": "all", "include_reported_name": "1"})
        self.assertIn("home-lan-devices-all.csv", all_devices.headers["Content-Disposition"])
        exported = list(csv.DictReader(io.StringIO(all_devices.data.decode("utf-8-sig"))))
        self.assertEqual({row["機器申告名称"] for row in exported}, {"所有者の FireTVStick4KMax", LATE_NAME})
