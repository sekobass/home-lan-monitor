import csv
import html
import io
import json
import re
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from werkzeug.security import generate_password_hash

from lan_monitor.auth import Auth
from lan_monitor.investigation import Investigator
from lan_monitor.lan_probe import Endpoint, Evidence, identify
from lan_monitor.mdns import Profile
from lan_monitor.reported_names import ReportedName
from lan_monitor.store import Store, timestamp
from lan_monitor.web import create_app

from .test_investigation import description, spotify_response, ssdp_packet
from .test_monitor import A, B, C, config_at, observed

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
        for url in ("/scan", "/notifications/test", "/investigations/request", "/investigations/cancel",
                    "/devices/approval", f"/devices/{A}/approve"):
            self.assertEqual(self.request(url, "POST").status_code, 303)
        self.assertEqual(self.store.status()["scan_requested"], 0)
        self.assertEqual(self.store.device(A)["approved"], 0)

    def offline_for_deletion(self, *remaining):
        seen = self.store.device(B)["last_seen"]
        for delta in (300, 600, 900):
            self.store.complete_scan(observed(*remaining), seen + delta, False)
        return seen

    def deletion_preview(self, token, macs):
        response = self.request("/devices/delete", "POST", {"_csrf": token, "mac": macs})
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        match = re.search(r'name="confirmation" value="([^"]+)"', page)
        self.assertIsNotNone(match)
        return page, html.unescape(match[1])

    def test_delete_requires_login_csrf_and_confirmation(self):
        self.assertEqual(self.request("/devices/delete", "POST").status_code, 303)
        token = self.login()
        self.offline_for_deletion(A)
        self.assertEqual(self.request("/devices/delete", "POST", {"mac": B}).status_code, 400)
        self.assertEqual(self.request("/devices/delete", "GET").status_code, 405)
        page, signed = self.deletion_preview(token, [B, B, A])
        self.assertIn("1 台を削除する", page)
        self.assertIn(B, page)
        self.assertIsNotNone(self.store.device(B))
        self.assertEqual(self.request("/devices/delete", "POST", {"_csrf": token, "confirmation": signed + "x"}).status_code, 303)
        self.assertIsNotNone(self.store.device(B))
        self.assertEqual(self.request("/devices/delete", "POST", {"_csrf": token, "confirmation": signed}).status_code, 303)
        self.assertIsNone(self.store.device(B))
        self.assertIsNotNone(self.store.device(A))
        self.assertEqual(len(self.store.events("delete")), 1)
        self.assertIn(B, self.store.events("delete")[0]["detail"])
        self.assertEqual(self.request("/history?kind=delete").status_code, 200)

    def test_delete_bulk_skips_reconnected_or_approved_after_preview(self):
        token = self.login()
        now = self.store.device(B)["last_seen"]
        self.store.complete_scan(observed(A, B, C), now, False)
        self.offline_for_deletion()
        page, signed = self.deletion_preview(token, [A, B, C])
        self.assertIn("3 台を削除する", page)
        self.store.complete_scan(observed(A), now + 901, False)
        self.store.approval(B, True, now + 901)
        response = self.request("/devices/delete", "POST", {"_csrf": token, "confirmation": signed})
        self.assertEqual(response.status_code, 303)
        self.assertIsNotNone(self.store.device(A))
        self.assertIsNotNone(self.store.device(B))
        self.assertIsNone(self.store.device(C))
        self.assertEqual(len(self.store.events("delete")), 1)

    def test_delete_signed_preview_cannot_be_reused_after_reappearance(self):
        token = self.login()
        now = self.offline_for_deletion(A)
        _, signed = self.deletion_preview(token, [B])
        data = {"_csrf": token, "confirmation": signed}
        self.assertEqual(self.request("/devices/delete", "POST", data).status_code, 303)
        self.store.complete_scan(observed(A, B), now + 901, True)
        self.assertFalse(self.store.device(B)["approved"])
        self.assertEqual(len([r for r in self.store.events("new") if r["mac"] == B]), 1)
        for delta in (1201, 1501, 1801):
            self.store.complete_scan(observed(A), now + delta, False)
        self.assertFalse(self.store.device(B)["online"])
        self.assertEqual(self.request("/devices/delete", "POST", data).status_code, 303)
        self.assertIsNotNone(self.store.device(B))

    def test_bulk_approval_is_authenticated_idempotent_and_accepts_offline_devices(self):
        token = self.login()
        last_seen = self.store.device(B)['last_seen']
        for interval in (300, 600, 900):
            self.store.complete_scan(observed(A), last_seen + interval, False)
        self.assertFalse(self.store.device(B)["online"])
        data = {"mac": [A, B, B, "missing"], "action": "approve"}
        self.assertEqual(self.request("/devices/approval", "POST", data).status_code, 400)
        data["_csrf"] = token
        for _ in range(2):
            self.assertEqual(self.request("/devices/approval", "POST", data).status_code, 303)
        self.assertEqual(len(self.store.events("approve")), 2)
        self.assertEqual(self.store.device(B)["approved"], 1)
        data["action"] = "revoke"
        self.assertEqual(self.request("/devices/approval", "POST", data).status_code, 303)
        self.assertEqual(self.store.device(B)["approved"], 0)
        self.assertEqual(len(self.store.events("revoke")), 2)
        self.assertEqual(self.request("/investigations/request", "POST", {"_csrf": token, "mac": B}).status_code, 303)
        self.assertNotIn(B, self.store.investigation_data()[0])

    def test_auxiliary_presence_visible_in_online_filter_edit_and_csv_without_enrichment(self):
        token = self.login()
        ip = next(iter(observed(A)[A].ips))
        self.store.complete_scan(observed(B), timestamp() + 60, False, auxiliary={A: ip})
        dashboard = self.request("/?online=1").get_data(as_text=True)
        self.assertIn("補助オンライン", dashboard)
        self.assertIn("TCP と近隣キャッシュ", dashboard)
        self.assertIn('data-investigable="0"', dashboard.split(f'data-device-mac="{A}"', maxsplit=1)[1].split(">", 1)[0])
        edit = self.request(f"/devices/{A}/edit").get_data(as_text=True)
        self.assertIn("最終検出方法", edit)
        self.assertIn("TCP と近隣キャッシュ", edit)
        self.assertIn("補助オンライン", self.request("/devices.csv").data.decode("utf-8-sig"))
        self.assertEqual(self.request("/investigations/request", "POST", {"_csrf": token, "mac": A}).status_code, 303)
        self.assertNotIn(A, self.store.investigation_data()[0])

    def test_discovery_transports_to_auto_manual_sqlite_dashboard_edit_and_csv(self):
        self.login()
        extra = "00:11:22:33:44:dd"
        devices = observed(A, B, C, extra)
        ips = {mac: next(iter(record.ips)) for mac, record in devices.items()}
        now = timestamp()
        owners, _, new_macs, _ = self.store.complete_scan(devices, now, False)
        self.store.save_device(B, "既存ルーター", "廊下", "", "")
        profiles = {extra: Profile({}, (), ("_spotify-connect._tcp",), "不明", "不明", "不明", "不明", "低", (),
                                   spotify_endpoints=((ips[extra], 4070, "/spotifyConnect"),))}
        worker = Investigator(self.config, self.store, lambda: now)
        worker.publish(owners, profiles, new_macs, {mac: ("wlan0", str(self.config.host)) for mac in devices})
        self.assertEqual(self.store.enqueue_investigations([C], now, True), 1)
        worker.queue_automatic(worker.snapshot)
        port = 52869
        description_endpoint = Endpoint(port, "/simplecfg.xml")
        udp_packets = [(ssdp_packet(f"http://192.168.11.100:{port}/simplecfg.xml"), (ips[mac], 1900)) for mac in (B, C)]

        def http(interface, source, ip, endpoint, deadline, spotify=False):
            self.assertEqual(interface, "wlan0")
            if spotify:
                self.assertEqual((ip, endpoint), (ips[extra], Endpoint(4070, "/spotifyConnect")))
                return spotify_response(), ""
            self.assertIn(ip, {ips[B], ips[C]})
            self.assertEqual(endpoint, description_endpoint)
            xml = description("WSR-1166DHPL2" if ip == ips[B] else "WSR-1166DHPL")
            xml = xml.decode().replace("BUFFALO INC.", "Buffalo Technology (USA), Inc.")
            return ('<?xml version="1.0" encoding="Shift_JIS"?>' + xml).encode("cp932"), ""

        def netbios(_interface, _source, ip, _deadline):
            if ip == ips[A]:
                return identify("netbios", 137, clues=["LT-V200-ABCDEF"])
            raise TimeoutError

        with patch("lan_monitor.investigation.verify_owner", return_value=True), \
             patch("lan_monitor.investigation.query_netbios", side_effect=netbios), \
             patch("lan_monitor.lan_probe.socket.socket") as udp, \
             patch("lan_monitor.investigation.get_http", side_effect=http), \
             patch("lan_monitor.investigation.open_tcp", side_effect=ConnectionRefusedError):
            udp.return_value.__enter__.return_value.recvfrom.side_effect = udp_packets + [TimeoutError]
            for _ in devices:
                worker.execute(self.store.claim_investigation(now), worker.snapshot)

        states, evidence = self.store.investigation_data()
        models = {A: "LT-V200", B: "WSR-1166DHPL2", C: "WSR-1166DHPL", extra: "Echo Dot"}
        dashboard = self.request("/").get_data(as_text=True)
        exported = list(csv.DictReader(io.StringIO(self.request("/devices.csv").data.decode("utf-8-sig"))))
        for mac, model in models.items():
            self.assertEqual(states[mac]["outcome"], "identified")
            self.assertIn(model, {item["model"] for item in evidence[mac]})
            self.assertIn(model, self.request(f"/devices/{mac}/edit").get_data(as_text=True))
            start = dashboard.index(f'data-device-mac="{mac}"')
            self.assertIn(model, dashboard[start:dashboard.index("</tr>", start)])
            details = dashboard.index(f'id="device-details-{mac}"')
            self.assertIn(model, dashboard[details:dashboard.index("</tr>", details)])
            self.assertEqual(next(row for row in exported if row["MACアドレス"] == mac)["推定型式"], model)
        self.assertFalse(states[B]["manual"])
        self.assertTrue(states[C]["manual"])
        self.assertIn("BUFFALO WSR-1166DHPL2（既存ルーター）", dashboard)
        self.assertIn("リビング", dashboard)
        self.assertEqual(self.store.device(B)["name"], "既存ルーター")
        # A subsequent failed investigation retains the previous product in every view.
        now += 61
        self.store.complete_scan(devices, now, False)
        self.assertEqual(self.store.enqueue_investigations([B], now, True), 1)
        self.store.finish_investigation(self.store.claim_investigation(now), ips[B], now, [], "応答なし")
        self.assertIn("BUFFALO WSR-1166DHPL2（既存ルーター）", self.request("/").get_data(as_text=True))
        self.assertEqual(self.store.investigation_data()[0][B]["outcome"], "no_response")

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
        last_seen = self.store.device(B)['last_seen']
        for interval in (300, 600, 900):
            self.store.complete_scan(observed(A), last_seen + interval, False)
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
