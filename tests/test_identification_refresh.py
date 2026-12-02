"""Regression tests for product hints, stored confidence, and card titles."""

import json
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from lan_monitor.auth import Auth
from lan_monitor.mdns import Profile, discover, parse_browse
from lan_monitor.scanner import UNKNOWN
from lan_monitor.store import Store
from lan_monitor.web import create_app

from .test_mdns import IP, NEXT_IP, browse, observation
from .test_monitor import A, config_at


def profile(name=UNKNOWN, maker=UNKNOWN, model=UNKNOWN, kind=UNKNOWN, confidence=UNKNOWN,
            host="device.local", services=("_companion-link._tcp",), evidence=("テストの取得根拠",)):
    return Profile({IP: (host,)}, (host,), services, name, maker, model, kind, confidence, evidence)


def identify(lines, vendor=UNKNOWN):
    cfg = config_at(Path("/unused"))
    with patch("lan_monitor.mdns._command", return_value="\n".join(lines)):
        return discover(cfg, {A: observation(vendor=vendor)}, {IP: A}, {}, set(), 1000)[A]


class ProductRefreshTests(unittest.TestCase):
    def test_fire_tv_stick_from_amazon_n_with_opaque_hostnames_and_escaped_spaces(self):
        first = browse(
            host="1848be8c41bb.local", service="_amzn-wplay._tcp",
            txt=r'"n=Amazon\032Fire\032TV\032Stick \0403\041" "token=never-store"',
        )
        second = browse(host="192-168-3-8.local", service="_matterd._udp", instance="リビング")
        result = identify([first, second], "Amazon Technologies Inc.")
        self.assertEqual((result.name, result.maker, result.kind, result.confidence),
                         ("Fire TV Stick", "Amazon", "ストリーミング端末", "高"))
        self.assertEqual(len(result.hostnames), 2)
        self.assertEqual(len(result.services), 2)
        self.assertNotIn("never-store", repr(result))

    def test_amazon_n_supports_japanese_and_fullwidth_names(self):
        output = browse(host="opaque.local", service="_amzn-wplay._tcp", txt='"n=ファイアーＴＶスティック（３）"')
        self.assertEqual(identify([output]).name, "Fire TV Stick")

    def test_echo_fire_tablet_and_fire_stick_use_product_evidence_not_service(self):
        for explicit, name, kind in (
            ("Echo", "Echo", "スマートスピーカー"),
            ("Amazon Echo Show 8", "Echo Show", "スマートディスプレイ"),
            ("Fire HD 10", "Fireタブレット", "タブレット"),
            ("Fire TV Stick", "Fire TV Stick", "ストリーミング端末"),
        ):
            with self.subTest(explicit=explicit):
                output = browse(host="opaque.local", service="_amzn-wplay._tcp", txt=f'"n={explicit}"')
                result = identify([output])
                self.assertEqual((result.name, result.kind), (name, kind))
        only_service = browse(host="opaque.local", service="_amzn-wplay._tcp")
        result = identify([only_service], "Amazon")
        self.assertEqual((result.maker, result.name, result.kind), ("Amazon", UNKNOWN, UNKNOWN))

    def test_inconsistent_direct_echo_and_fire_declarations_remain_unidentified(self):
        details = [
            browse(host="opaque.local", service="_amzn-wplay._tcp", txt='"n=Fire TV Stick"'),
            browse(host="opaque.local", service="_amzn-alexa._tcp", txt='"n=Echo Show"'),
        ]
        for order in (details, list(reversed(details))):
            result = identify(order)
            self.assertEqual((result.name, result.model, result.kind), (UNKNOWN, UNKNOWN, UNKNOWN))
            self.assertIn("機器名の識別根拠が一致しません", result.evidence)

    def test_explicit_txt_can_refine_a_generic_instance(self):
        generic = browse(host="opaque.local", service="_amzn-wplay._tcp", instance="Amazon Fire TV")
        explicit = browse(host="opaque.local", service="_amzn-alexa._tcp", txt='"n=Fire TV Stick 4K Max"')
        result = identify([generic, explicit])
        self.assertEqual((result.name, result.model), ("Fire TV Stick", "Fire TV Stick 4K Max"))

    def test_product_catalog_extracts_known_series_and_model_formats(self):
        cases = (
            ("iPhone15,2", "Apple", "iPhone"),
            ("MacBook Pro", "Apple", "Mac"),
            ("SONY Blu-ray BDP-S1500", "Sony", "SONY Blu-ray"),
            ("Raspberry Pi 3 Model B", "Raspberry Pi", "Raspberry Pi"),
            ("BUFFALO LinkStation LS210D", "BUFFALO", "BUFFALO LinkStation"),
            ("BUFFALO WSR-3200AX4S", "BUFFALO", "BUFFALO ルーター"),
            ("BUFFALO WAPM-2133TR", "BUFFALO", "BUFFALO アクセスポイント"),
            ("ReadyNAS RN214", "NETGEAR", "ReadyNAS"),
            ("Tapo C200", "TP-Link", "Tapoカメラ"),
            ("TP-Link Tapo P105", "TP-Link", "Tapoスマートプラグ"),
            ("SwitchBot Hub Mini", "SwitchBot", "SwitchBot Hub"),
            ("SwitchBot Plug Mini", "SwitchBot", "SwitchBot Plug Mini"),
            ("iRobot Roomba j7+", "iRobot", "Roomba"),
            ("Tuya Smart Home", "Tuya", "Tuyaスマートホーム機器"),
        )
        for value, maker, name in cases:
            with self.subTest(value=value):
                result = identify([browse(host="opaque.local", service="_example._tcp", txt=f'"model={value}"')])
                self.assertEqual((result.name, result.maker, result.confidence), (name, maker, "高"))
        mac = identify([browse(host="opaque.local", service="_example._tcp", txt='"model=MacBookPro18,1"')])
        self.assertEqual(mac.model, "MacBookPro18,1")

    def test_ambiguous_and_personal_txt_values_are_not_copied(self):
        row = browse(
            host="opaque.local", service="_amzn-wplay._tcp", instance='所有者の"<script>alert(1)</script>',
            txt='"n=alice@example.net Fire TV Stick" "key=Echo" "model=api_token=Mac" "fn=太郎" "account=alice"',
        )
        for value in (row, browse(host="opaque.local", service="_example._tcp", txt='"n=Fire TV Stick"')):
            result = identify([value])
            self.assertEqual((result.name, result.kind), (UNKNOWN, UNKNOWN))
            for forbidden in ("alice", "api_token", "太郎", "<script>"):
                self.assertNotIn(forbidden, repr(result) + repr(list(parse_browse(value))))


class RefreshPersistenceAndDisplayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cfg = config_at(Path(temp.name))
        self.store = Store(self.cfg.database)
        self.store.initialize()
        self.store.complete_scan({A: observation(vendor="Original LAN maker")}, 1000, True)
        self.app = create_app(self.cfg, Auth("test-only-session-secret-of-sufficient-length", "unused"))
        self.client = self.app.test_client()
        self.base = f"http://{self.cfg.host}:{self.cfg.port}"
        with self.client.session_transaction(base_url=self.base) as session:
            session["authenticated"] = True
            session["_csrf"] = "test-csrf"

    def request(self, path="/", **kwargs):
        return self.client.open(path, base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.3.9"}, **kwargs)

    def card(self):
        response = self.request()
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_additive_upgrade_from_a_profile_saved_by_previous_release(self):
        legacy = profile(maker="Amazon", confidence="中")
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO mdns_profiles VALUES (?, ?, ?)", (A, json.dumps(asdict(legacy)), 1000))
        self.store.save_device(A, "リビング", "1F", "視聴", "メモ")
        self.store.approval(A, True, 1001)
        self.assertIn("<h3>リビング</h3>", self.card())
        self.store.initialize()
        self.store.complete_scan({A: observation(vendor="Amazon Technologies Inc.")}, 1300, True)
        result = identify([browse(host="opaque.local", service="_amzn-wplay._tcp", txt='"n=Fire TV Stick"')])
        self.store.save_mdns_profiles({A: result}, 1301)
        self.assertIn("<h3>Fire TV Stick（リビング）</h3>", self.card())
        row = self.store.device(A)
        self.assertEqual((row["vendor"], row["name"], row["location"], row["purpose"], row["notes"], row["approved"],
                          row["first_seen"]), ("Original LAN maker", "リビング", "1F", "視聴", "メモ", 1, 1000))
        self.assertEqual(len(self.store.dashboard()[1]), 1)
        self.assertEqual(len(self.store.events("approve")), 1)
        self.assertEqual(len(self.store.events("new")), 1)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT kind FROM notifications").fetchone()[0], "initial")
            self.assertEqual(db.execute("SELECT count(*) FROM notifications").fetchone()[0], 1)

    def test_refresh_keeps_stronger_fields_distinguishes_dates_and_updates_network_details(self):
        old = profile("Fire TV Stick", "Amazon", "Fire TV Stick 4K", "ストリーミング端末", "高",
                      host="old.local", services=("_amzn-wplay._tcp",), evidence=("旧型式の根拠",))
        self.store.save_mdns_profiles({A: old}, 1000)
        self.store.complete_scan({A: observation(NEXT_IP)}, 1300, True)
        weaker = profile("Fire TV", "Amazon", UNKNOWN, "ストリーミング端末", "低",
                         host="new.local", services=(), evidence=("今回のホスト名",))
        weaker = replace(weaker, addresses={NEXT_IP: ("new.local",)})
        self.store.save_mdns_profiles({A: weaker}, 1301)
        effective = self.store.mdns_profile(A)
        self.assertEqual((effective["name"], effective["model"], effective["confidence"]),
                         ("Fire TV Stick", "Fire TV Stick 4K", "高"))
        self.assertEqual((effective["observed_at"], effective["field_sources"]["model"]["at"]), (1301, 1000))
        self.assertEqual((effective["hostnames"], effective["services"]), (["new.local"], ["_amzn-wplay._tcp"]))
        self.assertIn("保持中の推定型式", self.card())
        self.assertIn("今回の取得根拠", self.card())
        for seen in (1600, 1900, 2200):
            self.store.complete_scan({}, seen, True)
        self.assertEqual(self.store.device(A)["online"], 0)
        self.assertEqual(self.store.mdns_profile(A), effective)

    def test_unknown_fields_can_be_filled_then_equal_confidence_replaces_identity(self):
        unknown = profile(maker="Apple", confidence="中")
        self.store.save_mdns_profiles({A: unknown}, 1000)
        tablet = profile("iPad", "Apple", "iPad13,4", "タブレット", "中")
        self.store.save_mdns_profiles({A: tablet}, 1300)
        self.assertIn("<h3>iPad</h3>", self.card())
        phone = profile("iPhone", "Apple", UNKNOWN, "スマートフォン", "中")
        self.store.save_mdns_profiles({A: phone}, 1600)
        self.assertIn("<h3>iPhone</h3>", self.card())
        self.assertEqual(self.store.mdns_profile(A)["model"], UNKNOWN)

    def test_manual_display_composition_editing_and_template_escaping(self):
        self.assertIn("<h3>名称未設定</h3>", self.card())
        self.store.save_device(A, "寝室テレビ", "", "", "")
        self.assertIn("<h3>寝室テレビ</h3>", self.card())
        tablet = profile("iPad", "Apple", UNKNOWN, "タブレット", "高")
        for seen in (1000, 1300, 1600):
            self.store.save_mdns_profiles({A: tablet}, seen)
            self.assertIn("<h3>iPad（寝室テレビ）</h3>", self.card())
        self.assertEqual(self.store.device(A)["name"], "寝室テレビ")
        path = f"/devices/{A}/edit"
        edit = self.request(path).get_data(as_text=True)
        self.assertIn("自動識別名称", edit)
        self.assertIn("手動登録名称", edit)
        for manual, title in (("iPad", "iPad"), ("<script>alert(1)</script>", "iPad（&lt;script&gt;alert(1)&lt;/script&gt;）")):
            response = self.request(path, method="POST", data={"_csrf": "test-csrf", "name": manual})
            self.assertEqual(response.status_code, 303)
            card = self.card()
            self.assertIn(f"<h3>{title}</h3>", card)
            self.assertNotIn("<script>alert(1)</script>", card)

    def test_untrusted_profile_content_is_escaped_in_dashboard_detail(self):
        malicious = profile(host="<img src=x onerror=alert(1)>")
        self.store.save_mdns_profiles({A: malicious}, 1000)
        html = self.card()
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
