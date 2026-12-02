"""Regression coverage for owner-edited Amazon mDNS device names."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lan_monitor.auth import Auth
from lan_monitor.config import NotificationConfig
from lan_monitor.monitor import Monitor
from lan_monitor.scanner import UNKNOWN
from lan_monitor.store import Store
from lan_monitor.web import create_app

from .test_identification_refresh import identify, profile
from .test_mdns import browse, observation
from .test_monitor import A, config_at

REPORTED_IP = "192.168.3.8"
OWNER_NAME = "所有者名さん"


def amazon_name(value, **kwargs):
    return browse(host="192-168-3-8.local", service="_amzn-wplay._tcp", txt=f'"n={value}"', **kwargs)


class AmazonFriendlyNameTests(unittest.TestCase):
    def test_reported_fire_tv_stick_advertisement(self):
        output = [
            amazon_name("所有者名さんの 3番目の FireTVStick"),
            browse(host="192-168-3-8.local", service="_matterd._udp"),
        ]
        result = identify(output, "Amazon Technologies Inc.")
        self.assertEqual((result.name, result.maker, result.kind), ("Fire TV Stick", "Amazon", "ストリーミング端末"))
        self.assertEqual(result.confidence, "中")
        self.assertNotIn("所有者名", repr(result))
        self.assertNotIn("3番目", repr(result))

    def test_safe_catalog_names_and_models_with_spacing_and_unicode_variations(self):
        for advertised, expected_name, expected_model in (
            ("Fire TV Stick", "Fire TV Stick", UNKNOWN),
            ("FireTVStick", "Fire TV Stick", UNKNOWN),
            ("Fire TV Stick 4K", "Fire TV Stick", "Fire TV Stick 4K"),
            ("FireTVStick4K", "Fire TV Stick", "Fire TV Stick 4K"),
            ("Fire TV Stick 4K Max", "Fire TV Stick", "Fire TV Stick 4K Max"),
            ("FireTVStick4KMax", "Fire TV Stick", "Fire TV Stick 4K Max"),
            ("ＦｉｒｅＴＶＳｔｉｃｋ４ＫＭａｘ", "Fire TV Stick", "Fire TV Stick 4K Max"),
            ("Echo", "Echo", UNKNOWN),
            ("Echo Dot", "Echo", "Echo Dot"),
            ("EchoDot", "Echo", "Echo Dot"),
            ("Echo Show", "Echo Show", UNKNOWN),
            ("EchoShow", "Echo Show", UNKNOWN),
            ("EchoShow8", "Echo Show", "Echo Show 8"),
            ("Fire HD 10", "Fireタブレット", "Fire HD 10"),
            ("FireHD10", "Fireタブレット", "Fire HD 10"),
        ):
            with self.subTest(advertised=advertised):
                result = identify([amazon_name(f"所有者名さんの　３番目の　{advertised}")])
                self.assertEqual((result.name, result.model), (expected_name, expected_model))
                self.assertNotEqual(result.confidence, "高")

    def test_exact_product_takes_precedence_over_a_partial_model(self):
        result = identify([
            amazon_name("所有者名さんの FireTVStick4KMax"),
            amazon_name("FireTVStick4K"),
        ])
        self.assertEqual((result.name, result.model), ("Fire TV Stick", "Fire TV Stick 4K"))
        self.assertNotEqual(result.confidence, "高")

    def test_partial_matches_are_limited_to_amazon_n(self):
        for row in (
            browse(service="_example._tcp", host="opaque.local", txt='"n=所有者名さんの FireTVStick"'),
            browse(service="_amzn-wplay._tcp", host="opaque.local", txt='"model=所有者名さんの FireTVStick"'),
            browse(service="_amzn-wplay._tcp", host="opaque.local", txt='"account=所有者名さんの FireTVStick"'),
        ):
            self.assertEqual(identify([row]).name, UNKNOWN)

    def test_unrecognized_or_unsafe_labels_stay_unknown(self):
        for advertised in (
            "所有者名さんの 3番目",
            "myFireTVStick",
            "token_FireTVStick",
            "echoecho",
            "owner@example.test Fire TV Stick",
            "owner＠example.test Echo Dot",
            "https://example.test/EchoShow",
            "www.FireTVStick.example",
            "owner=FireTVStick",
            "&lt;img EchoShow&gt;",
            "X" * 160 + " FireTVStick",
        ):
            with self.subTest(advertised=advertised):
                self.assertEqual(identify([amazon_name(advertised)]).name, UNKNOWN)

    def test_conflicting_products_on_one_or_multiple_records_stay_unknown(self):
        for lines in (
            [amazon_name("所有者名さんの FireTVStick と EchoShow8")],
            [amazon_name("所有者名さんの EchoDot と Echo Show")],
            [amazon_name("FireTVStick"), amazon_name("所有者名さんの FireHD10")],
        ):
            result = identify(lines)
            self.assertEqual((result.name, result.model, result.kind), (UNKNOWN, UNKNOWN, UNKNOWN))
            self.assertIn("機器名の識別根拠が一致しません", result.evidence)

    def test_rescan_updates_an_existing_device_and_protects_the_reported_name(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config_at(Path(directory))
            store = Store(cfg.database)
            store.initialize()
            observations = {A: observation(REPORTED_IP, vendor="Amazon Technologies Inc.")}
            store.complete_scan(observations, 1000, True)
            store.save_device(A, "リビング", "一階", "視聴", "登録済み")
            store.approval(A, True, 1001)
            store.save_mdns_profiles({A: profile(maker="Amazon", confidence="中")}, 1001)
            store.finish_notification(store.due_notification(1002), 1002)
            store.begin_monitor(1300, True)
            label = f"{OWNER_NAME}の 3番目の FireTVStick"
            output = "\n".join((
                browse(ip=REPORTED_IP, host="192-168-3-8.local", service="_amzn-wplay._tcp",
                       txt=f'"n={label}" "token=secret-token-fixture"'),
                browse(ip=REPORTED_IP, host="192-168-3-8.local", service="_matterd._udp"),
            ))
            sender = Mock()
            monitor = Monitor(cfg, NotificationConfig(True), scanner=lambda _: observations, sender=sender,
                              clock=lambda: 1300)
            with patch("lan_monitor.mdns._command", return_value=output):
                with self.assertLogs("lan_monitor.monitor", level="INFO") as logs:
                    self.assertTrue(monitor.tick())
            sender.assert_not_called()
            device = store.device(A)
            self.assertEqual((device["name"], device["location"], device["purpose"], device["notes"], device["approved"]),
                             ("リビング", "一階", "視聴", "登録済み", 1))
            self.assertEqual(store.mdns_profile(A)["name"], "Fire TV Stick")
            self.assertEqual(store.mdns_profile(A)["observed_at"], 1300)
            self.assertEqual(len(store.events("new")), 1)
            self.assertEqual(len(store.events("approve")), 1)
            with store.connection() as db:
                stored = "\n".join(db.iterdump())
                self.assertEqual(db.execute("SELECT count(*) FROM devices").fetchone()[0], 1)

            app = create_app(cfg, Auth("test-only-session-secret-of-sufficient-length", "unused"))
            client = app.test_client()
            base = f"http://{cfg.host}:{cfg.port}"
            with client.session_transaction(base_url=base) as session:
                session["authenticated"] = True
            page = client.get("/", base_url=base, environ_overrides={"REMOTE_ADDR": "192.168.3.9"})
            self.assertEqual(page.status_code, 200)
            html = page.get_data(as_text=True)
            self.assertIn("Fire TV Stick（リビング）", html)
            self.assertEqual(store.reported_names()[A]["name"], label)
            self.assertIn(label, html)
            for output in (stored, "\n".join(logs.output), html):
                for private in ("secret-token-fixture", f"n={label}"):
                    self.assertNotIn(private, output)
            for output in (repr(store.mdns_profile(A)), "\n".join(logs.output)):
                self.assertNotIn(OWNER_NAME, output)
