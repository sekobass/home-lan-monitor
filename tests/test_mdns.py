import json
import sqlite3
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from lan_monitor.config import Config, InvestigationPolicy, NotificationConfig
from lan_monitor.mdns import BROWSE, RESOLVE, DiscoveryError, _command, discover, parse_browse
from lan_monitor.monitor import Monitor
from lan_monitor.scanner import UNKNOWN, Observation
from lan_monitor.store import SCHEMA, Store

from .test_monitor import A, B, C, config_at

PRIVATE_MAC = "02:11:22:33:44:dd"
IP = "192.168.3.101"
NEXT_IP = "192.168.3.102"


def browse(ip=IP, host="iPad.local", service="_companion-link._tcp", instance="Advertised", txt="", link="eth0", proto="IPv4"):
    escaped = "".join(f"\\{value:03d}" if not chr(value).isalnum() or value >= 128 else chr(value)
                      for value in instance.encode("utf-8"))
    return f"=;{link};{proto};{escaped};{service};local;{host};{ip};1234;{txt}"


def observation(ip=IP, link="eth0", vendor=UNKNOWN):
    return Observation({ip}, vendor, {ip: {link}})


class IdentificationTests(unittest.TestCase):
    def one_profile(self, output, *, mac=PRIVATE_MAC, ip=IP, vendor=UNKNOWN, reverse=""):
        cfg = config_at(Path("/unused"))
        with patch("lan_monitor.mdns._command", side_effect=[output, reverse]):
            return discover(cfg, {mac: observation(ip, vendor=vendor)}, {ip: mac}, {}, {mac}, 1000)[mac]

    def test_private_mac_ipad_uses_host_plus_companion_link(self):
        profile = self.one_profile(browse(), vendor="Sony Corporation")
        self.assertEqual((profile.name, profile.maker, profile.kind), ("iPad", "Apple", "タブレット"))
        self.assertEqual(profile.confidence, "中")
        self.assertEqual(profile.hostnames, ("ipad.local",))
        self.assertNotIn("MACメーカー情報", " ".join(profile.evidence))

    def test_sony_bravia_model_from_txt_and_service_instance(self):
        output = browse(host="television.local", service="_androidtvremote2._tcp",
                        instance="SONY BRAVIA KJ-49X8500C", txt='"model=KJ-49X8500C"')
        profile = self.one_profile(output)
        self.assertEqual((profile.name, profile.maker, profile.model, profile.kind),
                         ("SONY BRAVIA", "Sony", "KJ-49X8500C", "テレビ"))
        self.assertEqual(profile.confidence, "高")
        self.assertIn("_androidtvremote2._tcp", profile.services)

    def test_fire_tv_stick_and_unspecified_fire(self):
        output = browse(host="streaming.local", service="_amzn-wplay._tcp",
                        instance="Amazon Fire TV Stick (3)", txt='"model=Fire TV Stick 4K Max"')
        profile = self.one_profile(output)
        self.assertEqual((profile.name, profile.maker, profile.model), ("Fire TV Stick", "Amazon", "Fire TV Stick 4K Max"))
        output = browse(host="amazon-fire.local", service="_amzn-wplay._tcp", instance="Amazon Fire")
        self.assertEqual(self.one_profile(output).model, UNKNOWN)

    def test_raspberry_pi_via_batched_reverse_does_not_assume_model_from_hostname(self):
        profile = self.one_profile("", reverse=f"{IP}\traspberrypi2.local\n")
        self.assertEqual((profile.name, profile.maker, profile.model), ("Raspberry Pi", "Raspberry Pi", UNKNOWN))

    def test_unknown_and_capability_only_do_not_assert_manufacturer(self):
        for service in ("_occam._udp", "_googlecast._tcp", "_companion-link._tcp", "_amzn-wplay._tcp",
                        "_spotify-connect._tcp", "_matter._tcp", "_smb._tcp"):
            with self.subTest(service=service):
                profile = self.one_profile(browse(host="linux.local", service=service))
                self.assertEqual((profile.name, profile.maker, profile.model), (UNKNOWN, UNKNOWN, UNKNOWN))
                self.assertEqual(profile.services, (service,))

    def test_union_of_matching_links_and_deduplication(self):
        cfg = config_at(Path("/unused"))
        wired = browse(ip=IP, host="iPad.local")
        rows = "\n".join([
            wired, wired, browse(ip=IP, host="iPad.local", proto="IPv6"),
            browse(ip=NEXT_IP, host="IPAD.local", link="wlan0"),
            browse(ip="fe80::1", host="iPad.local", proto="IPv6", service="_smb._tcp"),
            browse(ip=IP, host="bravia.local", link="wlan0", instance="SONY BRAVIA"),
        ])
        device = Observation({IP, NEXT_IP}, UNKNOWN, {IP: {"eth0"}, NEXT_IP: {"wlan0"}})
        with patch("lan_monitor.mdns._command", return_value=rows) as command:
            result = discover(cfg, {PRIVATE_MAC: device}, {IP: PRIVATE_MAC, NEXT_IP: PRIVATE_MAC}, {}, set(), 1000)
        command.assert_called_once()
        self.assertEqual(command.call_args.args[0], BROWSE)
        self.assertEqual(list(result), [PRIVATE_MAC])
        profile = result[PRIVATE_MAC]
        self.assertEqual(profile.addresses, {IP: ("ipad.local",), NEXT_IP: ("ipad.local",)})
        self.assertEqual(profile.services, ("_companion-link._tcp",))
        self.assertEqual(profile.maker, "Apple")

    def test_wrong_interface_suppresses_unscoped_reverse_lookup(self):
        cfg = config_at(Path("/unused"))
        with patch("lan_monitor.mdns._command", return_value=browse(link="wlan0")) as command:
            self.assertEqual(discover(cfg, {A: observation()}, {IP: A}, {}, {A}, 1000), {})
        command.assert_called_once()

    def test_allowlist_drops_personal_names_credentials_and_invalid_rows(self):
        raw = browse(
            host="device.local", service="_androidtvremote2._tcp", instance="Alice; hello",
            txt='"fn=Alice" "access_token=secret;value" "pk=private-key" '
                '"model=credential iPad13,1" "md=KJ-49X8500C" "manufacturer=Sony"',
        )
        parsed = list(parse_browse(raw + "\n" + browse(host="<script>")))
        self.assertEqual(len(parsed), 1)
        profile = self.one_profile(raw)
        self.assertEqual((profile.maker, profile.model), ("Sony", "KJ-49X8500C"))
        for forbidden in ("Alice", "secret", "private-key", "credential", "iPad13,1"):
            self.assertNotIn(forbidden, repr(parsed) + repr(profile))

    def test_batched_reverse_prioritizes_new_mac_and_preserves_browse_on_timeout(self):
        cfg = config_at(Path("/unused"))
        with patch("lan_monitor.mdns._command", side_effect=[browse(), DiscoveryError("time limit")]) as command:
            result = discover(cfg, {A: observation(), B: observation(NEXT_IP)},
                              {IP: A, NEXT_IP: B}, {}, {B}, 1000)
        self.assertEqual(command.call_args.args[0], [RESOLVE, NEXT_IP])
        self.assertEqual(list(result), [A])

    def test_command_timeout_and_missing_binary(self):
        for argv in ([sys.executable, "-c", "import time; time.sleep(5)"], ["/absent/avahi-browse"]):
            with self.subTest(argv=argv), self.assertRaises(DiscoveryError):
                _command(argv, time.monotonic() + 0.3)


class MdnsPersistenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cfg = config_at(Path(temporary.name))
        self.store = Store(self.cfg.database)

    def collect(self, devices, lines, now=1000):
        owners, ignored, new_macs, _ = self.store.complete_scan(devices, now, True)
        with patch("lan_monitor.mdns._command", side_effect=[lines, ""]):
            result = discover(self.cfg, devices, owners, ignored, new_macs, now)
        if result:
            self.store.save_mdns_profiles(result, now)
        return result

    def test_upgrade_existing_database_and_keep_manual_metadata_approval_and_queue(self):
        with sqlite3.connect(self.cfg.database) as db:
            db.executescript(SCHEMA)
            db.execute("""INSERT INTO devices (mac, ips, vendor, first_seen, last_seen, approved, name, location, purpose, notes)
                          VALUES (?, ?, ?, 100, 900, 1, '台所のタブレット', '台所', '操作', '管理者のメモ')""",
                       (PRIVATE_MAC, json.dumps([IP]), UNKNOWN))
            db.execute("UPDATE monitor_status SET initialized = 1")
            db.execute("INSERT INTO events (occurred_at, kind, mac) VALUES (901, 'approve', ?)", (PRIVATE_MAC,))
            db.execute("INSERT INTO notifications (kind, mac, next_attempt) VALUES ('new', ?, 902)", (PRIVATE_MAC,))
        self.store.initialize()
        self.store.initialize()
        self.assertEqual(self.store.mdns_profiles(), {})
        self.collect({PRIVATE_MAC: observation()}, browse(txt='"access_token=secretValue"'))
        row = dict(self.store.device(PRIVATE_MAC))
        self.assertEqual((row["name"], row["location"], row["purpose"], row["notes"], row["approved"]),
                         ("台所のタブレット", "台所", "操作", "管理者のメモ", 1))
        self.assertEqual(self.store.events("approve")[0]["occurred_at"], 901)
        self.assertEqual(self.store.due_notification(1000)["next_attempt"], 902)
        profile = self.store.mdns_profiles()[PRIVATE_MAC]
        self.assertEqual(profile["name"], "iPad")
        self.assertNotIn("secretValue", repr(profile))
        with self.store.connection() as db:
            data = db.execute("SELECT data FROM mdns_profiles WHERE mac = ?", (PRIVATE_MAC,)).fetchone()[0]
            self.assertNotIn("access_token", data)

    def test_ip_change_refreshes_profile_and_reuse_does_not_carry_old_identity(self):
        self.store.initialize()
        self.collect({A: observation()}, browse(), 1000)
        self.collect({A: observation(NEXT_IP)}, browse(ip=NEXT_IP), 1300)
        # The latest saved profile now contains only the second address.
        self.assertEqual(list(self.store.mdns_profiles()[A]["addresses"]), [NEXT_IP])
        devices = {A: observation(NEXT_IP), B: observation()}
        cached = "\n".join([browse(ip=NEXT_IP), browse()])
        self.assertNotIn(B, self.collect(devices, cached, 1600))
        self.store = Store(self.cfg.database)
        self.assertNotIn(B, self.collect(devices, cached, 1900))
        self.assertNotIn(B, self.store.mdns_profiles())
        fresh = "\n".join([browse(ip=NEXT_IP), browse(host="bravia.local", instance="KJ-49X8500C")])
        self.assertEqual(self.collect(devices, fresh, 2200)[B].model, "KJ-49X8500C")
        self.assertEqual(self.store.device(B)["approved"], 0)
        self.assertEqual(len(self.store.events("ip_changed")), 1)

    def test_conflicting_arp_ownership_is_never_enriched(self):
        self.store.initialize()
        self.assertEqual(self.collect({A: observation(), B: observation()}, browse()), {})
        self.assertEqual(self.store.mdns_profiles(), {})

    def test_legacy_ip_reuse_is_quarantined_on_first_discovery_scan(self):
        with sqlite3.connect(self.cfg.database) as db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO devices (mac, ips, vendor, first_seen, last_seen) VALUES (?, ?, ?, 500, 800)",
                       (A, json.dumps([IP]), UNKNOWN))
        self.store.initialize()
        self.assertEqual(self.collect({B: observation()}, browse()), {})

    def test_failed_mdns_keeps_arp_state_notification_and_prior_identity(self):
        self.store.initialize()
        self.collect({A: observation()}, browse(), 1000)
        self.store.begin_monitor(1300, True)
        sender = Mock(return_value=(None, 0))
        worker = Monitor(self.cfg, NotificationConfig(True), scanner=lambda _: {A: observation(), B: observation(NEXT_IP)},
                         sender=sender, clock=lambda: 1300)
        with patch("lan_monitor.mdns._command", side_effect=DiscoveryError("Avahi の情報取得がタイムアウトしました")):
            with self.assertLogs("lan_monitor.monitor", "WARNING"):
                self.assertTrue(worker.tick())
        self.assertEqual(self.store.status()["last_scan"], 1300)
        self.assertIsNone(self.store.status()["scan_error"])
        self.assertEqual(self.store.device(B)["approved"], 0)
        self.assertEqual(self.store.mdns_profiles()[A]["observed_at"], 1000)
        sender.assert_called_once()
        self.assertEqual(self.store.due_notification(1305)["kind"], "new")

    def test_existing_config_defaults_to_mdns_and_can_disable_it(self):
        cfg = self.cfg.database.parent / "config.toml"
        text = (Path(__file__).resolve().parents[1] / "config.example.toml").read_text()
        cfg.write_text(text.replace("mdns_enabled = true\nmdns_timeout_seconds = 8\n", ""))
        loaded = Config.load(cfg)
        self.assertEqual((loaded.interval, loaded.port, loaded.mdns_enabled, loaded.mdns_timeout), (60, 8081, True, 8))
        with patch("lan_monitor.mdns._command") as command:
            self.assertEqual(discover(replace(loaded, mdns_enabled=False), {A: observation()}, {IP: A}, {}, set(), 1000), {})
        command.assert_not_called()

    def test_monitor_timing_defaults_and_overrides(self):
        cfg = self.cfg.database.parent / "config.toml"
        fields = (("interval_seconds", 120), ("offline_after_seconds", 480), ("auto_investigation_limit", 2),
                  ("investigation_failure_retry_seconds", 200), ("investigation_refresh_seconds", 7200),
                  ("investigation_reconnect_cooldown_seconds", 50))
        sample = (Path(__file__).resolve().parents[1] / "config.example.toml").read_text()
        keys = {key for key, _ in fields}
        legacy = "\n".join(line for line in sample.splitlines() if line.partition(" = ")[0] not in keys)
        cfg.write_text(legacy)
        loaded = Config.load(cfg)
        self.assertEqual((loaded.interval, loaded.offline_after, loaded.investigation), (60, 900, InvestigationPolicy()))
        overrides = "\n".join(f"{key} = {value}" for key, value in fields)
        cfg.write_text(legacy.replace("[monitor]", "[monitor]\n" + overrides))
        loaded = Config.load(cfg)
        self.assertEqual((loaded.interval, loaded.offline_after, loaded.investigation),
                         (120, 480, InvestigationPolicy(2, 200, 7200, 50)))
        cfg.write_text(legacy.replace("[monitor]", "[monitor]\nauto_investigation_limit = true"))
        with self.assertRaisesRegex(ValueError, "auto_investigation_limit"):
            Config.load(cfg)
