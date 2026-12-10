import ipaddress
import json
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from lan_monitor.config import Config, NotificationConfig
from lan_monitor.monitor import Monitor, WorkerAlreadyRunning, notice_content, send_notice, worker_lock
from lan_monitor.scanner import UNKNOWN, Observation, ScanError, normalize_mac, parse_scan, scan
from lan_monitor.store import Store

A = "00:11:22:33:44:aa"
B = "00:11:22:33:44:bb"
C = "00:11:22:33:44:cc"
NETWORK = ipaddress.IPv4Network("192.168.3.0/24")
HOST = ipaddress.IPv4Address("192.168.3.55")
ARP_OUTPUT = """Interface: eth0, type: EN10MB, MAC: 00:11:22:33:44:aa, IPv4: 192.168.3.55
Starting arp-scan 1.10.0 with 256 hosts (https://github.com/royhills/arp-scan)
192.168.3.2\t00:11:22:33:44:AA\tExample Devices Inc.
192.168.3.2\t00:11:22:33:44:AA\tExample Devices Inc. (DUP: 2)
192.168.3.2\t00:11:22:33:44:CC\t(Unknown) (DUP: 3)
192.168.3.10\t00:11:22:33:44:aa\t(Unknown)
192.168.3.6\t00:11:22:33:44:BB\t(Unknown: locally administered)

10 packets received by filter, 0 packets dropped by kernel
Ending arp-scan 1.10.0: 256 hosts scanned in 1.859 seconds (137.71 hosts/sec). 3 responded
"""


def config_at(path):
    return Config(path / "monitor.sqlite3", path / "auth.json", NETWORK, "", 300, 60, HOST, 8081)


def observed(*macs):
    return {
        mac: Observation({f"192.168.3.{int(mac[-2:], 16)}"}, "Example Devices")
        for mac in macs
    }


class ScannerTests(unittest.TestCase):
    def test_normalizes_mac_and_rejects_invalid_mac(self):
        for mac in ("00:11:22:33:44:AA", " 00-11-22-33-44-AA ", "0011223344AA"):
            self.assertEqual(normalize_mac(mac), A)
        for mac in ("00:1:22:33:44:aa", "null", "11:22:33:44:55:GG"):
            with self.assertRaises(ValueError):
                normalize_mac(mac)

    def test_parses_vendor_duplicates_multiple_ips_and_ip_conflicts(self):
        result = parse_scan(ARP_OUTPUT, NETWORK)
        self.assertEqual(result[A], Observation({"192.168.3.2", "192.168.3.10"}, "Example Devices Inc."))
        self.assertEqual(result[B], Observation({"192.168.3.6"}, UNKNOWN))
        self.assertEqual(result[C], Observation({"192.168.3.2"}, UNKNOWN))

    def test_zero_responses_is_valid_with_complete_output(self):
        output = "0 packets received by filter, 0 packets dropped by kernel\nEnding arp-scan 1.10.0: 256 hosts scanned. 0 responded"
        self.assertEqual(parse_scan(output, NETWORK), {})

    def test_rejects_partial_malformed_or_dropped_results(self):
        for output in (
            ARP_OUTPUT.split("Ending")[0],
            ARP_OUTPUT.replace("3 responded", "4 responded"),
            ARP_OUTPUT.replace("0 packets dropped", "1 packets dropped"),
            ARP_OUTPUT.replace("192.168.3.2", "10.4.3.2"),
            ARP_OUTPUT.replace("00:11:22:33:44:AA", "invalid-mac"),
        ):
            with self.subTest(output=output), self.assertRaises(ScanError):
                parse_scan(output, NETWORK)

    def test_scans_only_selected_interface_and_includes_local_addresses(self):
        cfg = config_at(Path("/unused"))
        links = [
            {"ifname": name, "link_type": "ether", "flags": ["UP", "LOWER_UP"], "address": mac,
             "addr_info": [{"family": "inet6", "local": "fe80::1"}, {"family": "inet", "local": ip}]}
            for name, mac, ip in (("eth0", B, "192.168.3.50"), ("wlan0", A, "192.168.3.55"))
        ]
        for interface, expected in (("", "wlan0"), ("eth0", "eth0")):
            with patch("lan_monitor.scanner._run", side_effect=[json.dumps(links), ARP_OUTPUT]) as run:
                result = scan(replace(cfg, interface=interface))
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args_list[0].args[0], ["/usr/sbin/ip", "-j", "address", "show", "up"])
                self.assertEqual(run.call_args.args[0][:3], ["/usr/sbin/arp-scan", "--interface", expected])
                self.assertEqual(result[A].ips, {"192.168.3.2", "192.168.3.10", "192.168.3.55"})
                self.assertIn("192.168.3.50", result[B].ips)

    def test_timeout_exit_code_or_link_error_cannot_produce_a_successful_scan(self):
        cfg = config_at(Path("/unused"))
        links = json.dumps([{
            "ifname": "eth0", "link_type": "ether", "address": A, "flags": ["UP", "LOWER_UP"],
            "addr_info": [{"family": "inet", "local": str(HOST)}],
        }])
        for bad_result in (
            subprocess.TimeoutExpired("arp-scan", 60),
            subprocess.CompletedProcess([], 1, ARP_OUTPUT, ""),
            subprocess.CompletedProcess([], 0, ARP_OUTPUT, "WARNING: could not obtain an IP address"),
        ):
            with patch("lan_monitor.scanner.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, links, ""), bad_result,
            ]), self.assertRaises(ScanError):
                scan(cfg)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.config = config_at(Path(temp.name))
        self.store = Store(self.config.database)
        self.store.initialize()
        self.now = 1000
        self.store.begin_monitor(self.now, True)

    def apply(self, *macs):
        self.now += 300
        self.store.complete_scan(observed(*macs), self.now, notify=True)

    def notices(self):
        with self.store.connection() as db:
            return db.execute("SELECT * FROM notifications ORDER BY id").fetchall()

    def kinds(self):
        return [row["kind"] for row in self.notices()]

    def test_initial_registration_is_unapproved_and_notifies_once_after_restart(self):
        self.apply(A, B)
        self.assertEqual(self.kinds(), ["initial"])
        self.assertEqual(self.notices()[0]["initial_count"], 2)
        self.assertIn("2台", notice_content(self.notices()[0])[1])
        for mac in (A, B):
            row = self.store.device(mac)
            self.assertEqual((row["approved"], row["online"], row["first_seen"], row["last_seen"]), (0, 1, self.now, self.now))
        self.assertEqual(len(self.store.events("new")), 2)
        self.store = Store(self.config.database)
        self.store.initialize()
        self.store.begin_monitor(self.now + 1, True)
        self.apply(A, B)
        self.assertEqual(self.kinds(), ["initial"])
        self.assertEqual(self.store.status()["initialized"], 1)

    def test_empty_initial_scan_still_completes_initialization(self):
        self.apply()
        self.apply(A)
        self.assertEqual(self.kinds(), ["initial", "new"])
        self.assertEqual(self.notices()[0]["initial_count"], 0)

    def test_new_mac_is_registered_only_once(self):
        self.apply(A)
        self.apply(A, B)
        first = self.now
        self.apply(A, B)
        row = self.store.device(B)
        self.assertEqual((row["approved"], row["first_seen"], row["last_seen"]), (0, first, self.now))
        self.assertEqual(self.kinds(), ["initial", "new"])
        body = " ".join(notice_content(self.notices()[-1]))
        self.assertNotIn(B, body)
        self.assertNotIn("192.168", body)

    def test_approved_and_unconfirmed_reconnect_without_duplicate_notice(self):
        self.apply(A, B)
        self.store.approval(A, True, self.now)
        for count in range(1, 4):
            self.apply()
            self.assertEqual(self.store.device(A)["online"], int(count < 3))
            self.assertEqual(self.store.device(B)["online"], int(count < 3))
        self.apply(A, B)
        self.assertEqual(self.kinds(), ["initial"])
        self.assertEqual(self.store.device(A)["approved"], 1)
        self.assertEqual(self.store.device(B)["misses"], 0)
        self.assertEqual(len(self.store.events("online")), 2)
        self.assertEqual(len(self.store.events("offline")), 2)

    def test_revoke_requires_offline_then_returns_only_once(self):
        self.apply(A)
        self.assertTrue(self.store.approval(A, True, self.now))
        self.assertTrue(self.store.approval(A, False, self.now + 1))
        self.assertTrue(self.store.approval(A, False, self.now + 2))
        self.assertEqual(self.store.device(A)["approved"], 0)
        self.assertEqual(self.store.events("approve")[0]["occurred_at"], self.now)
        self.assertEqual([row["occurred_at"] for row in self.store.events("revoke")], [self.now + 1])
        for _ in range(4):
            self.apply(A)
        self.assertEqual(self.kinds(), ["initial"])
        for _ in range(2):
            for _ in range(3):
                self.apply()
            self.apply(A)
        self.assertEqual(self.kinds(), ["initial", "return"])

    def test_reapproval_cancels_return_notification(self):
        self.apply(A)
        for approved in (True, False, True):
            self.store.approval(A, approved, self.now)
        for _ in range(3):
            self.apply()
        self.apply(A)
        self.assertEqual(self.kinds(), ["initial"])

    def test_records_ip_sets_and_keeps_approval_and_vendor(self):
        self.apply(A)
        self.store.approval(A, True, self.now)
        self.store.complete_scan({A: Observation({"192.168.3.2", "192.168.3.10"})}, self.now + 1, True)
        row = self.store.device(A)
        self.assertEqual(json.loads(row["ips"]), ["192.168.3.2", "192.168.3.10"])
        self.assertEqual((row["approved"], row["vendor"]), (1, "Example Devices"))
        event = self.store.events("ip_changed")[0]
        self.assertEqual(json.loads(event["old_ips"]), ["192.168.3.170"])
        self.assertEqual(event["new_ips"], row["ips"])
        self.assertEqual(event["occurred_at"], self.now + 1)
        self.assertEqual(self.kinds(), ["initial"])

    def test_failed_scans_never_count_as_misses_or_initialize(self):
        failing = Mock(side_effect=ScanError("模擬タイムアウト"))
        worker = Monitor(self.config, NotificationConfig(False), scanner=failing, clock=lambda: self.now)
        worker.tick()
        self.assertEqual(self.store.status()["initialized"], 0)
        self.apply(A)
        self.apply()
        self.apply()
        for _ in range(4):
            worker.tick()
            self.now += 300
        row = self.store.device(A)
        self.assertEqual((row["online"], row["misses"]), (1, 2))
        self.assertEqual(len(self.store.events("scan_error")), 5)
        self.assertEqual(self.store.status()["scan_error"], "模擬タイムアウト")
        self.apply()
        self.assertEqual(self.store.device(A)["online"], 0)
        self.assertIsNone(self.store.status()["scan_error"])

    def test_minute_scans_require_fifteen_successful_misses_for_offline(self):
        config = replace(self.config, interval=60, mdns_enabled=False)
        scanner = Mock(return_value=observed(A))
        monitor = Monitor(config, NotificationConfig(False), scanner=scanner, clock=lambda: self.now)
        self.assertTrue(monitor.tick())
        self.now += 59
        self.assertFalse(monitor.tick())
        self.now += 1
        scanner.return_value = {}
        for misses in range(1, 15):
            self.assertTrue(monitor.tick())
            row = self.store.device(A)
            self.assertEqual((row["online"], row["misses"]), (1, misses))
            self.now += 60
        scanner.side_effect = ScanError("模擬スキャン失敗")
        with self.assertLogs("lan_monitor.monitor"):
            self.assertTrue(monitor.tick())
        self.assertEqual(self.store.device(A)["online"], 1)
        self.assertEqual(self.store.device(A)["misses"], 14)
        self.now += 60
        scanner.side_effect = None
        self.assertTrue(monitor.tick())
        self.assertEqual(self.store.device(A)["online"], 0)
        self.assertEqual(len(self.store.events("offline")), 1)

    def test_rapid_manual_scans_do_not_shorten_offline_window(self):
        self.store.complete_scan(observed(A), self.now, False, interval=60)
        for elapsed in range(1, 21):
            self.store.complete_scan({}, self.now + elapsed, False, interval=60)
        self.assertEqual(self.store.device(A)["online"], 1)
        self.store.complete_scan({}, self.now + 899, False, interval=60)
        self.assertEqual(self.store.device(A)["online"], 1)
        self.store.complete_scan({}, self.now + 900, False, interval=60)
        self.assertEqual(self.store.device(A)["online"], 0)

    def test_persisted_notification_failure_retries_with_backoff_after_restart(self):
        self.apply(A)
        # Set next scan in the future so this exercises notification scheduling.
        self.store.claim_scan(self.now, self.config.interval)
        self.store.complete_scan(observed(A), self.now, True)
        sender = Mock(side_effect=[("HTTP 503", 0), ("HTTP 429", 90), (None, 0)])
        worker = Monitor(self.config, NotificationConfig(True), sender=sender, clock=lambda: self.now)
        t0 = self.now
        worker.tick()
        self.assertEqual(self.notices()[0]["next_attempt"], t0 + 30)
        self.now += 29
        worker = Monitor(self.config, NotificationConfig(True), sender=sender, clock=lambda: self.now)
        worker.tick()
        self.assertEqual(sender.call_count, 1)
        self.now += 1
        worker.tick()
        self.assertEqual(self.notices()[0]["next_attempt"], self.now + 90)
        self.now += 90
        worker.tick()
        worker.tick()
        self.assertEqual(sender.call_count, 3)
        self.assertEqual(self.notices()[0]["sent_at"], self.now)
        self.assertEqual(len(self.store.events("notification_failed")), 2)
        self.assertEqual(len(self.store.events("notification_sent")), 1)
        self.assertIsNone(self.store.status()["notification_error"])

    def test_restart_keeps_metadata_approval_and_unprocessed_requests(self):
        self.apply(A)
        self.store.approval(A, True, self.now)
        self.store.save_device(A, "テスト機器", "リビング", "検証", "備考")
        self.store.request_scan()
        with sqlite3.connect(self.config.database) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        store = Store(self.config.database)
        store.initialize()
        self.assertEqual((store.device(A)["name"], store.device(A)["approved"]), ("テスト機器", 1))
        self.assertEqual(store.status()["scan_requested"], 1)

    def test_scheduled_and_manual_scans_coalesce_and_worker_lock_is_exclusive(self):
        with ThreadPoolExecutor(max_workers=4) as executor:
            queued = list(executor.map(lambda _: self.store.request_scan(), range(8)))
        self.assertEqual(sum(queued), 1)
        entered, finish = threading.Event(), threading.Event()

        def scan_slow(_):
            entered.set()
            if not finish.wait(5):
                raise RuntimeError("テストの待機時間を超過しました")
            return observed(A)

        scanner = Mock(side_effect=scan_slow)
        worker = Monitor(self.config, NotificationConfig(False), scanner=scanner, clock=lambda: self.now)
        with worker_lock(self.config.database):
            with ThreadPoolExecutor(max_workers=2) as executor:
                active = executor.submit(worker.tick)
                try:
                    self.assertTrue(entered.wait(5))
                    self.assertFalse(self.store.request_scan())
                    self.assertFalse(executor.submit(worker.tick).result(timeout=5))
                    with self.assertRaises(WorkerAlreadyRunning), worker_lock(self.config.database):
                        self.fail("二重起動を許可しました")
                finally:
                    finish.set()
                self.assertTrue(active.result(timeout=5))
        self.assertEqual(scanner.call_count, 1)
        self.assertEqual(self.store.status()["next_scan"], self.now + 300)

    def test_interrupted_scan_recovers_on_next_worker_start(self):
        self.assertTrue(self.store.claim_scan(self.now, 300))
        self.store.begin_monitor(self.now + 1, True)
        self.assertEqual(len(self.store.events("scan_error")), 1)
        self.assertEqual(self.store.status()["initialized"], 0)
        self.assertTrue(self.store.claim_scan(self.now + 1, 300))


class NotificationTests(unittest.TestCase):
    def test_https_payload_excludes_network_details(self):
        config = NotificationConfig(True, "https://ntfy.sh", "example-topic", "dummy-token")
        response = Mock(status=200)
        opener = Mock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock()
        with patch("lan_monitor.monitor.build_opener", return_value=opener):
            self.assertEqual(send_notice(config, {"kind": "new", "mac": A, "ip": str(HOST)}), (None, 0))
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://ntfy.sh/example-topic")
        self.assertEqual(req.get_header("Authorization"), "Bearer dummy-token")
        self.assertNotIn(A.encode(), req.data)
        self.assertNotIn(str(HOST).encode(), req.data)

    def test_http_errors_and_network_failures_do_not_leak_credentials(self):
        config = NotificationConfig(True, "https://ntfy.sh", "secret-topic", "dummy-token")
        opener = Mock()
        opener.open.side_effect = [
            HTTPError("https://ntfy.sh/secret-topic", 429, "limited", {"Retry-After": "120"}, None),
            URLError("failed URL https://ntfy.sh/secret-topic"),
        ]
        with patch("lan_monitor.monitor.build_opener", return_value=opener):
            self.assertEqual(send_notice(config, {"kind": "test"}), ("HTTP 429", 120))
            error, delay = send_notice(config, {"kind": "test"})
        self.assertNotIn("secret-topic", error)
        self.assertEqual(delay, 0)

    def test_non_https_or_credential_in_url_is_invalid(self):
        for server in ("http://ntfy.sh", "https://user:password@ntfy.sh", "https://ntfy.sh/path"):
            with patch.dict("os.environ", {"NTFY_ENABLED": "true", "NTFY_SERVER": server, "NTFY_TOPIC": "example"}):
                with self.assertRaises(ValueError):
                    NotificationConfig.from_environment()
