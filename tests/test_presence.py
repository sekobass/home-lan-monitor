import json
import tempfile
import unittest
from collections import Counter
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from lan_monitor.config import NotificationConfig
from lan_monitor.lan_probe import Evidence
from lan_monitor.monitor import Monitor
from lan_monitor.presence import AuxiliaryPresence
from lan_monitor.scanner import Observation, ScanError, ScanResult
from lan_monitor.store import DETECTED_ARP, DETECTED_AUXILIARY, Store

from .test_monitor import A, B, config_at, observed

PATH = ("eth0", "192.168.3.55")
IP = "192.168.3.170"
SEEN = 1000


def neighbor(ip=IP, mac=A, state="REACHABLE", **fields):
    return {"dst": ip, "lladdr": mac.upper(), "state": [state], **fields}


def link_route(ip=IP, **fields):
    return {"dst": ip, "dev": PATH[0], **fields}


class PresenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.config = replace(config_at(Path(temp.name)), interval=60, mdns_enabled=False)
        self.store = Store(self.config.database)
        self.store.initialize()
        self.store.complete_scan(observed(A), SEEN, False, interval=60)
        self.presence = AuxiliaryPresence(self.config, self.store)
        self.now = SEEN + 60
        run = patch("lan_monitor.presence._run")
        tcp = patch("lan_monitor.presence.open_tcp", return_value=nullcontext())
        self.run = run.start()
        self.tcp = tcp.start()
        self.addCleanup(run.stop)
        self.addCleanup(tcp.stop)

    def kernel(self, *results):
        self.run.side_effect = [json.dumps(result) for result in results]

    def confirm(self, observations=None):
        return self.presence.confirm(observations or {}, PATH, self.now)

    def monitor(self, observations, notifications=False, sender=None):
        monitor = Monitor(self.config, NotificationConfig(notifications),
                          scanner=lambda _: ScanResult(observations, PATH), clock=lambda: self.now,
                          **({"sender": sender} if sender else {}))
        self.store.begin_monitor(self.now, notifications)
        return monitor

    def expire(self):
        for step in range(1, 16):
            self.store.complete_scan({}, SEEN + step * 60, False, interval=60)
        self.now = SEEN + 16 * 60
        self.assertEqual(self.store.device(A)["online"], 0)

    def test_validated_tcp_refreshes_last_seen_and_preserves_identity_and_approval(self):
        self.expire()
        self.store.save_device(A, "台所の端末", "台所", "", "保存済み")
        self.store.approval(A, True, self.now)
        self.kernel([neighbor(state="STALE")], [link_route()], [neighbor()])
        sender = Mock(return_value=(None, 0))
        monitor = self.monitor({}, notifications=True, sender=sender)
        monitor.investigator = Mock()
        self.assertTrue(monitor.tick())
        device = self.store.device(A)
        self.assertEqual((device["online"], device["last_seen"], device["last_seen_method"], device["misses"]),
                         (1, self.now, DETECTED_AUXILIARY, 0))
        self.assertEqual((device["name"], device["approved"], json.loads(device["ips"])), ("台所の端末", 1, [IP]))
        self.assertIn("補助検出", self.store.events("online")[0]["detail"])
        self.assertEqual(monitor.investigator.publish.call_args.args[:3], ({}, {}, set()))
        self.assertFalse(self.store.investigation_data()[1])
        self.assertEqual(self.store.enqueue_investigations([A], self.now, manual=True), 0)
        sender.assert_not_called()
        self.assertEqual(self.tcp.call_args.args[:4], (*PATH, IP, 4070))
        args = [call.args[0] for call in self.run.call_args_list]
        self.assertEqual(args[0][3:], ["neigh", "show", "dev", PATH[0]])
        self.assertEqual(args[1][3:], ["route", "get", IP, "from", PATH[1], "oif", PATH[0]])
        self.assertEqual(args[2][3:], ["neigh", "show", "to", IP, "dev", PATH[0]])

    def test_retained_cache_cannot_keep_powered_off_device_online(self):
        def old_cache(command, *_):
            rows = [link_route()] if "route" in command else [neighbor()]
            return json.dumps(rows)

        self.run.side_effect = old_cache
        self.assertTrue(self.monitor({}).tick())
        last_seen = self.now
        self.assertEqual(self.store.device(A)["last_seen_method"], DETECTED_AUXILIARY)
        self.tcp.reset_mock()
        self.tcp.side_effect = TimeoutError
        monitor = Monitor(self.config, NotificationConfig(False), scanner=lambda _: ScanResult({}, PATH),
                          clock=lambda: self.now)
        for step in range(1, 16):
            self.now = last_seen + step * 60
            self.assertTrue(monitor.tick())
            self.assertEqual(self.store.device(A)["online"], int(step < 15))
        device = self.store.device(A)
        self.assertEqual((device["last_seen"], device["last_seen_method"]), (last_seen, DETECTED_AUXILIARY))
        self.assertEqual(len(self.store.events("offline")), 1)
        self.assertEqual(self.tcp.call_count, 30)

    def test_known_arp_responder_needs_no_tcp_and_restores_arp_method(self):
        self.store.complete_scan({}, self.now, False, auxiliary={A: IP})
        self.now += 60
        monitor = self.monitor(observed(A))
        monitor.investigator = Mock()
        self.assertTrue(monitor.tick())
        self.assertEqual(monitor.investigator.publish.call_args.kwargs["reconnected"], {A})
        self.run.assert_not_called()
        self.tcp.assert_not_called()
        self.assertEqual(self.store.device(A)["last_seen_method"], DETECTED_ARP)

    def test_unconfirmed_known_owner_keeps_original_reconnect_notification_rule(self):
        self.expire()
        self.store.approval(A, True, self.now)
        self.store.approval(A, False, self.now)
        self.kernel([neighbor()], [link_route()], [neighbor()])
        sender = Mock(return_value=(None, 0))
        self.assertTrue(self.monitor({}, notifications=True, sender=sender).tick())
        self.assertEqual(sender.call_args.args[1]["kind"], "return")
        self.assertFalse(self.store.device(A)["approved"])
        self.assertEqual(self.store.events("new")[0]["occurred_at"], SEEN)

    def test_ip_reassignment_by_arp_blocks_both_tcp_and_a_late_auxiliary_write(self):
        new_arp = {B: Observation({IP}, "Example")}
        self.assertEqual(self.confirm(new_arp), {})
        self.tcp.assert_not_called()
        self.store.complete_scan(new_arp, self.now, False, auxiliary={A: IP})
        self.assertEqual(self.store.device(A)["last_seen"], SEEN)
        self.assertEqual(self.store.device(B)["last_seen_method"], DETECTED_ARP)
        self.now += 600
        self.kernel([neighbor()])
        self.assertEqual(self.confirm(), {})
        self.tcp.assert_not_called()
        self.store.complete_scan({}, self.now, False, auxiliary={A: IP})
        self.assertEqual(self.store.device(A)["last_seen"], SEEN)

    def test_mac_mismatch_before_or_after_connect_is_excluded(self):
        self.kernel([neighbor(mac=B)])
        self.assertEqual(self.confirm(), {})
        self.tcp.assert_not_called()
        self.kernel([neighbor()], [link_route()], [neighbor(mac=B)])
        self.assertEqual(self.confirm(), {})
        self.tcp.assert_called_once()
        self.assertEqual(self.store.device(A)["last_seen"], SEEN)

    def test_rejects_gateway_wrong_link_and_stale_or_missing_post_connection_entry(self):
        for snapshots in (
            ([neighbor()], [link_route(gateway="192.168.3.1")]),
            ([neighbor(dev="wlan0")],),
            ([neighbor(), neighbor(mac=B)],),
            ([neighbor(state="PERMANENT")],),
            ([neighbor()], [link_route()], [neighbor(state="STALE")]),
            ([neighbor()], [link_route()], []),
        ):
            with self.subTest(snapshots=snapshots):
                self.kernel(*snapshots)
                self.assertEqual(self.confirm(), {})

    def test_respects_known_tcp_ports_and_never_checks_reserved_services(self):
        self.assertEqual(self.store.enqueue_investigations([A], SEEN, manual=True), 1)
        job = self.store.claim_investigation(SEEN)
        self.store.finish_investigation(job, IP, SEEN, [
            Evidence("tcp", 5541, details={"TCP 接続を確認": "5541/TCP、8080/TCP、8888/TCP"}),
            Evidence("netbios", 137),
        ], "")
        self.kernel([neighbor()], [link_route()], [neighbor()])
        self.assertEqual(self.confirm(), {A: IP})
        self.assertEqual(self.tcp.call_args.args[3], 5541)

        self.presence.config = replace(self.config, auxiliary_tcp_ports=(8080, 8081))
        self.tcp.reset_mock()
        self.store.known_tcp_ports = lambda _: [8080, 8081]
        self.kernel([neighbor()])
        self.assertEqual(self.confirm(), {})
        self.tcp.assert_not_called()

    def test_caps_checks_and_rotates_across_unanswered_known_devices(self):
        macs = [f"00:00:00:00:00:{index:02x}" for index in range(20, 27)]
        peers = observed(*macs)
        self.store.complete_scan(peers, SEEN, False)
        entries = [neighbor(next(iter(device.ips)), mac) for mac, device in peers.items()]
        self.run.side_effect = lambda command, *_: json.dumps([link_route(command[5])] if "route" in command else entries)
        self.tcp.side_effect = ConnectionRefusedError
        self.assertEqual(self.confirm(), {})
        first = Counter(call.args[2] for call in self.tcp.call_args_list)
        self.assertEqual(sorted(first.values()), [2] * 4)
        self.tcp.reset_mock()
        self.assertEqual(self.confirm(), {})
        second = {call.args[2] for call in self.tcp.call_args_list}
        self.assertEqual(len(set(first) | second), 7)

    def test_port_rotation_reaches_a_known_port_beyond_the_per_scan_limit(self):
        self.run.side_effect = lambda command, *_: json.dumps([link_route()] if "route" in command else [neighbor()])
        self.store.known_tcp_ports = lambda _: [1111, 2222, 8888]

        def connect(_interface, _source, _ip, port, _deadline):
            if port != 8888:
                raise ConnectionRefusedError
            return nullcontext()

        self.tcp.side_effect = connect
        self.assertEqual(self.confirm(), {})
        self.assertEqual(self.confirm(), {A: IP})
        self.assertEqual(self.confirm(), {A: IP})
        self.assertEqual([call.args[3] for call in self.tcp.call_args_list], [1111, 2222, 8888, 8888])

    def test_neighbor_tool_failure_does_not_fail_successful_arp_or_send_new_notice(self):
        self.run.side_effect = ScanError("test")
        self.assertTrue(self.monitor({}).tick())
        self.assertEqual(self.store.device(A)["misses"], 1)
        self.assertIsNone(self.store.status()["scan_error"])

    def test_auxiliary_only_cannot_pass_final_check_for_inflight_investigation(self):
        self.assertEqual(self.store.enqueue_investigations([A], SEEN, manual=True), 1)
        job = self.store.claim_investigation(SEEN)
        self.assertTrue(self.store.investigation_target(job, IP, SEEN))
        self.store.complete_scan({}, self.now, False, auxiliary={A: IP})
        self.assertFalse(self.store.investigation_target(job, IP, self.now))
        self.store.finish_investigation(job, IP, self.now, [Evidence("http", 80, model="ignored")], "")
        self.assertFalse(self.store.investigation_data()[1])

    def test_migrates_existing_devices_as_arp_without_altering_history(self):
        self.store.save_device(A, "既存", "", "", "")
        self.store.approval(A, True, SEEN)
        with self.store.connection(write=True) as db:
            db.execute("ALTER TABLE devices DROP COLUMN last_seen_method")
        self.store.initialize()
        row = self.store.device(A)
        self.assertEqual((row["last_seen_method"], row["name"], row["approved"], row["last_seen"]),
                         (DETECTED_ARP, "既存", 1, SEEN))
        self.assertEqual(len(self.store.events("approve")), 1)

    def test_legacy_ip_without_owner_history_still_needs_an_unambiguous_mac(self):
        with self.store.connection(write=True) as db:
            db.execute("DELETE FROM mdns_ipv4_owners")
        self.kernel([neighbor()], [link_route()], [neighbor()])
        self.assertTrue(self.monitor({}).tick())
        self.assertEqual(self.store.device(A)["last_seen_method"], DETECTED_AUXILIARY)
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO devices (mac, ips, vendor, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
                       (B, json.dumps([IP]), "Example", SEEN, SEEN))
        self.assertEqual(self.confirm(), {})
        self.tcp.assert_called_once()
