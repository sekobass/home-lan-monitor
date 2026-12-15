import tempfile
import unittest
from pathlib import Path

from lan_monitor.ap_access import ApAccess, normalize_mac, parse_packet
from lan_monitor.store import Store


def packet(event, category="AUTH", mac="00:71:47:E4:4C:FB"):
    return f"[02:11:22:33:44:55] AP021122334455 {category}: wlan1-va1 {event}: {mac}".encode()


class ApAccessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "test.sqlite3")
        self.store.initialize()
        self.access = ApAccess(self.store, ("192.168.3.16", "192.168.3.17"))
        self.mac = "00:71:47:e4:4c:fb"

    def test_parse_and_filter(self):
        parsed = parse_packet(packet("set key done in WPA2PSK"))
        self.assertEqual(parsed[2:5], ("authenticated", self.mac, "wlan1-va1"))
        self.assertIsNone(parse_packet(b"not a buffalo log"))
        self.assertFalse(self.access.record("192.168.3.18", packet("set key done in WPA2PSK"), 100))

    def test_last_ap_and_disconnect(self):
        self.access.record("192.168.3.16", packet("set key done in WPA2PSK"), 100)
        self.access.record("192.168.3.17", packet("set key done in WPA2PSK"), 110)
        self.access.record("192.168.3.16", packet("had disassociated", "WIRELESS"), 120)
        last = self.access.latest(120)[self.mac]
        self.assertEqual(last["source_ip"], "192.168.3.17")
        self.assertFalse(last["disconnected"])
        self.access.record("192.168.3.17", packet("had deauthenticated", "WIRELESS"), 130)
        self.assertTrue(self.access.latest(130)[self.mac]["disconnected"])
        self.assertEqual(self.access.latest(31*86400), {})
        self.assertEqual(self.store.dashboard()[1], [])

    def test_requests_separate_from_inventory(self):
        self.access.set_request(self.mac, "Fire", 1, 100)
        self.access.confirm(self.mac, "192.168.3.16", 1, 101)
        self.access.set_request(self.mac, "Fire", 1, 102)
        self.assertEqual(len(self.access.requests()[1]), 1)
        self.access.set_request(self.mac, "Fire", 0, 103)
        self.assertEqual(self.access.requests()[1], {})
        self.assertEqual(self.access.requests()[0][0]["desired"], 0)
        self.assertEqual(self.store.dashboard()[1], [])
        with self.assertRaises(ValueError):
            self.access.confirm(self.mac, "192.168.3.18", 1, 104)

    def test_mac_validation(self):
        self.assertEqual(normalize_mac("8E-9F-BB-E0-8D-E1"), "8e:9f:bb:e0:8d:e1")
        for value in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "bad"):
            with self.assertRaises(ValueError):
                normalize_mac(value)
