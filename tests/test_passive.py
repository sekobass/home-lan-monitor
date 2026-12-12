import ipaddress
import struct
import tempfile
import unittest
from pathlib import Path

from lan_monitor.passive import fresh_neighbors, parse_dhcp
from lan_monitor.scanner import Observation
from lan_monitor.store import Store, DETECTED_NEIGHBOR, DETECTED_DHCP, DETECTED_ARP

MAC = "02:00:00:00:00:71"
OTHER = "02:00:00:00:00:72"
IP = "192.168.99.71"
NETWORK = ipaddress.IPv4Network("192.168.99.0/24")


def request(mac=MAC, name=b"Android", message=3):
    raw_mac = bytes.fromhex(mac.replace(":", ""))
    data = bytearray(240)
    data[:3] = bytes((1, 1, 6))
    data[28:34] = raw_mac
    data[236:240] = bytes.fromhex("63825363")
    data.extend(bytes((53, 1, message, 12, len(name))) + name + b"\xff")
    udp = struct.pack("!HHHH", 68, 67, len(data) + 8, 0) + data
    header = bytearray(20)
    header[0] = 0x45
    header[9] = 17
    struct.pack_into("!H", header, 2, len(udp) + 20)
    return bytes(header + udp), raw_mac


class PassiveTests(unittest.TestCase):
    def test_dhcp_request_and_invalid_or_sensitive_names(self):
        self.assertEqual(parse_dhcp(*request()), (MAC, "Android"))
        self.assertEqual(parse_dhcp(*request(name=b"password=secret")), (MAC, ""))
        self.assertIsNone(parse_dhcp(*request(message=2)))
        packet, mac = request()
        self.assertIsNone(parse_dhcp(packet[:-2], mac))
        self.assertIsNone(parse_dhcp(packet, b"\x00" * 6))

    def test_neighbor_freshness_and_conflicts(self):
        row = dict(dst=IP, dev="eth0", lladdr=MAC, state=["REACHABLE"], confirmed=2)
        def get(rows, observations=None):
            return fresh_neighbors(rows, NETWORK, "eth0", "192.168.99.55", observations or {})
        self.assertEqual(get([row])[MAC].ips, {IP})
        for change in (dict(state=["STALE"]), dict(state=["FAILED"]), dict(confirmed=21),
                       dict(confirmed=None), dict(dev="wlan0"), dict(flags=["proxy"])):
            self.assertEqual(get([{**row, **change}]), {})
        self.assertEqual(get([row, {**row, "lladdr": OTHER}]), {})
        self.assertEqual(get([row], {OTHER: Observation({IP})}), {})

    def test_store_dhcp_does_not_claim_ip_or_renew_presence(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "monitor.sqlite3")
            store.initialize()
            store.complete_scan({}, 1000, False, dhcp={MAC: (999, "Android")})
            device = store.device(MAC)
            self.assertEqual((device["ips"], device["online"], device["last_seen_method"]),
                             ("[]", 0, DETECTED_DHCP))
            self.assertEqual(store.reported_name(MAC)["name"], "Android")
            store.complete_scan({}, 1060, False, neighbors={MAC: Observation({IP})})
            device = store.device(MAC)
            self.assertEqual((device["online"], device["last_seen_method"]), (1, DETECTED_NEIGHBOR))
            self.assertEqual(store.enqueue_investigations([MAC], 1060, manual=True), 0)
            store.complete_scan({}, 1120, False, dhcp={MAC: (1119, "Android")})
            self.assertEqual(store.device(MAC)["last_seen"], 1060)
            store.complete_scan({MAC: Observation({IP})}, 1180, False)
            self.assertEqual(store.device(MAC)["last_seen_method"], DETECTED_ARP)
