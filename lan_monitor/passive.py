"""Conservative local IPv4 neighbor and DHCP client discovery."""
import ipaddress
import json
import logging
import socket
import struct
import threading
import time

from .oui import locally_administered, lookup
from .reported_names import safe_reported_name
from .scanner import Observation, ScanError, UNKNOWN, _run, normalize_mac

LOGGER = logging.getLogger(__name__)
ETH_P_IP = 0x0800
MAX_AGE = 20
DHCP_TTL = 120
MAX_DHCP = 512


def valid_mac(mac):
    return mac != "00:00:00:00:00:00" and not (int(mac[:2], 16) & 1)


def fresh_neighbors(rows, network, interface, source, observations):
    """Use only recently confirmed, unique, on-link IPv4 neighbors."""
    occupied = {ip for observation in observations.values() for ip in observation.ips}
    seen_ips = set()
    candidates = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            address = ipaddress.IPv4Address(row["dst"])
            ip = str(address)
        except (KeyError, ValueError, TypeError):
            continue
        if ip in seen_ips:
            candidates.pop(ip, None)
            continue
        seen_ips.add(ip)
        if (address not in network or address in (network.network_address, network.broadcast_address)
                or ip == source or ip in occupied or row.get("dev", interface) != interface
                or row.get("flags") or row.get("proxy")):
            continue
        state = row.get("state")
        age = row.get("confirmed")
        if state not in ("REACHABLE", ["REACHABLE"]) or type(age) is not int or not 0 <= age <= MAX_AGE:
            continue
        try:
            mac = normalize_mac(row["lladdr"])
        except (KeyError, TypeError, AttributeError, ValueError):
            continue
        if not valid_mac(mac) or mac in observations:
            continue
        candidates[ip] = mac
    found = {}
    for ip, mac in candidates.items():
        found.setdefault(mac, Observation()).ips.add(ip)
        found[mac].interfaces[ip] = {interface}
    return found


def parse_dhcp(packet, link_mac):
    """Return (MAC, safe hostname) for a directly observed DHCPv4 client request.
    Never treat requested addresses or server offers as allocated IPs.
    """
    if len(link_mac) != 6 or len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    ihl = (packet[0] & 15) * 4
    total, frag = struct.unpack_from("!HxxH", packet, 2)
    if ihl < 20 or total > len(packet) or total < ihl + 8 or frag & 0x3fff:
        return None
    sport, dport, length = struct.unpack_from("!HHH", packet, ihl)
    if (sport, dport) != (68, 67) or length < 248 or ihl + length > total:
        return None
    data = packet[ihl + 8:ihl + length]
    if (data[:3] != bytes((1, 1, 6)) or data[24:28] != bytes(4)
            or data[28:34] != link_mac or data[236:240] != bytes.fromhex("63825363")):
        return None
    mac = link_mac.hex(":")
    if not valid_mac(mac):
        return None
    options = {}
    pos = 240
    while pos < len(data):
        key = data[pos]
        pos += 1
        if key == 255:
            break
        if key == 0:
            continue
        if pos >= len(data):
            return None
        size = data[pos]
        pos += 1
        if pos + size > len(data):
            return None
        if key in (12, 53):
            if key in options:
                return None
            options[key] = data[pos:pos + size]
        pos += size
    else:
        return None
    if options.get(53) not in (b"\x01", b"\x03"):
        return None
    try:
        hostname = safe_reported_name(options.get(12, b"").decode("utf-8"))
    except UnicodeDecodeError:
        hostname = ""
    return mac, hostname


class PassiveDiscovery:
    """One bounded in-memory collector; no packet payloads or client IDs saved."""
    def __init__(self, config):
        self.config = config
        self.interface = None
        self.sock = None
        self.thread = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.pending = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(1)
        if self.sock:
            self.sock.close()
        self.sock = self.thread = self.interface = None
        with self.lock:
            self.pending.clear()

    def select(self, interface):
        if self.interface == interface and self.thread and self.thread.is_alive():
            return
        self.close()
        self.stop = threading.Event()
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
            self.sock.bind((interface, ETH_P_IP))
            self.sock.settimeout(0.5)
        except OSError:
            self.close()
            LOGGER.warning("DHCP 補助監視を開始できません")
            return
        self.interface = interface
        self.thread = threading.Thread(target=self._listen, daemon=True, name="dhcp-discovery")
        self.thread.start()

    def _listen(self):
        while not self.stop.is_set():
            try:
                packet, address = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if address[2] == getattr(socket, "PACKET_OUTGOING", 4):
                continue
            result = parse_dhcp(packet, address[4])
            if result:
                mac, name = result
                with self.lock:
                    old = self.pending.pop(mac, None)
                    self.pending[mac] = (int(time.time()), name or (old[1] if old else ""))
                    if len(self.pending) > MAX_DHCP:
                        self.pending.pop(next(iter(self.pending)))

    def collect(self, path, observations, now):
        interface, source = path
        self.select(interface)
        found = {}
        try:
            output = _run(["/usr/sbin/ip", "-4", "-s", "-j", "neigh", "show", "dev", interface],
                          2, "近隣キャッシュ取得")
            rows = json.loads(output)
            if not isinstance(rows, list):
                raise ValueError
            found = fresh_neighbors(rows, self.config.network, interface, source, observations)
            for mac, observation in found.items():
                observation.vendor = UNKNOWN if locally_administered(mac) else lookup(self.config.database, mac) or UNKNOWN
        except (ScanError, ValueError):
            LOGGER.warning("近隣キャッシュ補助検出をスキップ")
        with self.lock:
            dhcp = {mac: (seen, name) for mac, (seen, name) in self.pending.items()
                    if 0 <= now - seen <= DHCP_TTL}
            # Packets may arrive after the tick timestamp but before this lock.
            # Preserve them for the next completed scan instead of losing them.
            self.pending = {mac: record for mac, record in self.pending.items() if record[0] > now}
        return found, dhcp
