"""Bounded TCP presence checks on previously observed IPv4 neighbors."""

import ipaddress
import json
import time

from .lan_probe import open_tcp, private_address, remaining
from .scanner import ScanError, _run, normalize_mac

MAX_DEVICES = 4
MAX_PORTS = 2
SCAN_BUDGET = 2.5
OPERATION_TIMEOUT = 0.35
USABLE_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE"}


def _ip_json(args, deadline):
    output = _run(["/usr/sbin/ip", "-4", "-j", *args], min(OPERATION_TIMEOUT, remaining(deadline)), "補助検出")
    try:
        data = json.loads(output)
    except ValueError:
        raise ScanError("補助検出の近隣または経路情報を解析できません") from None
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ScanError("補助検出の近隣または経路情報の形式が不正です")
    return data


def read_neighbors(interface, deadline, ip=None):
    target = ["to", ip] if ip else []
    rows = _ip_json(["neigh", "show", *target, "dev", interface], deadline)
    neighbors = {}
    for row in rows:
        address = row.get("dst")
        if not isinstance(address, str) or (ip and address != ip):
            continue
        state = row.get("state")
        # Duplicate entries are ambiguous, including a duplicate flagged unreachable.
        if address in neighbors:
            neighbors[address] = None
            continue
        neighbors[address] = None
        if row.get("dev", interface) != interface or row.get("flags") or row.get("proxy"):
            continue
        states = [state] if isinstance(state, str) else state
        if not isinstance(states, list) or len(states) != 1 or not isinstance(states[0], str) or states[0] not in USABLE_STATES:
            continue
        address_mac = row.get("lladdr")
        if isinstance(address_mac, str):
            try:
                neighbors[address] = (normalize_mac(address_mac), states[0])
            except ValueError:
                pass
    return neighbors


def direct_route(interface, source, ip, deadline):
    routes = _ip_json(["route", "get", ip, "from", source, "oif", interface], deadline)
    if len(routes) != 1:
        return False
    route = routes[0]
    return (route.get("dst") in (ip, f"{ip}/32") and route.get("dev") == interface
            and route.get("type", "unicast") == "unicast" and not ({"gateway", "via", "nhid"} & route.keys()))


class AuxiliaryPresence:
    def __init__(self, config, store):
        self.config = config
        self.store = store
        self.last_candidate = ""
        self.port_offsets = {}

    def confirm(self, observations, path, now):
        deadline = time.monotonic() + SCAN_BUDGET
        interface, source = path
        found = {}
        try:
            owners = self.store.presence_owners(now)
            observed_ips = {ip for observation in observations.values() for ip in observation.ips}
            missing = {ip: mac for ip, mac in owners.items() if mac not in observations and ip not in observed_ips}
            if not missing:
                self.port_offsets.clear()
                return found

            candidates = {}
            neighbors = read_neighbors(interface, deadline)
            for ip, mac in sorted(missing.items()):
                neighbor = neighbors.get(ip)
                if (neighbor and neighbor[0] == mac and private_address(ip) and ip != source
                        and ipaddress.IPv4Address(ip) in self.config.network):
                    # Prefer an address that is already REACHABLE for a multihomed device.
                    if mac not in candidates or (neighbors[candidates[mac]][1] != "REACHABLE"
                                                 and neighbor[1] == "REACHABLE"):
                        candidates[mac] = ip

            ordered = sorted(candidates, key=lambda mac: (mac <= self.last_candidate, mac))
            self.port_offsets = {mac: offset for mac, offset in self.port_offsets.items() if mac in candidates}
            for mac in ordered[:MAX_DEVICES]:
                remaining(deadline)
                self.last_candidate = mac
                ip = candidates[mac]
                ports = dict.fromkeys([*self.store.known_tcp_ports(mac), *self.config.auxiliary_tcp_ports])
                ports = [port for port in ports if 1 <= port <= 65535 and port not in {8080, self.config.port}]
                if not ports or not direct_route(interface, source, ip, deadline):
                    continue
                start = self.port_offsets.get(mac, 0) % len(ports)
                for attempt in range(min(MAX_PORTS, len(ports))):
                    index = (start + attempt) % len(ports)
                    try:
                        with open_tcp(interface, source, ip, ports[index],
                                      min(deadline, time.monotonic() + OPERATION_TIMEOUT)):
                            pass
                    except OSError:
                        self.port_offsets[mac] = index + 1
                        continue
                    # A cached entry alone cannot renew presence. Require a fresh
                    # TCP handshake and a reachable, unchanged mapping on this link.
                    if read_neighbors(interface, deadline, ip).get(ip) == (mac, "REACHABLE"):
                        found[mac] = ip
                        self.port_offsets[mac] = index
                    break
        except (ScanError, TimeoutError):
            # Busy or unavailable iproute2 must not invalidate the completed ARP scan.
            pass
        return found
