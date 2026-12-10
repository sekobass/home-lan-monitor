"""Read IPv4/MAC observations from a single local interface."""

import ipaddress
import json
import logging
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .config import INTERFACE
from .oui import locally_administered, lookup

UNKNOWN = "不明"
LOGGER = logging.getLogger(__name__)
FOOTER = re.compile(r"Ending arp-scan\b.*\b(\d+) responded\s*$")
PACKET_STATS = re.compile(r"\d+ packets received by filter, (\d+) packets dropped by kernel")


class ScanError(Exception):
    """An incomplete scan cannot be used to infer device absence."""


class ScanTimeout(ScanError):
    """A scan process exceeded its deadline."""


def normalize_mac(value):
    compact = value.strip().replace("-", ":")
    if re.fullmatch(r"[0-9a-fA-F]{12}", compact):
        compact = ":".join(compact[i:i + 2] for i in range(0, 12, 2))
    if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", compact):
        raise ValueError("無効な MAC アドレスです")
    return compact.lower()


@dataclass
class Observation:
    ips: set[str] = field(default_factory=set)
    vendor: str = UNKNOWN
    interfaces: dict[str, set[str]] = field(default_factory=dict)
    probe_path: tuple[str, str] | None = field(default=None, compare=False)


class ScanResult(dict):
    """ARP observations with the selected link, even when no peer replied."""

    def __init__(self, observations, probe_path):
        super().__init__(observations)
        self.probe_path = probe_path


def parse_scan(output, network):
    observations = {}
    expected_count = None
    for line in output.splitlines():
        if not line.strip():
            continue
        if expected_count is not None:
            raise ScanError("arp-scan の終了行の後に予期しない出力があります")
        if line.startswith(("Interface:", "Starting arp-scan ")):
            continue
        packet_stats = PACKET_STATS.fullmatch(line)
        if packet_stats:
            if int(packet_stats[1]):
                raise ScanError("arp-scan 中に受信パケットが破棄されました")
            continue
        footer = FOOTER.match(line)
        if footer:
            expected_count = int(footer[1])
            continue
        fields = line.strip().split(None, 2)
        try:
            ip, mac = ipaddress.IPv4Address(fields[0]), normalize_mac(fields[1])
            if ip not in network:
                raise ValueError
        except (IndexError, ValueError):
            raise ScanError("arp-scan の応答行を解析できません") from None
        vendor = fields[2] if len(fields) > 2 else UNKNOWN
        vendor = re.sub(r"\s+\(DUP:\s*\d+\)\s*$", "", vendor).strip()
        observation = observations.setdefault(mac, Observation())
        observation.ips.add(str(ip))
        if vendor and not vendor.lower().startswith(("(", "unknown")):
            observation.vendor = vendor[:200]
    # arp-scan's footer counts responding targets, excluding duplicate replies.
    responding_ips = {ip for device in observations.values() for ip in device.ips}
    if expected_count != len(responding_ips):
        raise ScanError("arp-scan が完全な結果を返しませんでした")
    return observations


def _run(args, timeout, label, allow_vendor_warnings=False):
    try:
        result = subprocess.run(
            args, capture_output=True, timeout=timeout, check=False,
            encoding="utf-8", errors="replace", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired:
        raise ScanTimeout(f"{label} がタイムアウトしました") from None
    except OSError:
        raise ScanError(f"{label} を実行できません") from None
    if result.returncode:
        if re.search(r"operation not permitted|permission denied|CAP_NET_RAW", result.stderr, re.I):
            raise ScanError(f"{label} の実行権限がありません（CAP_NET_RAW と systemd の設定を確認）")
        raise ScanError(f"{label} が異常終了しました（終了コード {result.returncode}）")
    for line in result.stderr.splitlines():
        if not line.strip():
            continue
        if allow_vendor_warnings and re.match(
            r"^WARNING: Cannot open (?:MAC/Vendor|IEEE OUI) file\b", line, re.I
        ):
            continue
        raise ScanError(f"{label} が警告またはエラーを返しました")
    return result.stdout


def scan(config):
    inventory = _run(["/usr/sbin/ip", "-j", "address", "show", "up"], 5, "インターフェース取得")
    try:
        candidates = []
        for link in json.loads(inventory):
            name = link["ifname"]
            if link["link_type"] != "ether" or not INTERFACE.fullmatch(name):
                continue
            if not {"UP", "LOWER_UP"}.issubset(link["flags"]):
                continue
            ips = {
                addr["local"] for addr in link["addr_info"]
                if addr["family"] == "inet" and ipaddress.IPv4Address(addr["local"]) in config.network
            }
            if ips:
                candidates.append((name, normalize_mac(link["address"]), ips))
    except (ValueError, KeyError, TypeError):
        raise ScanError("インターフェース情報を解析できません") from None
    eligible = [entry for entry in candidates if not config.interface or entry[0] == config.interface]
    if not eligible:
        raise ScanError("監視ネットワークに接続したインターフェースがありません")
    # Keep automatic selection stable and prefer the interface with the dashboard IP.
    name, _, source_ips = min(eligible, key=lambda entry: (str(config.host) not in entry[2], entry[0]))
    LOGGER.info("ARP 監視インターフェース=%s 設定=%s", name, "固定" if config.interface else "自動選択")
    source_ip = str(config.host) if str(config.host) in source_ips else min(source_ips, key=ipaddress.IPv4Address)
    command = ["/usr/sbin/arp-scan", "--interface", name]
    for option, paths in (
        ("--ouifile", ("/usr/share/arp-scan/ieee-oui.txt",)),
        ("--macfile", ("/etc/arp-scan/mac-vendor.txt", "/usr/share/arp-scan/mac-vendor.txt")),
    ):
        for path in paths:
            if Path(path).is_file():
                command.extend([option, path])
                break
    output = _run([*command, str(config.network)], config.timeout, "arp-scan", allow_vendor_warnings=True)
    observations = parse_scan(output, config.network)
    for observation in observations.values():
        observation.interfaces.update({ip: {name} for ip in observation.ips})
        observation.probe_path = (name, source_ip)
    for local_interface, local_mac, local_ips in candidates:
        observation = observations.setdefault(local_mac, Observation())
        observation.ips.update(local_ips)
        observation.probe_path = None
        for ip in local_ips:
            observation.interfaces.setdefault(ip, set()).add(local_interface)
    for mac, observation in observations.items():
        observation.vendor = UNKNOWN if locally_administered(mac) else lookup(config.database, mac) or observation.vendor
    return ScanResult(observations, (name, source_ip))


def verify_owner(config, interface, ip, mac, *, timeout=5):
    """Return True for a match, False for a different owner, or None for no reply."""
    output = _run(["/usr/sbin/arp-scan", "--interface", interface, "--retry=2", "--timeout=300", ip],
                  timeout, "詳細調査の ARP 確認", allow_vendor_warnings=True)
    observed = parse_scan(output, config.network)
    matched = set(observed) == {mac} and observed[mac].ips == {ip}
    if not matched:
        LOGGER.info("詳細調査の ARP 照合 interface=%s 結果=%s", interface, "応答なし" if not observed else "MAC不一致")
    return matched if observed else None
