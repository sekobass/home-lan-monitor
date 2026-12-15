"""Configuration shared by the two services."""

import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

INTERFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}")


@dataclass(frozen=True)
class InvestigationPolicy:
    auto_limit: int = 4
    failure_retry: int = 300
    refresh_interval: int = 86400
    reconnect_cooldown: int = 60


@dataclass(frozen=True)
class Config:
    database: Path
    auth_file: Path
    network: ipaddress.IPv4Network
    interface: str
    interval: int
    timeout: int
    host: ipaddress.IPv4Address
    port: int
    mdns_enabled: bool = True
    mdns_timeout: int = 8
    enhanced_discovery: bool = True
    offline_after: int = 900
    investigation: InvestigationPolicy = InvestigationPolicy()
    auxiliary_presence: bool = True
    auxiliary_tcp_ports: tuple[int, ...] = (4070, 443, 80)
    ap_sources: tuple[str, ...] = ()

    @classmethod
    def load(cls, path):
        path = Path(path).resolve()
        with path.open("rb") as file:
            data = tomllib.load(file)
        monitor = data["monitor"]
        web = data["web"]
        network = ipaddress.IPv4Network(monitor["network"])
        host = ipaddress.IPv4Address(web["host"])
        interface = monitor.get("interface", "")
        interval = monitor.get("interval_seconds", 60)
        timeout = monitor.get("timeout_seconds", 60)
        offline_after = monitor.get("offline_after_seconds", 900)
        mdns_enabled = monitor.get("mdns_enabled", True)
        mdns_timeout = monitor.get("mdns_timeout_seconds", 8)
        enhanced_discovery = monitor.get("enhanced_discovery", True)
        auxiliary_presence = monitor.get("auxiliary_presence", True)
        auxiliary_tcp_ports = monitor.get("auxiliary_tcp_ports", [4070, 443, 80])
        port = web.get("port", 8081)
        if (
            not any(network.subnet_of(block) for block in (
                ipaddress.IPv4Network("10.0.0.0/8"),
                ipaddress.IPv4Network("172.16.0.0/12"),
                ipaddress.IPv4Network("192.168.0.0/16"),
                ipaddress.IPv4Network("127.0.0.0/8"),
            ))
            or network.num_addresses > 4096
            or host not in network
            or host in (network.network_address, network.broadcast_address)
            or not isinstance(interface, str)
            or (interface and not INTERFACE.fullmatch(interface))
            or type(interval) is not int or not 5 <= interval <= 86400
            or type(timeout) is not int or not 1 <= timeout <= 300
            or type(offline_after) is not int or not 5 <= offline_after <= 604800
            or type(mdns_enabled) is not bool
            or type(mdns_timeout) is not int or not 1 <= mdns_timeout <= 15
            or type(enhanced_discovery) is not bool
            or type(auxiliary_presence) is not bool
            or not isinstance(auxiliary_tcp_ports, list) or len(auxiliary_tcp_ports) > 8
            or any(type(port) is not int or not 1 <= port <= 65535 for port in auxiliary_tcp_ports)
            or type(port) is not int or not 1024 <= port <= 65535
        ):
            raise ValueError("監視ネットワーク、Webアドレス、ポート、または間隔の設定が無効です")
        default_aps = ["192.168.3.16", "192.168.3.17"] if str(network) == "192.168.3.0/24" and str(host) not in {"192.168.3.16", "192.168.3.17"} else []
        raw_sources = data.get("ap", {}).get("sources", default_aps)
        if not isinstance(raw_sources, list) or len(raw_sources) > 8 or any(not isinstance(value, str) for value in raw_sources):
            raise ValueError("AP sources は8件以下のIPv4アドレスのリストを指定してください")
        sources = tuple(str(ipaddress.IPv4Address(value)) for value in raw_sources)
        if len(set(sources)) != len(sources) or any(ipaddress.IPv4Address(value) not in network or ipaddress.IPv4Address(value) in (host, network.network_address, network.broadcast_address) for value in sources):
            raise ValueError("AP sources は監視範囲内の重複しないAPアドレスを指定してください")
        defaults = InvestigationPolicy()
        settings = (
            ("auto_investigation_limit", "auto_limit", 0, 16),
            ("investigation_failure_retry_seconds", "failure_retry", 5, 604800),
            ("investigation_refresh_seconds", "refresh_interval", 5, 604800),
            ("investigation_reconnect_cooldown_seconds", "reconnect_cooldown", 5, 604800),
        )
        values = {}
        for key, field, minimum, maximum in settings:
            value = monitor.get(key, getattr(defaults, field))
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{key} は {minimum}～{maximum} の整数を指定してください")
            values[field] = value
        return cls(
            path.parent / data["storage"]["database"],
            path.parent / web["auth_file"],
            network, interface, interval, timeout, host, port, mdns_enabled, mdns_timeout, enhanced_discovery,
            offline_after, InvestigationPolicy(**values),
            auxiliary_presence, tuple(dict.fromkeys(auxiliary_tcp_ports)), sources,
        )


@dataclass(frozen=True, repr=False)
class NotificationConfig:
    enabled: bool
    server: str = ""
    topic: str = ""
    token: str = ""

    @classmethod
    def from_environment(cls):
        raw_enabled = os.environ.get("NTFY_ENABLED", "false").lower()
        if raw_enabled not in {"true", "false", "1", "0"}:
            raise ValueError("NTFY_ENABLED は true または false を指定してください")
        if raw_enabled in {"false", "0"}:
            return cls(False)
        server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
        topic = os.environ.get("NTFY_TOPIC", "")
        token = os.environ.get("NTFY_TOKEN", "")
        try:
            url = urlsplit(server)
            valid_server = (
                url.scheme == "https" and bool(url.hostname) and not url.username
                and url.password is None and not url.query and not url.fragment
                and not url.path and url.port != 0
                and all(32 < ord(char) < 127 for char in server)
            )
        except ValueError:
            valid_server = False
        if (
            not valid_server or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", topic)
            or not re.fullmatch(r"[A-Za-z0-9._~+/=-]*", token)
        ):
            raise ValueError("ntfy の HTTPS サーバー、トピック、またはトークンの設定が無効です")
        return cls(True, server, topic, token)
