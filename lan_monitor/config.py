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
        interval = monitor.get("interval_seconds", 300)
        timeout = monitor.get("timeout_seconds", 60)
        mdns_enabled = monitor.get("mdns_enabled", True)
        mdns_timeout = monitor.get("mdns_timeout_seconds", 8)
        enhanced_discovery = monitor.get("enhanced_discovery", True)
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
            or type(mdns_enabled) is not bool
            or type(mdns_timeout) is not int or not 1 <= mdns_timeout <= 15
            or type(enhanced_discovery) is not bool
            or type(port) is not int or not 1024 <= port <= 65535
        ):
            raise ValueError("監視ネットワーク、Webアドレス、ポート、または間隔の設定が無効です")
        return cls(
            path.parent / data["storage"]["database"],
            path.parent / web["auth_file"],
            network, interface, interval, timeout, host, port, mdns_enabled, mdns_timeout, enhanced_discovery,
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
