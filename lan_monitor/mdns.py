"""Bounded local DNS-SD discovery and conservative product identification."""

import ipaddress
import os
import re
import select
import subprocess
import time
from dataclasses import dataclass, field

from .config import INTERFACE
from .lan_probe import local_path
from .products import Hint, amazon_friendly_hints, manufacturer, product_hints, specific_names
from .reported_names import ReportedName, preferred_name, service_names, txt_name_key
from .scanner import UNKNOWN

BROWSE = ("/usr/bin/avahi-browse", "-aprtk", "-d", "local")
RESOLVE = "/usr/bin/avahi-resolve-address"
OUTPUT_LIMIT = 1024 * 1024
REVERSE_BATCH = 12
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+local", re.I | re.ASCII)
SERVICE_TYPE = re.compile(r"_[a-z0-9][a-z0-9-]{0,61}\._(?:tcp|udp)", re.I | re.ASCII)
ESCAPE = re.compile(rb"\\([0-9]{3}|[\\.\"])")
TXT_ENTRY = re.compile(r'\s*"((?:[^"\\]|\\.)*)"')
PRODUCT_KEYS = {"am", "md", "model", "modelid", "modelname", "product", "productname", "manufacturer", "vendor"}
FRIENDLY_NAME_SOURCE = "TXTの製品名称"
FEATURES = {
    "_companion-link._tcp": "Apple連携",
    "_googlecast._tcp": "Google Cast",
    "_androidtvremote2._tcp": "Android TVリモコン",
    "_amzn-wplay._tcp": "Amazon関連サービス",
    "_amzn-alexa._tcp": "Amazon関連サービス",
    "_spotify-connect._tcp": "Spotify Connect",
    "_matter._tcp": "Matter",
    "_matterd._udp": "Matter",
    "_smb._tcp": "ファイル共有",
    "_occam._udp": "Occam",
}
SERVICE_KINDS = (
    ("_androidtvremote2._tcp", "Android TV対応機器"),
    ("_googlecast._tcp", "Google Cast対応機器"),
    ("_matter._tcp", "Matter対応機器"),
    ("_spotify-connect._tcp", "Spotify Connect対応機器"),
    ("_smb._tcp", "ファイル共有対応機器"),
)


class DiscoveryError(Exception):
    """Avahi failed. Errors never contain its output or raw TXT data."""


@dataclass(frozen=True)
class Service:
    interface: str
    ip: str
    host: str
    service: str
    name_hints: tuple[Hint, ...]
    explicit_name: bool
    txt_hints: tuple[tuple[str, Hint, int], ...]
    reported_names: tuple[ReportedName, ...] = field(repr=False)
    spotify_endpoint: tuple[str, int, str] | None = field(default=None, repr=False)


@dataclass
class Profile:
    addresses: dict[str, tuple[str, ...]]
    hostnames: tuple[str, ...]
    services: tuple[str, ...]
    name: str
    maker: str
    model: str
    kind: str
    confidence: str
    evidence: tuple[str, ...]
    reported_name: ReportedName | None = field(default=None, repr=False)
    spotify_endpoints: tuple[tuple[str, int, str], ...] = field(default=(), repr=False)


def _command(argv, deadline):
    """Keep untrusted output in bounded memory, including on timeout."""
    try:
        with subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        ) as process:
            output = bytearray()
            try:
                while time.monotonic() < deadline:
                    remaining = max(0, deadline - time.monotonic())
                    if not select.select([process.stdout], [], [], remaining)[0]:
                        break
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                            raise DiscoveryError("Avahi コマンドが異常終了しました")
                        return output.decode("utf-8", errors="replace")
                    output.extend(chunk)
                    if len(output) > OUTPUT_LIMIT:
                        raise DiscoveryError("Avahi の出力が上限を超えました")
                raise DiscoveryError("Avahi の情報取得がタイムアウトしました")
            finally:
                if process.poll() is None:
                    process.kill()
    except subprocess.TimeoutExpired:
        raise DiscoveryError("Avahi の情報取得がタイムアウトしました") from None
    except OSError:
        raise DiscoveryError("Avahi コマンドを実行できません") from None


def _avahi_text(value):
    def unescape(match):
        token = match[1]
        return bytes([int(token)]) if token.isdigit() and int(token) <= 255 else token

    return ESCAPE.sub(unescape, value.encode()).decode("utf-8", errors="replace")


def _hostname(value):
    value = value.rstrip(".")
    if len(value) <= 253 and HOSTNAME.fullmatch(value):
        return value.lower()
    return ""


def _txt_fields(text, service):
    name_key = txt_name_key(service)
    offset = 0
    while match := TXT_ENTRY.match(text, offset):
        offset = match.end()
        key, separator, value = match[1].partition("=")
        key = key.lower()
        spotify_path = service == "_spotify-connect._tcp" and key == "cpath"
        if separator and len(value) <= 1024 and (key in PRODUCT_KEYS or key == name_key or spotify_path):
            yield key, _avahi_text(value)


def _txt_hints(fields, service):
    result = set()
    amazon = service.startswith("_amzn-")
    for key, value in fields:
        value = value.strip()
        if key in {"manufacturer", "vendor"}:
            maker = manufacturer(value)
            if maker:
                result.add(("TXTの製品情報", Hint(maker), 1))
        elif key == "n":
            exact = tuple(hint for hint in product_hints(value, exact=True, amazon_context=True) if hint.maker == "Amazon")
            # A product token in a user-edited label is weaker than a model
            # field. Only attempt partial matching on this selected TXT key.
            result.update((FRIENDLY_NAME_SOURCE, hint, 2 if exact else 1)
                          for hint in exact or amazon_friendly_hints(value))
        elif key in PRODUCT_KEYS:
            for hint in product_hints(value, exact=True, amazon_context=amazon):
                result.add(("TXTの製品情報", hint, 3))
    return tuple(sorted(result, key=lambda entry: (entry[0], entry[1].maker, entry[1].name, entry[1].model, entry[2])))


def parse_browse(output):
    for line in output.split("\n"):
        if not line.startswith("=;") or len(line) > 16384:
            continue
        parts = line.split(";", 9)
        if len(parts) != 10:
            continue
        _, interface, protocol, instance, service, domain, host, ip, port, txt = parts
        service = service.lower()
        host = _hostname(host)
        if (
            protocol not in {"IPv4", "IPv6"} or domain.lower().rstrip(".") != "local"
            or not INTERFACE.fullmatch(interface) or not SERVICE_TYPE.fullmatch(service) or not host
        ):
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
        label = _avahi_text(instance)
        amazon = service.startswith("_amzn-")
        exact = product_hints(label, exact=True, amazon_context=amazon)
        names = exact or product_hints(label, amazon_context=amazon)
        fields = tuple(_txt_fields(txt, service))
        endpoint = None
        if service == "_spotify-connect._tcp" and re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535:
            paths = {value for key, value in fields if key == "cpath"}
            if len(paths) == 1 and (path := local_path(next(iter(paths)))):
                endpoint = (ip, int(port), path)
        yield Service(interface, ip, host, service, names, bool(exact), _txt_hints(fields, service),
                      service_names(service, label, fields), endpoint)


def _profile(records, addresses, mac, vendor):
    services = tuple(sorted({record.service for record in records}))
    hostnames = tuple(sorted({host for hosts in addresses.values() for host in hosts}))
    amazon = any(service.startswith("_amzn-") for service in services)
    candidates = [
        ("ホスト名", hint, 1) for host in hostnames
        for hint in product_hints(host.removesuffix(".local"), amazon_context=amazon)
    ]
    for record in records:
        candidates.extend(("サービス名", hint, 3 if record.explicit_name else 1) for hint in record.name_hints)
        candidates.extend(record.txt_hints)
    # Locally administered addresses (including private Wi-Fi MACs) have no reliable OUI.
    oui = manufacturer(vendor) if not int(mac[:2], 16) & 2 else None
    if oui:
        candidates.append(("MACメーカー情報", Hint(oui), 1))
    features = sorted({FEATURES[service] for service in services if service in FEATURES})
    feature_evidence = [f"公開サービス {feature}" for feature in features]
    kind = next((label for service, label in SERVICE_KINDS if service in services), UNKNOWN)
    named = [candidate for candidate in candidates if candidate[1].name]
    product_rank = max((rank for _, _, rank in named), default=0)
    strongest = [hint for _, hint, rank in named if rank == product_rank]
    friendly = [hint for source, hint, _ in named if source == FRIENDLY_NAME_SOURCE]
    contenders = strongest + friendly
    names = specific_names({hint.name for hint in contenders})
    # An independent Echo mention is different from the Echo prefix within
    # Echo Show. The partial parser has already discarded overlapping tokens.
    if "Echo Show" in names and (
        {"Echo", "Echo Show"} <= {hint.name for hint in friendly}
        or any(hint.name == "Echo" and hint.model for hint in contenders)
    ):
        names.add("Echo")
    name = next(iter(names)) if len(names) == 1 else UNKNOWN
    makers = {hint.maker for hint in contenders} or {hint.maker for _, hint, _ in candidates}
    maker = next(iter(makers)) if len(makers) == 1 else UNKNOWN
    model = UNKNOWN
    evidence = []
    if name != UNKNOWN:
        selected = [(hint, rank) for _, hint, rank in named if hint.name == name]
        product_rank = max(rank for _, rank in selected)
        kind = selected[0][0].kind or kind
        model_rank = max((rank for hint, rank in selected if hint.model), default=0)
        models = {hint.model for hint, rank in selected if rank == model_rank and hint.model}
        if len(models) == 1:
            model = models.pop()
        elif models:
            evidence.append("型式の識別根拠が一致しません")
    if len(names) > 1:
        kind = UNKNOWN
        evidence.append("機器名の識別根拠が一致しません")
    if len(makers) > 1:
        evidence.append("メーカーの識別根拠が一致しません")
    sources = {
        source for source, hint, _ in candidates
        if hint.maker == maker and hint.name in {"", name}
    }
    if maker != UNKNOWN and not sources:
        sources = {source for source, hint, _ in candidates if hint.maker == maker}
    evidence.extend(f"{source}から{maker}を推定" for source in sorted(sources))
    corroborated = (
        (maker == "Apple" and "_companion-link._tcp" in services)
        or (maker == "Amazon" and amazon)
        or (maker == "Sony" and "_androidtvremote2._tcp" in services)
        or (maker == "NETGEAR" and "_smb._tcp" in services)
    )
    if name != UNKNOWN and (product_rank == 3 or (product_rank == 2 and oui == maker and corroborated)):
        confidence = "高"
    elif maker != UNKNOWN and len(names) <= 1 and len(sources) + int(corroborated) > 1:
        confidence = "中"
    elif maker != UNKNOWN or feature_evidence:
        confidence = "低"
    else:
        confidence = UNKNOWN
    if not evidence and not feature_evidence:
        evidence.append("製品を特定できる情報なし")
    spotify = tuple(sorted({record.spotify_endpoint for record in records if record.spotify_endpoint}))
    return Profile(addresses, hostnames, services, name, maker, model, kind, confidence, tuple(evidence + feature_evidence),
                   preferred_name(records, hostnames), spotify)


def discover(config, observations, owners, ignored, new_macs, now):
    targets = {
        ip: mac for ip, mac in owners.items()
        if observations[mac].interfaces.get(ip)
    }
    if not config.mdns_enabled or not targets:
        return {}
    deadline = time.monotonic() + config.mdns_timeout
    addresses = {}
    records = {}
    off_link = set()
    for row in parse_browse(_command(BROWSE, deadline)):
        mac = targets.get(row.ip)
        if mac is None:
            continue
        if row.interface not in observations[mac].interfaces[row.ip]:
            off_link.add(row.ip)
            continue
        if row.host not in ignored.get(row.ip, ()):
            addresses.setdefault(row.ip, set()).add(row.host)
            records.setdefault(mac, set()).add(row)

    # Reverse lookups have no interface field in Avahi's CLI output. Limit
    # them to ARP targets without a contradictory browse result on another link.
    remaining = sorted(targets.keys() - addresses.keys() - off_link, key=ipaddress.IPv4Address)
    new = [ip for ip in remaining if targets[ip] in new_macs]
    others = [ip for ip in remaining if targets[ip] not in new_macs]
    offset = (now // config.interval * REVERSE_BATCH) % max(1, len(others))
    batch = (new + others[offset:] + others[:offset])[:REVERSE_BATCH]
    if batch and time.monotonic() < deadline:
        try:
            output = _command([RESOLVE, *batch], deadline)
        except DiscoveryError:
            pass  # Keep complete browse results if reverse lookups fail.
        else:
            for line in output.split("\n"):
                ip, _, value = line.partition("\t")
                host = _hostname(value)
                if ip in batch and host and host not in ignored.get(ip, ()):
                    addresses.setdefault(ip, set()).add(host)

    per_mac = {}
    for ip, hosts in addresses.items():
        per_mac.setdefault(targets[ip], {})[ip] = tuple(sorted(hosts))
    return {
        mac: _profile(records.get(mac, ()), mac_addresses, mac, observations[mac].vendor)
        for mac, mac_addresses in per_mac.items()
    }
