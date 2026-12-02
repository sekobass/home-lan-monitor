"""Bounded local DNS-SD discovery and conservative product identification."""

import ipaddress
import os
import re
import select
import subprocess
import time
from dataclasses import dataclass, field

from .config import INTERFACE
from .scanner import UNKNOWN

BROWSE = ("/usr/bin/avahi-browse", "-aprtk", "-d", "local")
RESOLVE = "/usr/bin/avahi-resolve-address"
OUTPUT_LIMIT = 1024 * 1024
REVERSE_BATCH = 12
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+local", re.I | re.ASCII)
SERVICE_TYPE = re.compile(r"_[a-z0-9][a-z0-9-]{0,61}\._(?:tcp|udp)", re.I | re.ASCII)
ESCAPE = re.compile(rb"\\([0-9]{3}|[\\.\"])")
TXT_ENTRY = re.compile(r'\s*"((?:[^"\\]|\\.)*)"')
PRODUCT_KEYS = {"am", "md", "model", "modelid", "modelname", "manufacturer", "vendor"}
FEATURES = {
    "_companion-link._tcp": "Apple連携",
    "_googlecast._tcp": "Google Cast",
    "_androidtvremote2._tcp": "Android TVリモコン",
    "_amzn-wplay._tcp": "Amazon関連サービス",
    "_amzn-alexa._tcp": "Amazon関連サービス",
    "_spotify-connect._tcp": "Spotify Connect",
    "_matter._tcp": "Matter",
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
SONY_MODEL = re.compile(r"\b(?:KJ|KD|XR|XBR|KDL|KE)-\d{2}[A-Z][A-Z0-9]{2,8}\b", re.I | re.ASCII)
APPLE_MODEL = re.compile(r"\b(iPad|iPhone)(\d{1,2},\d{1,2})\b", re.I | re.ASCII)
PI_MODEL = re.compile(r"\bRaspberry[ -]?Pi[ -]([1-5])[ -]Model[ -](A\+?|B\+?)(?![\w+])", re.I | re.ASCII)
FIRE_MODEL = re.compile(r"\bAFT[A-Z0-9]{1,6}\b", re.ASCII)
SAFE_TXT_PRODUCT = re.compile(
    r"(?:iPad|iPhone)(?:\d{1,2},\d{1,2})?"
    r"|(?:(?:SONY )?BRAVIA )?(?:KJ|KD|XR|XBR|KDL|KE)-\d{2}[A-Z][A-Z0-9]{2,8}"
    r"|(?:SONY )?BRAVIA|(?:Amazon )?Fire TV(?: Stick(?: 4K(?: Max)?| Lite)?)?"
    r"|AFT[A-Z0-9]{1,6}|Raspberry Pi(?: [1-5] Model [AB]\+?)?|ReadyNAS",
    re.I | re.ASCII,
)


class DiscoveryError(Exception):
    """Avahi failed. Errors never contain its output or raw TXT data."""


@dataclass(frozen=True)
class Hint:
    maker: str
    name: str = ""
    model: str = ""
    kind: str = ""


@dataclass(frozen=True)
class Service:
    interface: str
    ip: str
    host: str
    service: str
    name_hint: Hint | None
    txt_hints: tuple[Hint, ...]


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


def _product(text):
    # Return only vocabulary and bounded vendor-specific product identifiers.
    # Raw instance names and arbitrary TXT values can contain personal data.
    value = text.casefold()
    apple = APPLE_MODEL.search(text)
    apple_name = re.search(r"(?<![a-z0-9])(ipad|iphone)(?:pro|air|mini)?(?![a-z])", value)
    if apple or apple_name:
        ipad = (apple or apple_name)[1].casefold() == "ipad"
        name, kind = ("iPad", "タブレット") if ipad else ("iPhone", "スマートフォン")
        return Hint("Apple", name, name + apple[2] if apple else "", kind)
    sony = SONY_MODEL.search(text)
    if sony or re.search(r"\b(?:sony[ -]?)?bravia\b", value):
        return Hint("Sony", "SONY BRAVIA", sony[0].upper() if sony else "", "テレビ")
    stick = re.search(r"\bfire[ -]?tv[ -]?stick(?:[ -](4k[ -]max|4k|lite))?\b", value)
    if stick:
        variants = {"4k max": "4K Max", "4k": "4K", "lite": "Lite"}
        variant = variants.get((stick[1] or "").replace("-", " "))
        model = f"Fire TV Stick {variant}" if variant else ""
        return Hint("Amazon", "Fire TV Stick", model, "ストリーミング端末")
    fire = FIRE_MODEL.search(text)
    if fire or re.search(r"\bfire[ -]?tv\b", value):
        return Hint("Amazon", "Fire TV", fire[0] if fire else "", "ストリーミング端末")
    if re.search(r"\bamazon[ -]fire\b", value):
        return Hint("Amazon", "Amazon Fire")
    pi = PI_MODEL.search(text)
    if pi or re.search(r"(?<![a-z0-9])(?:raspberry[ -]?pi|raspi)(?![a-z])", value):
        model = f"Raspberry Pi {pi[1]} Model {pi[2].upper()}" if pi else ""
        return Hint("Raspberry Pi", "Raspberry Pi", model, "シングルボードコンピューター")
    if re.search(r"\bready[ -]?nas\b", value):
        return Hint("NETGEAR", "ReadyNAS", "", "NAS")
    return None


def _manufacturer(text):
    return {
        "apple": "Apple", "apple inc": "Apple", "apple inc.": "Apple",
        "sony": "Sony", "sony corporation": "Sony", "sony group corporation": "Sony",
        "amazon": "Amazon", "amazon technologies inc.": "Amazon",
        "raspberry pi": "Raspberry Pi", "raspberry pi trading ltd": "Raspberry Pi",
        "raspberry pi foundation": "Raspberry Pi", "raspberry pi ltd": "Raspberry Pi",
        "netgear": "NETGEAR", "netgear inc.": "NETGEAR",
    }.get(text.strip().casefold().replace(",", ""))


def _txt_hints(text):
    result = set()
    offset = 0
    while match := TXT_ENTRY.match(text, offset):
        offset = match.end()
        key, separator, value = match[1].partition("=")
        key = key.lower()
        if separator and key in PRODUCT_KEYS and len(value) <= 160:
            value = _avahi_text(value).strip()
            if key in {"manufacturer", "vendor"}:
                maker = _manufacturer(value)
                if maker:
                    result.add(Hint(maker))
            elif SAFE_TXT_PRODUCT.fullmatch(value):
                hint = _product(value)
                if hint:
                    result.add(hint)
    return tuple(sorted(result, key=lambda hint: (hint.maker, hint.name, hint.model)))


def parse_browse(output):
    for line in output.split("\n"):
        if not line.startswith("=;") or len(line) > 16384:
            continue
        parts = line.split(";", 9)
        if len(parts) != 10:
            continue
        _, interface, protocol, instance, service, domain, host, ip, _, txt = parts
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
        yield Service(interface, ip, host, service, _product(_avahi_text(instance)), _txt_hints(txt))


def _profile(records, addresses, mac, vendor):
    services = tuple(sorted({record.service for record in records}))
    hostnames = tuple(sorted({host for hosts in addresses.values() for host in hosts}))
    candidates = [
        ("ホスト名", hint) for host in hostnames if (hint := _product(host.removesuffix(".local")))
    ]
    candidates.extend(("サービス名", record.name_hint) for record in records if record.name_hint)
    candidates.extend(("TXTの製品情報", hint) for record in records for hint in record.txt_hints)
    # Ignore OUI hints on locally administered addresses such as private Wi-Fi MACs.
    maker = _manufacturer(vendor) if not int(mac[:2], 16) & 2 else None
    if maker:
        candidates.append(("MACメーカー情報", Hint(maker)))
    makers = {hint.maker for _, hint in candidates}
    feature_evidence = [f"公開サービス {FEATURES[service]}" for service in services if service in FEATURES]
    kind = next((label for service, label in SERVICE_KINDS if service in services), UNKNOWN)
    evidence = []
    name, model, maker = UNKNOWN, UNKNOWN, UNKNOWN
    confidence = "低" if feature_evidence else "不明"
    if len(makers) == 1:
        maker = makers.pop()
        hints = {hint for _, hint in candidates}
        # Prefer a specific series, but leave conflicting models unidentified.
        models = {hint.model for hint in hints if hint.model}
        if len(models) == 1:
            model = models.pop()
        names = {(bool(hint.kind), len(hint.name), hint.name) for hint in hints if hint.name}
        if names:
            name = max(names)[2]
        kinds = {hint.kind for hint in hints if hint.kind}
        if len(kinds) == 1:
            kind = kinds.pop()
        sources = {source for source, _ in candidates}
        evidence.extend(f"{source}から{maker}を推定" for source in sorted(sources))
        corroborated = (
            (maker == "Apple" and "_companion-link._tcp" in services)
            or (maker == "Amazon" and any(service.startswith("_amzn-") for service in services))
            or (maker == "Sony" and "_androidtvremote2._tcp" in services)
            or (maker == "NETGEAR" and "_smb._tcp" in services)
        )
        independent = len(sources) + int(corroborated)
        confidence = "高" if model != UNKNOWN and independent > 1 else "中" if independent > 1 or model != UNKNOWN else "低"
    elif makers:
        evidence.append("メーカーの識別根拠が一致しません")
    if not evidence and not feature_evidence:
        evidence.append("製品を特定できる情報なし")
    return Profile(addresses, hostnames, services, name, maker, model, kind, confidence, tuple(evidence + feature_evidence))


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
