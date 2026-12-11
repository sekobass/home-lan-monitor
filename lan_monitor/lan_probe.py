"""Bounded read-only discovery protocols for already observed LAN devices."""

import errno
import io
import ipaddress
import json
import re
import secrets
import socket
import struct
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.client import HTTPException, HTTPResponse
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

from .products import manufacturer, product_hints, specific_names
from .reported_names import safe_reported_name

PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
HTTP_LIMIT = 128 * 1024
SSDP_GROUP = ("239.255.255.250", 1900)
SSDP_WFA = "urn:schemas-wifialliance-org:device:WFADevice:1"
SSDP_TARGETS = (SSDP_WFA, "upnp:rootdevice", "ssdp:all")
SSDP_DESCRIPTION_LIMIT = 3
GENERIC_UPNP_MODELS = {"wfadevice", "wps", "wi-fi protected setup", "upnp", "internetgatewaydevice", "igd"}
PORT_LABELS = {"netbios": "NetBIOS Node Status", "upnp": "UPnP デバイス記述",
               "spotify": "Spotify Connect", "http": "HTTP"}


class ProbeError(Exception):
    """A rejected or unavailable identification response."""


class HTTPResponseError(ProbeError):
    """A fixed diagnostic about the HTTP envelope, without response content."""


class InterfaceBindError(OSError):
    """The socket could not be constrained to the selected local interface."""


@dataclass(frozen=True)
class Endpoint:
    port: int
    path: str


@dataclass
class Evidence:
    source: str
    port: int
    name: str = ""
    maker: str = ""
    model: str = ""
    kind: str = ""
    confidence: str = "低"
    reported_name: str = ""
    details: dict = field(default_factory=dict)


def private_address(address):
    try:
        address = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_NETWORKS)


def local_path(value):
    """Allow a literal local path; never relay URL authorities, credentials or queries."""
    if not isinstance(value, str) or len(value) > 512:
        return None
    path = unquote(value)
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path) or "//" in path or any(
        part in {".", ".."} for part in path.split("/")
    ):
        return None
    return path


def description_endpoint(location):
    if not isinstance(location, str) or len(location) > 768 or re.search(r"[\x00-\x20\x7f]", location):
        return None
    try:
        url = urlsplit(location)
        port = url.port if url.port is not None else 80
    except ValueError:
        return None
    if (url.scheme != "http" or not private_address(url.hostname) or url.username is not None
            or url.password is not None or not 1 <= port <= 65535 or "?" in location or "#" in location):
        return None
    path = local_path(url.path or "/")
    return Endpoint(port, path) if path else None


def ssdp_description(packet):
    if len(packet) > 4096:
        return None
    header = packet.decode("ascii", errors="replace").split("\r\n")
    if not header or not re.fullmatch(r"HTTP/1\.[01] 200(?: .*|)", header[0]):
        return None
    headers = {}
    for line in header[1:]:
        if not line:
            break
        key, sep, value = line.partition(":")
        if sep and key.lower() in {"location", "st"}:
            headers.setdefault(key.lower(), []).append(value.strip())
    locations = headers.get("location", ())
    endpoint = description_endpoint(locations[0]) if len(locations) == 1 else None
    if endpoint:
        targets = {value.casefold() for value in headers.get("st", ())}
        if endpoint.path.lower().endswith("/simplecfg.xml") or SSDP_WFA.casefold() in targets:
            return endpoint, 0
        return endpoint, 1 if "upnp:rootdevice" in targets else 2


def bind_socket(sock, interface, local_ip):
    # The same private subnet can be reachable through both Ethernet and Wi-Fi.
    # Bind to the link that provided the successful ARP observation.
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
        sock.bind((local_ip, 0))
    except AttributeError:
        raise InterfaceBindError(errno.ENOPROTOOPT, "SO_BINDTODEVICE を利用できません") from None
    except OSError as exc:
        raise InterfaceBindError(exc.errno, "SO_BINDTODEVICE または送信元 IP の固定に失敗") from None


def ssdp_search(interface, local_ip, allowed_ips, deadline, *, target=None):
    if target is not None and (target not in allowed_ips or not private_address(target)):
        raise ProbeError
    destination = SSDP_GROUP if target is None else (target, SSDP_GROUP[1])
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        bind_socket(udp, interface, local_ip)
        if target is None:
            udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for search_type in SSDP_TARGETS:
            udp.settimeout(remaining(deadline))
            request = (f'M-SEARCH * HTTP/1.1\r\nHOST: {destination[0]}:{destination[1]}\r\n'
                       f'MAN: "ssdp:discover"\r\nMX: 1\r\nST: {search_type}\r\n\r\n')
            udp.sendto(request.encode("ascii"), destination)
        for _ in range(256):
            try:
                udp.settimeout(remaining(deadline))
                packet, (source, _) = udp.recvfrom(4097)
            except TimeoutError:
                break
            if (source in allowed_ips and (target is None or source == target)
                    and (description := ssdp_description(packet))):
                endpoint, priority = description
                candidates = found.setdefault(source, {})
                candidates[endpoint] = min(priority, candidates.get(endpoint, priority))
    return {
        source: tuple(sorted(candidates, key=candidates.get)[:SSDP_DESCRIPTION_LIMIT])
        for source, candidates in found.items()
    }


def nbns_query(transaction):
    raw = bytes([ord("*")]) + bytes(15)
    encoded = bytes(nibble + ord("A") for byte in raw for nibble in (byte >> 4, byte & 15))
    return struct.pack("!6H", transaction, 0, 1, 0, 0, 0) + b"\x20" + encoded + b"\0\0\x21\0\x01"


def skip_dns_name(packet, offset):
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            return offset
        if length & 0xC0 == 0xC0 and offset < len(packet):
            return offset + 1
        if length > 63:
            break
        offset += length
    raise ValueError("invalid name")


def nbns_name(packet, transaction):
    if not 12 <= len(packet) <= 4096:
        return ""
    try:
        reply, flags, questions, answers, _, _ = struct.unpack_from("!6H", packet)
        if reply != transaction or flags & 0xFA0F != 0x8000 or questions > 8 or answers > 8:
            return ""
        offset = 12
        for _ in range(questions):
            offset = skip_dns_name(packet, offset) + 4
        for _ in range(answers):
            offset = skip_dns_name(packet, offset)
            kind, cls, _, size = struct.unpack_from("!HHIH", packet, offset)
            offset += 10
            data = packet[offset:offset + size]
            offset += size
            if kind != 0x21 or cls != 1 or not data or len(data) != size or 1 + data[0] * 18 > len(data):
                continue
            names = []
            for index in range(data[0]):
                start = 1 + 18 * index
                label, suffix, name_flags = struct.unpack_from("!15sBH", data, start)
                if not name_flags & 0x8000 and suffix in {0, 32}:
                    label = label.decode("ascii", errors="replace").strip()
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,14}", label):
                        names.append((suffix, label))
            if names:
                return min(names)[1]
    except (ValueError, struct.error):
        pass
    return ""


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def query_netbios(interface, local_ip, ip, deadline):
    transaction = secrets.randbits(16)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        bind_socket(udp, interface, local_ip)
        udp.settimeout(remaining(deadline))
        udp.connect((ip, 137))
        udp.send(nbns_query(transaction))
        udp.settimeout(remaining(deadline))
        name = nbns_name(udp.recv(4097), transaction)
    if not name:
        raise ProbeError
    # This factory name appends the unit-specific suffix to the product model.
    label = re.sub(r"^(LT-V200)-[0-9a-f]{6}$", r"\1", name, flags=re.I)
    label = safe_reported_name(label)
    return identify("netbios", 137, reported_name=label, details={"ホスト名": label} if label else {}, clues=[name])


class BoundedSocketReader(io.RawIOBase):
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.budget = HTTP_LIMIT + 32 * 1024

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.budget <= 0:
            raise ProbeError
        self.sock.settimeout(remaining(self.deadline))
        size = self.sock.recv_into(buffer, min(len(buffer), self.budget))
        self.budget -= size
        return size


class ResponseSocket:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def makefile(self, mode):
        return io.BufferedReader(BoundedSocketReader(self.sock, self.deadline))


@contextmanager
def open_tcp(interface, local_ip, ip, port, deadline):
    if not private_address(ip) or not 1 <= port <= 65535:
        raise ProbeError
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        bind_socket(sock, interface, local_ip)
        sock.settimeout(remaining(deadline))
        sock.connect((ip, port))
        yield sock


def get_http(interface, local_ip, ip, endpoint, deadline, spotify=False):
    # The caller supplies the actual ARP-verified responder as a literal IP.
    # This client has no DNS lookup for advertised hosts, proxy, auth or redirects.
    if not private_address(ip) or local_path(endpoint.path) != endpoint.path:
        raise ProbeError
    path = endpoint.path + ("?action=getInfo" if spotify else "")
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {ip}:{endpoint.port}\r\n"
        "Connection: close\r\nAccept-Encoding: identity\r\nUser-Agent: Home-LAN-Monitor\r\n\r\n"
    ).encode("ascii")
    try:
        with open_tcp(interface, local_ip, ip, endpoint.port, deadline) as sock:
            sock.settimeout(remaining(deadline))
            sock.sendall(request)
            with HTTPResponse(ResponseSocket(sock, deadline)) as response:
                response.begin()
                if response.status != 200:
                    raise HTTPResponseError(f"HTTP {response.status}（転送先への接続なし）" if 300 <= response.status < 400
                                            else f"HTTP {response.status}")
                if response.getheader("Content-Encoding", "identity").lower() != "identity":
                    raise HTTPResponseError("許可されていない HTTP Content-Encoding")
                length = response.length
                if length is not None and length > HTTP_LIMIT:
                    raise HTTPResponseError("HTTP 本文がサイズ上限を超えています")
                body = response.read(HTTP_LIMIT + 1)
                if len(body) > HTTP_LIMIT or (length is not None and len(body) != length):
                    raise HTTPResponseError("HTTP 本文の長さが無効です")
                return body, response.getheader("Server", "")
    except HTTPException:
        raise HTTPResponseError("HTTP 応答を解析できません") from None


DEVICE_KINDS = {
    "speaker": "スピーカー", "tv": "テレビ", "avr": "AV 機器", "computer": "コンピューター",
    "smartphone": "スマートフォン", "tablet": "タブレット", "stb": "ストリーミング端末",
    "audioloudspeaker": "スピーカー", "mediarenderer": "メディアプレーヤー",
    "mediaserver": "メディアサーバー", "internetgatewaydevice": "ルーター",
    "wandevice": "ルーター", "printer": "プリンター",
}


def safe_value(value):
    return safe_reported_name(value) if isinstance(value, str) and value.strip().casefold() not in {
        "unknown", "none", "null", "not available", "n/a",
    } else ""


def type_value(value):
    if not isinstance(value, str) or len(value) > 128:
        return ""
    return value if value.lower() in DEVICE_KINDS or re.fullmatch(
        r"urn:[a-z0-9.-]+:device:[a-z0-9_-]{1,48}:\d{1,3}", value, flags=re.I | re.ASCII
    ) else ""


def device_kind(value):
    label = value.split(":")[-2] if value.startswith("urn:") else value
    return DEVICE_KINDS.get(label.lower(), "")


def identify(source, port, *, maker="", model="", product="", kind="", reported_name="", details=None, clues=()):
    hints = [hint for clue in [model, *clues] if clue
             for hint in product_hints(clue, amazon_context=manufacturer(maker) == "Amazon")]
    names = specific_names({hint.name for hint in hints})
    if len(names) > 1:
        if details is not None:
            details["照合結果"] = "製品候補が一致しません"
        return Evidence(source, port, reported_name=reported_name, details=details or {})
    chosen = [hint for hint in hints if hint.name in names]
    vendors = {hint.maker for hint in chosen}
    normalized_maker = manufacturer(maker) or maker
    if len(vendors) > 1 or (vendors and normalized_maker and normalized_maker not in vendors):
        if details is not None:
            details["照合結果"] = "メーカー候補が一致しません"
        return Evidence(source, port, reported_name=reported_name, details=details or {})
    models = {hint.model for hint in chosen if hint.model}
    if len(models) > 1:
        if details is not None:
            details["照合結果"] = "型式候補が一致しません"
        return Evidence(source, port, reported_name=reported_name, details=details or {})
    explicit_model = model
    model = next(iter(models), model)
    kind = next((hint.kind for hint in chosen if hint.kind), kind)
    maker = normalized_maker or next(iter(vendors), "")
    confidence = "高" if explicit_model and model else "中" if chosen else "低"
    return Evidence(source, port, next(iter(names), product), maker, model, kind, confidence, reported_name, details or {})


def parse_description(body, port):
    try:
        if len(body) > HTTP_LIMIT:
            raise ProbeError
        # Decode a limited set of encodings before inspecting XML declarations.
        if body.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = body.decode("utf-16")
        else:
            declaration = re.match(br'<\?xml[^>]{0,200}\bencoding\s*=\s*["\']([a-z0-9_-]+)', body, re.I)
            encoding = declaration[1].lower() if declaration else b""
            text = body.decode("cp932" if encoding in {b"shift_jis", b"shift-jis", b"cp932", b"windows-31j"} else "utf-8-sig")
        if "\0" in text or re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, flags=re.I):
            raise ProbeError
        root = ElementTree.fromstring(text)
    except (UnicodeError, ElementTree.ParseError, ValueError):
        raise ProbeError from None
    device = root.find("{*}device") if root.tag.rsplit("}", 1)[-1] == "root" else None
    if device is None:
        raise ProbeError
    keys = ("friendlyName", "manufacturer", "modelName", "modelNumber", "modelDescription", "deviceType")
    fields = {key: device.findtext(f"{{*}}{key}", "") for key in keys}
    # deviceType has a defined URN syntax, so it is validated separately.
    fields["deviceType"] = type_value(fields["deviceType"])
    for key in keys[:-1]:
        fields[key] = safe_value(fields[key])
    if not any(fields.values()):
        raise ProbeError
    models = [fields[key] for key in ("modelNumber", "modelName")
              if fields[key] and fields[key].casefold() not in GENERIC_UPNP_MODELS]
    model = models[0] if models else ""
    product = fields["modelName"] if fields["modelName"] in models else ""
    return identify("upnp", port, maker=fields["manufacturer"], model=model, product=product,
                    kind=device_kind(fields["deviceType"]), reported_name=fields["friendlyName"],
                    details={key: value for key, value in fields.items() if value},
                    clues=models)


def parse_spotify(body, port):
    try:
        if len(body) > HTTP_LIMIT:
            raise ProbeError
        obj = json.loads(body)
        if not isinstance(obj, dict) or ("status" in obj and obj["status"] not in (101, "101")):
            raise ProbeError
    except (ValueError, UnicodeError, RecursionError):
        raise ProbeError from None
    raw = obj.get("aliases")
    aliases = []
    if isinstance(raw, list):
        for item in raw[:16]:
            if isinstance(item, dict) and item.get("isGroup") in (False, "0", "false") and (
                name := safe_value(item.get("name"))
            ):
                if name not in aliases:
                    aliases.append(name)
    fields = {key: safe_value(obj.get(key)) for key in ("brandDisplayName", "modelDisplayName", "remoteName")}
    fields["deviceType"] = type_value(obj.get("deviceType"))
    if aliases:
        fields["aliases"] = "、".join(aliases)
    if not any(fields.values()):
        raise ProbeError
    model = fields["modelDisplayName"].replace("_", " ")
    return identify("spotify", port, maker=fields["brandDisplayName"], model=model, product=model,
                    kind=device_kind(fields["deviceType"]),
                    reported_name=aliases[0] if aliases else fields["remoteName"],
                    details={key: value for key, value in fields.items() if value})


class PageMetadata(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title = []
        self.metadata = {}

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        elif tag == "meta":
            attrs = dict(attrs)
            key = (attrs.get("name") or "").lower()
            if key in {"product", "model", "model-number"}:
                self.metadata.setdefault(key, safe_value(attrs.get("content")))

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len(self.title) < 16:
            self.title.append(data[:256])


def parse_http(body, server, port):
    if len(body) > HTTP_LIMIT:
        raise ProbeError
    page = PageMetadata()
    try:
        page.feed(body.decode("utf-8", errors="replace"))
        page.close()
    except (AssertionError, ValueError):
        raise ProbeError from None
    title = safe_value(" ".join("".join(page.title).split()))
    # Only retain a recognized server product/version, never arbitrary headers.
    allowed = re.fullmatch(r"(?:Apache|nginx|lighttpd|MiniUPnPd)(?:/\d{1,3}(?:\.\d{1,3}){0,3})?", server, re.I)
    details = {**{key: value for key, value in page.metadata.items() if value}}
    if title:
        details["title"] = title
    if allowed:
        details["Server"] = allowed[0]
    if not details:
        raise ProbeError
    return identify("http", port, model=page.metadata.get("model-number") or page.metadata.get("model", ""),
                    product=page.metadata.get("product", ""), details=details,
                    clues=[title, page.metadata.get("product", "")])
