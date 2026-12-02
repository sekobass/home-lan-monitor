"""Read-only display names intentionally advertised by LAN devices."""

import re
import unicodedata
from dataclasses import dataclass, field

MAX_NAME_LENGTH = 256
# These DNS-SD instances identify the advertised device, computer or printer.
DEVICE_INSTANCE_SERVICES = {
    "_airplay._tcp", "_googlecast._tcp", "_hap._tcp", "_smb._tcp", "_rfb._tcp",
    "_workstation._tcp", "_ipp._tcp", "_ipps._tcp",
}
UNSAFE_NAME = re.compile(
    r"[@<>\\/?=%]|\b[a-z][a-z0-9+.-]*://|\bwww\."
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|jp|test|example|invalid|edu|gov|info|app|co|xyz)\b"
    r"|(?<![a-z0-9])(?:access[-_ ]?token|refresh[-_ ]?token|token|credentials?|"
    r"pass(?:word|wd|phrase)|secret|api[-_ ]?key|auth(?:orization|[-_ ]?key)?|"
    r"private[-_ ]?key|account[-_ ]?id|session[-_ ]?id|bearer)(?:\s*[:=]|[-_]\S|\s|\d)|-----BEGIN "
    r"|(?<![a-z0-9])(?:gh[opurs]_|github_pat_|sk[-_]|tk_|xox[baprs]-|AIza|AKIA|ASIA)[a-z0-9_-]{12,}"
    r"|\bamzn1\."
    r"|(?<![a-z0-9])eyJ[a-z0-9_-]{8,}(?:\.[a-z0-9_-]{8,}){1,2}"
    r"|(?<![a-z0-9])[a-f0-9]{24,}(?![a-z0-9])"
    r"|(?<![a-z0-9-])[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![a-z0-9-])",
    re.IGNORECASE | re.ASCII,
)
OPAQUE_LABEL = re.compile(r"(?:[0-9]+(?:[.-][0-9]+)*|[0-9a-f]{12}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})", re.I)
LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9_+-])[A-Za-z0-9_+-]{28,}(?![A-Za-z0-9_+-])")


@dataclass(frozen=True)
class ReportedName:
    name: str = field(repr=False)
    source: str
    priority: int


def safe_reported_name(value):
    if len(value) > MAX_NAME_LENGTH * 4:
        return ""
    cleaned = "".join(char for char in value if unicodedata.category(char) not in {"Cc", "Cf", "Cs"}).strip()
    if not cleaned or len(cleaned) > MAX_NAME_LENGTH:
        return ""
    normalized = unicodedata.normalize("NFKC", cleaned)
    if UNSAFE_NAME.search(normalized) or OPAQUE_LABEL.fullmatch(normalized):
        return ""
    for token in LONG_TOKEN.finditer(normalized):
        if any(char.isdigit() for char in token[0]) and any(char.isalpha() for char in token[0]):
            return ""
    return cleaned


def txt_name_key(service):
    if service.startswith("_amzn-"):
        return "n"
    if service == "_googlecast._tcp":
        return "fn"
    return None


def service_names(service, instance, txt_fields):
    key = txt_name_key(service)
    names = []
    if key is not None:
        for field_key, value in txt_fields:
            if field_key == key and (name := safe_reported_name(value)):
                names.append(ReportedName(name, f"TXT {key}（{service}）", 3))
    if service in DEVICE_INSTANCE_SERVICES and (name := safe_reported_name(instance)):
        names.append(ReportedName(name, f"サービスインスタンス名（{service}）", 2))
    return tuple(names)


def preferred_name(records, hostnames):
    options = [name for record in records for name in record.reported_names]
    for hostname in hostnames:
        label = hostname.removesuffix(".local")
        if safe_reported_name(label):
            options.append(ReportedName(hostname, "ホスト名", 1))
    return min(options, key=lambda entry: (-entry.priority, entry.source, entry.name.casefold(), entry.name), default=None)
