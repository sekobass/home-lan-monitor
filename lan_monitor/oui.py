"""Optional local IEEE registry, with arp-scan's packaged vendor data as fallback."""

import csv
import io
import json
import os
import re
import tempfile
import time
from functools import lru_cache
from urllib.request import HTTPRedirectHandler, build_opener

IEEE_SOURCES = {
    6: "https://standards-oui.ieee.org/oui/oui.csv",
    7: "https://standards-oui.ieee.org/oui28/mam.csv",
    9: "https://standards-oui.ieee.org/oui36/oui36.csv",
}
MAX_REGISTRY_SIZE = 16 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_registry(data, digits):
    if not data or len(data) > MAX_REGISTRY_SIZE:
        raise ValueError("invalid IEEE registry size")
    table = {}
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if not {"Assignment", "Organization Name"} <= set(reader.fieldnames or ()):
        raise ValueError("invalid IEEE registry columns")
    for row in reader:
        prefix = (row["Assignment"] or "").strip().lower()
        name = " ".join((row["Organization Name"] or "").split())[:200]
        if name and re.fullmatch(rf"[0-9a-f]{{{digits}}}", prefix):
            table[prefix] = name
    if not table:
        raise ValueError("empty IEEE registry")
    return table


def registry_due(path):
    try:
        stat = path.stat()
        age = time.time() - stat.st_mtime
    except FileNotFoundError:
        return True
    return not 0 <= age < 7 * 86400 or not _load(path, (stat.st_mtime_ns, stat.st_ctime_ns))


def download_registry(path, opener=None):
    if opener is None:
        opener = build_opener(NoRedirect())
        # IEEE can reject the default Python-urllib user agent with HTTP 418.
        opener.addheaders = [
            ("User-Agent", "Home-LAN-Monitor/1.0 (+https://github.com/sekobass/home-lan-monitor)"),
            ("Accept", "text/csv, */*;q=0.1"),
        ]
    entries = {}
    for digits, url in IEEE_SOURCES.items():
        with opener.open(url, timeout=15) as response:
            entries.update(parse_registry(response.read(MAX_REGISTRY_SIZE + 1), digits))
    # Replace only after all three registries parse and the new file is durable.
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as out:
        try:
            os.fchmod(out.fileno(), 0o640)
            json.dump(entries, out, ensure_ascii=False, separators=(",", ":"))
            out.flush()
            if out.tell() > MAX_REGISTRY_SIZE:
                raise ValueError("IEEE cache too large")
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            if os.path.exists(out.name):
                os.unlink(out.name)
    return len(entries)


@lru_cache(maxsize=2)
def _load(path, modified):
    try:
        if path.stat().st_size > MAX_REGISTRY_SIZE:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def locally_administered(mac):
    return bool(int(mac[:2], 16) & 2)


def lookup(database, mac):
    if locally_administered(mac):
        return ""
    path = database.with_name("oui.json")
    try:
        stat = path.stat()
        table = _load(path, (stat.st_mtime_ns, stat.st_ctime_ns))
    except OSError:
        return ""
    compact = mac.replace(":", "").lower()
    for digits in (9, 7, 6):
        name = table.get(compact[:digits])
        if isinstance(name, str) and name:
            return name[:200]
    return ""
