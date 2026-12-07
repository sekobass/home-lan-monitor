"""Serial, cancellable investigation using fresh ARP ownership."""

import ipaddress
import logging
import sqlite3
import threading
import time

from .lan_probe import (
    Endpoint, Evidence, ProbeError, get_http, open_tcp, parse_description, parse_http, parse_spotify,
    private_address, query_netbios, remaining, ssdp_search,
)
from .oui import locally_administered, lookup
from .products import amazon_friendly_hints, manufacturer, specific_names
from .scanner import UNKNOWN, ScanError, verify_owner
from .store import CONFIDENCE_RANK

LOGGER = logging.getLogger(__name__)
SOURCE_LABELS = {
    "netbios": "NetBIOS", "upnp": "UPnP・SSDP", "spotify": "Spotify Connect",
    "http": "HTTP", "tcp": "TCP 接続確認",
}
STATE_LABELS = {"queued": "待機中", "running": "調査中", "complete": "完了", "failed": "失敗", "canceled": "中止"}
IDENTITY_KEYS = ("maker", "name", "model", "kind")
MANUAL_TCP_PORTS = (80, 443, 445, 631)
SPOTIFY_FALLBACK = (Endpoint(4070, "/spotifyConnect"), Endpoint(4070, "/spotifyzc"))


def maker_key(value):
    return (manufacturer(value) or value).casefold() if value and value != UNKNOWN else ""


def names_compatible(first, second):
    return (not first or not second or UNKNOWN in {first, second}
            or first.casefold() == second.casefold() or len(specific_names({first, second})) == 1)


def combined_information(mdns, reported, evidence, vendor):
    hints = list(evidence)
    mdns = mdns or {}
    quality = mdns.get("confidence", UNKNOWN)
    maker_evidence = mdns.get("field_sources", {}).get("maker", {}).get("evidence", mdns.get("evidence", ()))
    only_oui = mdns.get("name", UNKNOWN) == UNKNOWN and maker_evidence and all(
        reason.startswith(("MACメーカー情報", "公開サービス")) for reason in maker_evidence
    )
    if only_oui:
        mdns = mdns | {"maker": UNKNOWN}
    identity = {}
    conflicts = []
    eligible_baseline = True
    for key in IDENTITY_KEYS:
        baseline = mdns.get(key, UNKNOWN)
        base_rank = mdns.get("field_sources", {}).get(key, {}).get("confidence", quality)
        candidates = [(baseline, CONFIDENCE_RANK.get(base_rank, 0))] if eligible_baseline else []
        candidates.extend((item.get(key), CONFIDENCE_RANK.get(item["confidence"], 0)) for item in hints)
        candidates = [(value, rank) for value, rank in candidates if value and value != UNKNOWN]
        rank = max((rank for _, rank in candidates), default=0)
        values = {value.casefold(): value for value, score in candidates if score == rank}
        if key == "name":
            names = specific_names(set(values.values()))
            values = {value.casefold(): value for value in names}
        if len(values) > 1:
            conflicts.append(key)
            # Keep an independently acquired existing value on an equal tie.
            identity[key] = baseline if eligible_baseline and baseline.casefold() in values else UNKNOWN
        else:
            identity[key] = next(iter(values.values()), UNKNOWN)
        if key == "maker":
            chosen = maker_key(identity["maker"])
            hints = [item for item in hints if not maker_key(item["maker"]) or maker_key(item["maker"]) == chosen]
            eligible_baseline = not maker_key(mdns.get("maker")) or maker_key(mdns["maker"]) == chosen
        if key == "name":
            eligible_baseline = eligible_baseline and names_compatible(mdns.get("name"), identity["name"])
            hints = [item for item in hints if names_compatible(item["name"], identity["name"])]
            if "name" in conflicts and identity["name"] == UNKNOWN:
                hints = []
    supports_baseline = any(mdns.get(key) not in (None, UNKNOWN, "") and mdns[key] == identity[key] for key in IDENTITY_KEYS)
    strongest = max([CONFIDENCE_RANK.get(quality, 0) if supports_baseline else 0, *(
        CONFIDENCE_RANK.get(item["confidence"], 0)
        for item in hints if any(item.get(key) and item[key] == identity[key] for key in IDENTITY_KEYS)
    )])
    identity["confidence"] = next(name for name, rank in CONFIDENCE_RANK.items() if rank == strongest)
    if conflicts:
        if mdns.get("model", UNKNOWN) == UNKNOWN and identity["model"] == UNKNOWN:
            identity["confidence"] = "低"
    services = set(mdns.get("services", ()))
    amazon_services = services & {"_occam._udp", "_matter._tcp", "_matterd._udp", "_spotify-connect._tcp"}
    independent = (len(amazon_services & {"_occam._udp", "_spotify-connect._tcp"})
                   + bool(amazon_services & {"_matter._tcp", "_matterd._udp"}))
    # OUI and service compatibility make a candidate, not a product assertion.
    reported_from = next((item for item in evidence if item["source"] == "spotify" and item["reported_name"]), None)
    if not reported and not reported_from:
        reported_from = next((item for item in evidence if item["source"] == "upnp" and item["reported_name"]), None)
        reported_from = reported_from or next(
            (item for item in evidence if item["source"] == "netbios" and item["reported_name"]), None
        )
    if reported_from:
        reported = {"name": reported_from["reported_name"], "source": SOURCE_LABELS[reported_from["source"]],
                    "observed_at": reported_from["observed_at"]}
    reasons = sorted(amazon_services)
    if reported and {hint.name for hint in amazon_friendly_hints(reported["name"])} in ({"Echo"}, {"Echo Show"}):
        independent += 1
        reasons.append("機器申告名称")
    echo_candidate = (
        (identity["maker"] == "Amazon" or (identity["maker"] == UNKNOWN and manufacturer(vendor) == "Amazon"))
        and "maker" not in conflicts and independent >= 2
        and identity["name"] in {UNKNOWN, "Echo", "Echo Show"} and identity["model"] == UNKNOWN
    )
    return identity, reported, conflicts, reasons if echo_candidate else []


class Investigator:
    def __init__(self, config, store, clock):
        self.config, self.store, self.clock = config, store, clock
        self.snapshot = None
        self.ssdp_cache = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name="lan-investigation", daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()

    def publish(self, owners, profiles, new_macs, paths=None):
        paths = paths or {}
        owners = {ip: mac for ip, mac in owners.items()
                  if mac in paths and private_address(ip) and ipaddress.IPv4Address(ip) in self.config.network}
        self.snapshot = (owners, profiles, new_macs, self.clock(), paths)

    def run(self):
        last_snapshot = None
        while not self.stop.is_set():
            snapshot = self.snapshot
            job = None
            try:
                if snapshot is not None:
                    if snapshot is not last_snapshot:
                        last_snapshot = snapshot
                        self.ssdp_cache = {}
                        self.queue_automatic(snapshot)
                    job = self.store.claim_investigation(self.clock())
                    if job:
                        self.execute(job, snapshot)
                        continue
            except Exception:
                LOGGER.warning("詳細調査で一時的な処理エラーが発生しました")
                if job:
                    try:
                        self.store.finish_investigation(job, None, self.clock(), [], "一時的に調査を保存できませんでした")
                    except sqlite3.Error:
                        # Recover running rows on the next worker loop or restart.
                        last_snapshot = None
                else:
                    last_snapshot = None
            self.stop.wait(1)

    def queue_automatic(self, snapshot):
        owners, _, new_macs, now, _ = snapshot
        if not owners:
            return
        self.store.recover_investigations()
        profiles = self.store.mdns_profiles()
        _, evidence = self.store.investigation_data()
        eligible = [
            mac for mac in sorted(set(owners.values()), key=lambda mac: (mac not in new_macs, mac))
            if mac in new_macs or combined_information(profiles.get(mac), None, evidence.get(mac, ()), "")[0]["model"] == UNKNOWN
        ]
        self.store.enqueue_investigations(eligible, now, manual=False)

    def execute(self, job, snapshot):
        owners, profiles, _, _, paths = snapshot
        mac = job["mac"]
        ipv4s = sorted((ip for ip, owner in owners.items() if owner == mac), key=ipaddress.IPv4Address)
        profile = profiles.get(mac)
        advertised = {}
        for address, port, path in profile.spotify_endpoints if profile else ():
            advertised.setdefault(address, set()).add(Endpoint(port, path))
        endpoints = {address: next(iter(options)) for address, options in advertised.items() if len(options) == 1}
        # Prefer an IP that the same ARP scan correlated with a Spotify advertisement.
        ip = next((ip for ip in ipv4s if ip in endpoints), ipv4s[0] if ipv4s else None)

        def allowed():
            latest = self.snapshot
            return bool(not self.stop.is_set() and ip and latest is not None and latest[0].get(ip) == mac
                        and self.clock() - latest[3] <= self.config.interval + self.config.timeout + 15
                        and self.store.investigation_target(job, ip, self.clock()))

        if not allowed():
            self.store.finish_investigation(job, None, self.clock(), [], "現在の正常な ARP スキャンで対象を確認できません")
            return
        interface, local = paths[mac]

        def verifies_identity():
            try:
                return allowed() and verify_owner(self.config, interface, ip, mac)
            except ScanError:
                return False

        if not verifies_identity():
            self.store.finish_investigation(job, ip, self.clock(), [], "対象 IP の MAC アドレスを ARP で再確認できません")
            return
        device = self.store.device(mac)
        saved = self.store.mdns_profile(mac) or {}
        vendor = (lookup(self.config.database, mac) or device["vendor"]) if not locally_administered(mac) else ""
        quality, *_ = combined_information(saved, None, self.store.investigation_data(mac)[1].get(mac, ()), vendor)
        results, failures = [], []
        end = time.monotonic() + 9

        def attempt(label, operation, timeout=1.5):
            if not allowed():
                return None
            try:
                remaining(end)
                return operation(min(end, time.monotonic() + timeout))
            except TimeoutError:
                if label:
                    failures.append(f"{label} タイムアウト")
            except ConnectionRefusedError:
                if label:
                    failures.append(f"{label} 接続拒否")
            except (OSError, ProbeError, ValueError):
                if label:
                    failures.append(f"{label} 有効な応答なし")
            return None

        if result := attempt("NetBIOS", lambda deadline: query_netbios(interface, local, ip, deadline), 0.8):
            results.append(result)
        if not self.ssdp_cache:
            snapshot_at_start = self.snapshot
            discovered = attempt("SSDP", lambda deadline: ssdp_search(interface, local, owners, deadline), 1.25)
            # Cache even an empty result so batches do not multicast per MAC.
            if self.snapshot is snapshot_at_start:
                self.ssdp_cache = {"owners": owners, "endpoints": discovered or {}}
        descriptions = ()
        if self.ssdp_cache.get("owners", {}).get(ip) == mac:
            descriptions = self.ssdp_cache["endpoints"].get(ip, ())
        if not descriptions and job["manual"]:
            directed = attempt("SSDP ユニキャスト", lambda deadline: ssdp_search(
                interface, local, owners, deadline, target=ip
            ), 1.25)
            descriptions = directed.get(ip, ()) if directed else ()
        upnp = None
        for description in descriptions:
            result = attempt("UPnP XML", lambda deadline: parse_description(
                get_http(interface, local, ip, description, deadline)[0], description.port
            ), 0.9)
            if result and (upnp is None or result.model):
                upnp = result
                if upnp.model:
                    break
        if upnp:
            results.append(upnp)
        spotify = endpoints.get(ip)
        open_ports = set()

        def check_tcp(port, deadline):
            with open_tcp(interface, local, ip, port, deadline):
                return True

        spotify_options = (spotify,) if spotify else ()
        if (not spotify and job["manual"] and self.snapshot is snapshot
                and (manufacturer(vendor) == "Amazon" or quality["maker"] == "Amazon")
                and attempt("4070/TCP", lambda deadline: check_tcp(4070, deadline), 0.7)):
            open_ports.add(4070)
            spotify_options = SPOTIFY_FALLBACK
        spotify_evidence = None
        for option in spotify_options:
            if self.snapshot is not snapshot:
                break
            label, timeout = ("Spotify getInfo", 1.5) if spotify else ("", 1.25)
            result = attempt(label, lambda deadline: parse_spotify(
                get_http(interface, local, ip, option, deadline, spotify=True)[0], option.port
            ), timeout)
            if result:
                if result.name or result.model:
                    spotify_evidence = result
                    break
                if spotify_evidence is None:
                    spotify_evidence = result
        if spotify_evidence:
            results.append(spotify_evidence)
        if spotify_options and not spotify and not (spotify_evidence and (spotify_evidence.name or spotify_evidence.model)):
            failures.append("Spotify getInfo 有効な製品情報なし")
        if quality["model"] == UNKNOWN and not any(result.model for result in results):
            if result := attempt("HTTP", lambda deadline: parse_http(
                *get_http(interface, local, ip, Endpoint(80, "/"), deadline), 80
            )):
                results.append(result)
        if job["manual"]:
            known_tcp = {result.port for result in results if result.source != "netbios"}
            for port in MANUAL_TCP_PORTS:
                if port not in known_tcp and attempt("", lambda deadline: check_tcp(port, deadline), 0.25):
                    open_ports.add(port)
            unclassified = sorted(open_ports - known_tcp)
            if unclassified:
                results.append(Evidence("tcp", unclassified[0], details={
                    "TCP 接続を確認": "、".join(f"{port}/TCP" for port in unclassified),
                    "サービス": "不明（TCP 接続のみ確認）",
                }))
        if results and not verifies_identity():
            results.clear()
            failures.append("対象 IP の MAC アドレスを ARP で再確認できません")
        message = "、".join(failures) if failures else ("取得完了" if results else "対応サービスの応答なし")
        self.store.finish_investigation(job, ip, self.clock(), results, message)
