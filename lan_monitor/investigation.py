"""Serial, cancellable investigation using fresh ARP ownership."""

import ipaddress
import logging
import os
import socket
import sqlite3
import threading
import time

from .lan_probe import (
    Endpoint, Evidence, HTTPResponseError, InterfaceBindError, ProbeError,
    get_http, open_tcp, parse_description, parse_http, parse_spotify,
    private_address, query_netbios, remaining, ssdp_search,
)
from .oui import locally_administered, lookup
from .products import amazon_friendly_hints, manufacturer, specific_names
from .scanner import UNKNOWN, ScanError, ScanTimeout, verify_owner
from .store import CONFIDENCE_RANK

LOGGER = logging.getLogger(__name__)
SOURCE_LABELS = {
    "netbios": "NetBIOS", "upnp": "UPnP・SSDP", "spotify": "Spotify Connect",
    "http": "HTTP", "tcp": "TCP 接続確認",
}
STATE_LABELS = {"uninvestigated": "未調査", "queued": "待機中", "running": "調査中",
                "identified": "識別成功", "partial": "一部取得", "no_response": "応答なし",
                "excluded": "対象外", "error": "調査エラー", "canceled": "中止"}
STATE_HELP = {
    "uninvestigated": "調査はまだ実行されていません。",
    "queued": "調査の順番を待っています。",
    "running": "プロトコルの応答や ARP 照合を確認しています。",
    "identified": "製品名称または型式を取得しました。",
    "partial": "製品名称・型式は未確定ですが、公開情報や開放ポートを確認しました。",
    "no_response": "今回の調査では有効な識別情報を取得できませんでした。",
    "excluded": "現在の IP と MAC の対応を確認できず、今回の結果を採用できませんでした。",
    "error": "権限や通信処理などでエラーが発生しました。詳細で理由を確認できます。",
    "canceled": "待機中または実行中に中止されました。",
}
PROTOCOL_LABELS = {
    "arp_before": "事前ARP照合", "mdns": "mDNS・Bonjour", "netbios": "NetBIOS", "ssdp": "SSDP マルチキャスト",
    "ssdp_unicast": "SSDP ユニキャスト", "upnp": "UPnP XML", "spotify": "Spotify Connect",
    "http": "HTTP", "tcp": "TCP 接続", "arp_after": "保存前ARP照合",
}
PROTOCOL_STATES = {"success": "取得成功", "no_response": "応答なし", "timeout": "タイムアウト",
                   "refused": "接続拒否", "invalid": "有効な情報なし", "skipped": "未実施", "error": "処理エラー"}
IDENTITY_KEYS = ("maker", "name", "model", "kind")
MANUAL_TCP_PORTS = (80, 443, 445, 631)
SPOTIFY_FALLBACK = (Endpoint(4070, "/spotifyConnect"), Endpoint(4070, "/spotifyzc"))
ARP_TIMEOUT = 5
ARP_ATTEMPTS = 2
PROBE_TIMEOUT = 9
INVESTIGATION_TIMEOUT = PROBE_TIMEOUT + 2 * ARP_ATTEMPTS * ARP_TIMEOUT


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
        LOGGER.info("詳細調査開始 uid=%d SO_BINDTODEVICE=%s 通信上限=%d秒 ARP照合込み上限=%d秒",
                    os.geteuid(), hasattr(socket, "SO_BINDTODEVICE"), PROBE_TIMEOUT, INVESTIGATION_TIMEOUT)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()

    def publish(self, owners, profiles, new_macs, paths=None, *, mdns_error=None, reconnected=()):
        paths = paths or {}
        owners = {ip: mac for ip, mac in owners.items()
                  if mac in paths and private_address(ip) and ipaddress.IPv4Address(ip) in self.config.network}
        self.snapshot = (owners, profiles, new_macs | set(reconnected), self.clock(), paths, mdns_error)
        LOGGER.info("詳細調査の対象を更新 対象IP数=%d インターフェース=%s", len(owners),
                    ",".join(sorted({paths[mac][0] for mac in owners.values()})) or "なし")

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
                        self.store.finish_investigation(job, None, self.clock(), [], "一時的に調査を保存できませんでした",
                                                        outcome="error")
                    except sqlite3.Error:
                        # Recover running rows on the next worker loop or restart.
                        last_snapshot = None
                else:
                    last_snapshot = None
            self.stop.wait(1)

    def queue_automatic(self, snapshot):
        owners, _, fresh_macs, now, _, _ = snapshot
        if not owners:
            return
        self.store.recover_investigations()
        policy = self.config.investigation
        if not policy.auto_limit:
            return
        profiles = self.store.mdns_profiles()
        evidence = self.store.investigation_data()[1]
        eligible = []
        for mac in sorted(set(owners.values()), key=lambda mac: (mac not in fresh_macs, mac)):
            identity = combined_information(profiles.get(mac), None, evidence.get(mac, ()), "")[0]
            if identity["model"] == UNKNOWN and (identity["name"] == UNKNOWN or CONFIDENCE_RANK[identity["confidence"]] < 2):
                eligible.append(mac)
        added = self.store.enqueue_investigations(eligible, now, manual=False, priority=fresh_macs, policy=policy)
        LOGGER.info("自動詳細調査キュー 候補=%d 追加=%d", len(eligible), added)

    def execute(self, job, snapshot):
        deadline = time.monotonic() + INVESTIGATION_TIMEOUT
        owners, profiles, _, scanned_at, paths, mdns_error = snapshot
        mac = job["mac"]
        ipv4s = sorted((ip for ip, owner in owners.items() if owner == mac), key=ipaddress.IPv4Address)
        profile = profiles.get(mac)
        advertised = {}
        for address, port, path in profile.spotify_endpoints if profile else ():
            advertised.setdefault(address, set()).add(Endpoint(port, path))
        endpoints = {address: next(iter(options)) for address, options in advertised.items() if len(options) == 1}
        # Prefer an IP that the same ARP scan correlated with a Spotify advertisement.
        ip = next((ip for ip in ipv4s if ip in endpoints), ipv4s[0] if ipv4s else None)
        protocols = {}

        def record(stage, status, reason="", info=None, *, at=None):
            entry = {"status": status, "at": self.clock() if at is None else at, "reason": reason, "info": info or {}}
            protocols.setdefault(stage, []).append(entry)

        def allowed():
            latest = self.snapshot
            return bool(not self.stop.is_set() and ip and latest is not None and latest[0].get(ip) == mac
                        and latest[4].get(mac) == paths.get(mac)
                        and self.clock() - latest[3] <= self.config.interval + self.config.timeout + 15
                        and self.store.investigation_target(job, ip, self.clock()))

        if not allowed():
            self.store.finish_investigation(job, None, self.clock(), [],
                                            "現在の正常な ARP スキャンで対象を確認できません", outcome="excluded")
            LOGGER.info("詳細調査対象外 mode=%s 理由=有効なARP対応なし", "manual" if job["manual"] else "auto")
            return
        interface, local = paths[mac]
        LOGGER.info("詳細調査を処理 interface=%s mode=%s 待機秒=%d", interface,
                    "manual" if job["manual"] else "auto", self.clock() - job["requested_at"])

        def verifies_identity(stage):
            for _ in range(ARP_ATTEMPTS):
                if not allowed():
                    record(stage, "skipped", "調査中に有効な ARP 対応が失われました")
                    return False
                try:
                    matched = verify_owner(self.config, interface, ip, mac, timeout=min(ARP_TIMEOUT, remaining(deadline)))
                except (ScanTimeout, TimeoutError):
                    record(stage, "timeout", "ARP 照合の応答待ちの上限に達しました")
                    continue
                except ScanError as exc:
                    record(stage, "error", str(exc))
                    LOGGER.warning("ARP 照合処理失敗 interface=%s stage=%s reason=%s", interface, stage, exc)
                    return False
                if matched is not None:
                    if matched:
                        record(stage, "success", info={"インターフェース": interface})
                    else:
                        record(stage, "invalid", "対象 IP の MAC アドレスが一致しません")
                    return matched
                record(stage, "no_response", "ARP 照合に応答がありません")
            return False

        if not verifies_identity("arp_before"):
            reason = protocols["arp_before"][-1]
            self.store.finish_investigation(job, ip, self.clock(), [], "対象 IP の MAC アドレスを ARP で再確認できません",
                                            protocols=protocols, outcome="error" if reason["status"] == "error" else "excluded")
            return
        if profile:
            record("mdns", "success", "同じ ARP スキャンで取得した情報", {
                label: value for label, value in (
                    ("製品名称", profile.name), ("型式", profile.model), ("メーカー", profile.maker),
                    ("公開サービス", "、".join(profile.services)),
                ) if value and value != UNKNOWN
            }, at=scanned_at)
        elif mdns_error:
            status = "timeout" if "タイムアウト" in mdns_error else "error"
            record("mdns", status, mdns_error, at=scanned_at)
        elif self.config.mdns_enabled:
            record("mdns", "no_response", "同じ ARP スキャンで対象の公開情報が見つかりませんでした", at=scanned_at)
        device = self.store.device(mac)
        saved = self.store.mdns_profile(mac) or {}
        vendor = (lookup(self.config.database, mac) or device["vendor"]) if not locally_administered(mac) else ""
        quality, *_ = combined_information(saved, None, self.store.investigation_data(mac)[1].get(mac, ()), vendor)
        results, failures = [], []
        end = min(time.monotonic() + PROBE_TIMEOUT, deadline - ARP_ATTEMPTS * ARP_TIMEOUT)

        def attempt(stage, operation, timeout=1.5, *, detail="", report=True):
            if not allowed():
                record(stage, "skipped", "調査中に有効な ARP 対応が失われました")
                return None
            try:
                remaining(end)
                result = operation(min(end, time.monotonic() + timeout))
                if isinstance(result, Evidence):
                    info = dict(result.details)
                    info.update({label: value for label, value in (
                        ("製品名称", result.name), ("型式", result.model), ("メーカー", result.maker),
                        ("機器申告名称", result.reported_name),
                    ) if value})
                    if stage == "upnp" and not result.model:
                        detail = f"{detail}。有効な型式項目（modelName・modelNumber）がありません"
                    record(stage, "success", detail, info)
                elif stage in {"ssdp", "ssdp_unicast"}:
                    endpoints_found = len(result.get(ip, ()))
                    record(stage, "success" if endpoints_found else "no_response",
                           detail, {"対象の記述候補": endpoints_found})
                elif result:
                    record(stage, "success", detail)
                return result
            except TimeoutError:
                status, reason = "timeout", "応答待ちの上限に達しました"
            except ConnectionRefusedError:
                status, reason = "refused", "接続を拒否されました"
            except InterfaceBindError as exc:
                status, reason = "error", f"{exc.strerror}（errno={exc.errno}）"
            except PermissionError:
                status, reason = "error", "ソケット操作が拒否されました（SO_BINDTODEVICE と systemd の権限を確認）"
            except OSError as exc:
                status, reason = "error", f"ソケット処理に失敗しました（errno={exc.errno}）"
            except HTTPResponseError as exc:
                status, reason = "invalid", str(exc)
            except (ProbeError, ValueError):
                status, reason = "invalid", {
                    "upnp": "デバイス記述の XML または取得項目が無効です",
                    "spotify": "getInfo の JSON または取得項目が無効です",
                }.get(stage, "応答を解析できないか、識別項目がありません")
            record(stage, status, f"{detail} {reason}".strip())
            if report:
                failures.append(f"{PROTOCOL_LABELS[stage]} {PROTOCOL_STATES[status]}")
            if status == "error":
                LOGGER.warning("詳細調査通信失敗 interface=%s stage=%s reason=%s", interface, stage, reason)
            return None

        if result := attempt("netbios", lambda deadline: query_netbios(interface, local, ip, deadline), 0.8):
            results.append(result)
        if not self.ssdp_cache:
            snapshot_at_start = self.snapshot
            discovered = attempt("ssdp", lambda deadline: ssdp_search(interface, local, owners, deadline), 1.5)
            # Cache even an empty result so batches do not multicast per MAC.
            if discovered is not None and self.snapshot is snapshot_at_start:
                self.ssdp_cache = {"owners": owners, "endpoints": discovered}
        descriptions = ()
        if self.ssdp_cache.get("owners", {}).get(ip) == mac:
            descriptions = self.ssdp_cache["endpoints"].get(ip, ())
            if "ssdp" not in protocols:
                record("ssdp", "success" if descriptions else "no_response", "同じ ARP スキャンで取得した応答",
                       {"対象の記述候補": len(descriptions)})
        if not descriptions and job["manual"]:
            directed = attempt("ssdp_unicast", lambda deadline: ssdp_search(
                interface, local, owners, deadline, target=ip
            ), 1.25)
            descriptions = directed.get(ip, ()) if directed else ()
        upnp = None
        for description in descriptions:
            result = attempt("upnp", lambda deadline: parse_description(
                get_http(interface, local, ip, description, deadline)[0], description.port
            ), 1.25, detail=f"応答元の TCP {description.port} からデバイス記述を取得")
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
                and attempt("tcp", lambda deadline: check_tcp(4070, deadline), 0.7, detail="4070/TCP")):
            open_ports.add(4070)
            spotify_options = SPOTIFY_FALLBACK
        spotify_evidence = None
        for option in spotify_options:
            if self.snapshot is not snapshot:
                break
            result = attempt("spotify", lambda deadline: parse_spotify(
                get_http(interface, local, ip, option, deadline, spotify=True)[0], option.port
            ), 1.5 if spotify else 1.25, detail="mDNS の CPath" if spotify else option.path, report=bool(spotify))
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
            if result := attempt("http", lambda deadline: parse_http(
                *get_http(interface, local, ip, Endpoint(80, "/"), deadline), 80
            )):
                results.append(result)
        if job["manual"]:
            known_tcp = {result.port for result in results if result.source != "netbios"}
            for port in MANUAL_TCP_PORTS:
                if port not in known_tcp and attempt("tcp", lambda deadline: check_tcp(port, deadline), 0.25,
                                                     detail=f"{port}/TCP", report=False):
                    open_ports.add(port)
            unclassified = sorted(open_ports - known_tcp)
            if unclassified:
                results.append(Evidence("tcp", unclassified[0], details={
                    "TCP 接続を確認": "、".join(f"{port}/TCP" for port in unclassified),
                    "サービス": "不明（TCP 接続のみ確認）",
                }))
        outcome = None
        acquired = any(item["status"] == "success" for stage, attempts in protocols.items()
                       if stage != "arp_before" for item in attempts)
        if acquired and not verifies_identity("arp_after"):
            results.clear()
            for stage, records in protocols.items():
                if stage != "arp_after":
                    for item in records:
                        item["info"] = {}
            outcome = "error" if protocols["arp_after"][-1]["status"] == "error" else "excluded"
            failures.append("対象 IP の MAC アドレスを ARP で再確認できません")
        message = "、".join(failures) if failures else ("取得完了" if results else "対応サービスの応答なし")
        self.store.finish_investigation(job, ip, self.clock(), results, message, protocols=protocols, outcome=outcome)
        LOGGER.info("詳細調査終了 interface=%s sources=%s stages=%s", interface,
                    ",".join(item.source for item in results) or "なし",
                    ",".join(f"{stage}={records[-1]['status']}" for stage, records in protocols.items()))
