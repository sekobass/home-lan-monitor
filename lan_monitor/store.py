"""SQLite persistence and atomic state transitions."""

import ipaddress
import json
import os
import sqlite3
import stat
import time
from contextlib import contextmanager
from dataclasses import asdict

from .config import InvestigationPolicy
from .products import specific_names
from .scanner import UNKNOWN

DETECTED_ARP = "arp"
DETECTED_AUXILIARY = "tcp_neigh"
DETECTED_NEIGHBOR = "reachable_neigh"
DETECTED_DHCP = "dhcp_request"

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ips TEXT NOT NULL,
    vendor TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    last_seen_method TEXT NOT NULL DEFAULT 'arp',
    online INTEGER NOT NULL DEFAULT 1,
    misses INTEGER NOT NULL DEFAULT 0,
    approved INTEGER NOT NULL DEFAULT 0,
    notify_on_return INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    mac TEXT REFERENCES devices(mac),
    detail TEXT NOT NULL DEFAULT '',
    old_ips TEXT,
    new_ips TEXT
);
CREATE INDEX IF NOT EXISTS events_by_kind ON events(kind, id);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    mac TEXT REFERENCES devices(mac),
    initial_count INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt INTEGER NOT NULL,
    sent_at INTEGER
);
CREATE INDEX IF NOT EXISTS notifications_due ON notifications(next_attempt, id)
    WHERE sent_at IS NULL;
CREATE TABLE IF NOT EXISTS monitor_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    initialized INTEGER NOT NULL DEFAULT 0,
    heartbeat INTEGER,
    started_at INTEGER,
    last_scan INTEGER,
    scan_error TEXT,
    next_scan INTEGER,
    scan_requested INTEGER NOT NULL DEFAULT 0,
    notifications_enabled INTEGER NOT NULL DEFAULT 0,
    last_notification INTEGER,
    notification_error TEXT,
    notification_not_before INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO monitor_status (id) VALUES (1);
CREATE TABLE IF NOT EXISTS login_throttle (
    address TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    failures INTEGER NOT NULL
);
"""

MDNS_SCHEMA = """
CREATE TABLE IF NOT EXISTS mdns_profiles (
    mac TEXT PRIMARY KEY REFERENCES devices(mac),
    data TEXT NOT NULL,
    observed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mdns_ipv4_owners (
    ip TEXT PRIMARY KEY,
    mac TEXT REFERENCES devices(mac),
    blocked_until INTEGER NOT NULL,
    known_hosts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_reported_names (
    mac TEXT PRIMARY KEY REFERENCES devices(mac),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    source TEXT NOT NULL,
    priority INTEGER NOT NULL,
    observed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_investigations (
    mac TEXT PRIMARY KEY REFERENCES devices(mac),
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'complete', 'failed', 'canceled')),
    requested_at INTEGER NOT NULL,
    finished_at INTEGER,
    manual INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS device_evidence (
    mac TEXT NOT NULL REFERENCES devices(mac),
    source TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY(mac, source)
);
CREATE TABLE IF NOT EXISTS investigation_results (
    mac TEXT PRIMARY KEY REFERENCES device_investigations(mac),
    finished_at INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    protocols TEXT NOT NULL
);
"""

# Wait beyond the usual 120-second mDNS address-record TTL after IP reuse.
MDNS_REASSIGN_DELAY = 300
CONFIDENCE_RANK = {UNKNOWN: 0, "低": 1, "中": 2, "高": 3}
IDENTITY_FIELDS = ("name", "maker", "model", "kind")


def result_outcome(evidence, protocols, empty="no_response"):
    mdns_info = next((item["info"] for item in protocols.get("mdns", ()) if item["status"] == "success"), {})
    if any(item["name"] or item["model"] for item in evidence) or mdns_info.get("製品名称") or mdns_info.get("型式"):
        return "identified"
    statuses = {record["status"] for attempts in protocols.values() for record in attempts}
    if evidence or any(record["status"] == "success" for stage, attempts in protocols.items()
                       if not stage.startswith("arp_") for record in attempts):
        return "partial"
    return "error" if "error" in statuses else empty


EVENT_LABELS = {
    "new": "新規機器検出",
    "ip_changed": "IPアドレス変更",
    "online": "オンラインへの変更",
    "offline": "オフラインへの変更",
    "approve": "承認",
    "revoke": "承認解除",
    "delete": "機器削除",
    "notification_sent": "通知送信成功",
    "notification_failed": "通知送信失敗",
    "scan_error": "スキャンエラー",
}

NOTICE_LABELS = {
    "initial": "初回登録",
    "new": "新規機器検出",
    "return": "承認解除後の再接続",
    "test": "テスト通知",
}


def timestamp():
    return int(time.time())


def ip_set(ips):
    return json.dumps(sorted(ips, key=ipaddress.IPv4Address), separators=(",", ":"))


def merge_mdns_profile(profile, now, prior=None):
    """Keep confirmed fields independently of the latest network observation."""
    current = asdict(profile)
    current.pop("reported_name")
    current.pop("spotify_endpoints")
    old = json.loads(prior["data"]) if prior else {}
    old_time = prior["observed_at"] if prior else 0
    new_source = {"at": now, "confidence": profile.confidence, "evidence": profile.evidence}
    old_source = {"at": old_time, "confidence": old.get("confidence", UNKNOWN), "evidence": old.get("evidence", ())}
    old_sources = old.get("field_sources", {})
    old_name = old.get("name", UNKNOWN)
    old_maker = old.get("maker", UNKNOWN)
    name_conflict = (
        UNKNOWN not in {old_name, profile.name} and len(specific_names({old_name, profile.name})) > 1
    )
    maker_conflict = UNKNOWN not in {old_maker, profile.maker} and old_maker != profile.maker
    conflict = name_conflict or maker_conflict
    deciding_field = "name" if old_name != UNKNOWN else "maker"
    deciding_source = old_sources.get(deciding_field, old_source)
    # A change of identity requires an equally strong or stronger, explicit
    # competing identification. Do not mix the models of two product lines.
    replace_identity = (
        conflict and (profile.name != UNKNOWN or old_name == UNKNOWN)
        and CONFIDENCE_RANK[profile.confidence] >= CONFIDENCE_RANK.get(deciding_source["confidence"], 0)
    )
    sources = {}
    for field in IDENTITY_FIELDS:
        previous = old.get(field, UNKNOWN)
        source = old_sources.get(field, old_source)
        valid = current[field] not in {"", UNKNOWN}
        stronger = CONFIDENCE_RANK[profile.confidence] >= CONFIDENCE_RANK.get(source["confidence"], 0)
        prefer_new = replace_identity or (not conflict and valid and (previous in {"", UNKNOWN} or stronger))
        if prefer_new:
            if valid:
                sources[field] = new_source
        else:
            current[field] = previous
            if previous not in {"", UNKNOWN}:
                sources[field] = source

    if not profile.services and old.get("services"):
        current["services"] = old["services"]
        sources["services"] = old_sources.get("services", old_source)
    elif profile.services:
        sources["services"] = new_source
    identity_sources = [sources[field] for field in IDENTITY_FIELDS if field in sources]
    if identity_sources:
        best = max(identity_sources, key=lambda source: (CONFIDENCE_RANK.get(source["confidence"], 0), source["at"]))
        current["confidence"] = best["confidence"]
        current["evidence"] = best["evidence"]
    current["field_sources"] = sources
    current["latest_evidence"] = profile.evidence
    return current


class Store:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def connection(self, write=False):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            if write:
                db.execute("BEGIN IMMEDIATE")
            with db:
                yield db
        finally:
            db.close()

    def initialize(self, shared=False):
        if shared:
            # SQLite normally creates databases as 0644 before applying umask.
            # Set group write before opening SQLite so new WAL files inherit it.
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o660)
            try:
                mode = os.fstat(fd).st_mode
                if not stat.S_ISREG(mode):
                    raise ValueError("DB には通常のファイルを指定してください")
                if stat.S_IMODE(mode) != 0o660:
                    os.fchmod(fd, 0o660)
            finally:
                os.close(fd)
        # The installer initializes before either process starts. Retry WAL setup
        # if both services start together on an empty database outside systemd.
        for attempt in range(6):
            try:
                with self.connection() as db:
                    if db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
                        mode = db.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                        if mode != "wal":
                            raise RuntimeError("SQLite WAL を有効化できません")
                    db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + MDNS_SCHEMA)
                    if "priority" not in {column["name"] for column in db.execute("PRAGMA table_info(device_investigations)")}:
                        db.execute("ALTER TABLE device_investigations ADD COLUMN priority INTEGER NOT NULL DEFAULT 0")
                    if "last_seen_method" not in {column["name"] for column in db.execute("PRAGMA table_info(devices)")}:
                        db.execute("ALTER TABLE devices ADD COLUMN last_seen_method TEXT NOT NULL DEFAULT 'arp'")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or attempt == 5:
                    raise
                time.sleep(0.1 * (attempt + 1))

    @staticmethod
    def _event(db, now, kind, mac=None, detail="", old_ips=None, new_ips=None):
        db.execute(
            "INSERT INTO events (occurred_at, kind, mac, detail, old_ips, new_ips) VALUES (?, ?, ?, ?, ?, ?)",
            (now, kind, mac, detail, old_ips, new_ips),
        )

    @staticmethod
    def _enqueue(db, kind, now, mac=None, count=None):
        db.execute(
            "INSERT INTO notifications (kind, mac, initial_count, next_attempt) VALUES (?, ?, ?, ?)",
            (kind, mac, count, now),
        )

    def status(self):
        with self.connection() as db:
            return db.execute("SELECT * FROM monitor_status WHERE id = 1").fetchone()

    def dashboard(self):
        with self.connection() as db:
            db.execute("BEGIN")
            status = db.execute("SELECT * FROM monitor_status WHERE id = 1").fetchone()
            devices = db.execute("SELECT * FROM devices").fetchall()
        return status, devices

    def begin_monitor(self, now, notifications_enabled):
        with self.connection(write=True) as db:
            status = db.execute("SELECT started_at FROM monitor_status WHERE id = 1").fetchone()
            if status["started_at"] is not None:
                detail = "前回のスキャンは監視サービス停止時に中断されました"
                self._event(db, now, "scan_error", detail=detail)
                db.execute("UPDATE monitor_status SET last_scan = ?, scan_error = ? WHERE id = 1", (now, detail))
            db.execute(
                """UPDATE monitor_status SET heartbeat = ?, started_at = NULL, next_scan = ?,
                   notifications_enabled = ? WHERE id = 1""",
                (now, now, int(notifications_enabled)),
            )

    def stop_monitor(self):
        with self.connection(write=True) as db:
            db.execute("UPDATE monitor_status SET heartbeat = NULL, next_scan = NULL WHERE id = 1")

    def claim_scan(self, now, interval, *, heartbeat_interval=15):
        with self.connection(write=True) as db:
            status = db.execute("SELECT * FROM monitor_status WHERE id = 1").fetchone()
            if status["started_at"] is not None:
                return False
            if status["scan_requested"] or (status["next_scan"] is not None and status["next_scan"] <= now):
                db.execute(
                    """UPDATE monitor_status SET heartbeat = ?, started_at = ?, next_scan = ?,
                       scan_requested = 0 WHERE id = 1""",
                    (now, now, now + interval),
                )
                return True
            if status["heartbeat"] is None or status["heartbeat"] <= now - heartbeat_interval:
                db.execute("UPDATE monitor_status SET heartbeat = ? WHERE id = 1", (now,))
            return False

    def request_scan(self):
        with self.connection(write=True) as db:
            return db.execute(
                "UPDATE monitor_status SET scan_requested = 1 WHERE id = 1 AND started_at IS NULL AND scan_requested = 0"
            ).rowcount == 1

    def complete_scan(self, observations, now, notify, *, interval=300, offline_after=900, auxiliary=None,
                      neighbors=None, dhcp=None):
        arp_observations = observations
        neighbors = neighbors or {}
        occupied = {ip for observation in observations.values() for ip in observation.ips}
        neighbors = {mac: observation for mac, observation in neighbors.items()
                     if mac not in observations and not (observation.ips & occupied)}
        observations = {**observations, **neighbors}
        minimum_misses = (offline_after + interval - 1) // interval
        with self.connection(write=True) as db:
            status = db.execute("SELECT initialized FROM monitor_status WHERE id = 1").fetchone()
            initial = not status["initialized"]
            devices = {row["mac"]: row for row in db.execute("SELECT * FROM devices")}
            previous_devices = devices.copy()
            reconnected = set()
            for mac, observation in observations.items():
                ips = ip_set(observation.ips)
                method = DETECTED_NEIGHBOR if mac in neighbors else DETECTED_ARP
                old = devices.pop(mac, None)
                if old is None:
                    db.execute(
                        "INSERT INTO devices (mac, ips, vendor, first_seen, last_seen, last_seen_method) VALUES (?, ?, ?, ?, ?, ?)",
                        (mac, ips, observation.vendor, now, now, method),
                    )
                    self._event(db, now, "new", mac, "初回登録" if initial else "", new_ips=ips)
                    if notify and not initial:
                        self._enqueue(db, "new", now, mac)
                    continue
                if old["ips"] != ips:
                    self._event(db, now, "ip_changed", mac, old_ips=old["ips"], new_ips=ips)
                if old["misses"] or not old["online"] or old["last_seen_method"] != DETECTED_ARP:
                    reconnected.add(mac)
                notify_on_return = self._record_return(db, old, now, notify)
                # Existing installations have one stored MAC maker field and
                # do not mark whether an operator edited it. Preserve its value.
                vendor = old["vendor"] if old["vendor"] not in {"", UNKNOWN} else observation.vendor
                db.execute(
                    """UPDATE devices SET ips = ?, vendor = ?, last_seen = ?, last_seen_method = ?, online = 1,
                       misses = 0, notify_on_return = ? WHERE mac = ?""",
                    (ips, vendor, now, method, notify_on_return, mac),
                )
            if auxiliary:
                arp_ips = {ip for observation in observations.values() for ip in observation.ips}
                verified_owners = self._presence_owners(db, now)
                for mac, ip in auxiliary.items():
                    old = devices.get(mac)
                    if not old or ip in arp_ips or verified_owners.get(ip) != mac:
                        continue
                    devices.pop(mac)
                    notify_on_return = self._record_return(db, old, now, notify, "補助検出（TCP と近隣キャッシュ）")
                    db.execute(
                        """UPDATE devices SET last_seen = ?, last_seen_method = ?, online = 1,
                           misses = 0, notify_on_return = ? WHERE mac = ?""",
                        (now, DETECTED_AUXILIARY, notify_on_return, mac),
                    )
            for mac, old in devices.items():
                if not old["online"]:
                    continue
                misses = old["misses"] + 1
                offline = misses >= minimum_misses and now - old["last_seen"] >= offline_after
                db.execute("UPDATE devices SET misses = ?, online = ? WHERE mac = ?", (misses, int(not offline), mac))
                if offline:
                    self._event(db, now, "offline", mac)
            dhcp_new = 0
            for mac, (seen, hostname) in (dhcp or {}).items():
                old = db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
                if old is None:
                    # A client request proves that a MAC sent a packet, not that
                    # the requested IPv4 address was allocated or is reachable.
                    db.execute(
                        """INSERT INTO devices (mac, ips, vendor, first_seen, last_seen, last_seen_method, online)
                           VALUES (?, '[]', ?, ?, ?, ?, 0)""",
                        (mac, UNKNOWN, seen, seen, DETECTED_DHCP),
                    )
                    self._event(db, seen, "new", mac, "DHCP要求（IP未確認）")
                    dhcp_new += 1
                    if notify and not initial:
                        self._enqueue(db, "new", now, mac)
                elif old["last_seen_method"] == DETECTED_DHCP and seen > old["last_seen"]:
                    db.execute("UPDATE devices SET last_seen = ? WHERE mac = ?", (seen, mac))
                if hostname:
                    db.execute(
                        """INSERT INTO device_reported_names (mac, name, source, priority, observed_at)
                           VALUES (?, ?, 'DHCP ホスト名', 0, ?)
                           ON CONFLICT(mac) DO UPDATE SET name = excluded.name, source = excluded.source,
                               priority = excluded.priority, observed_at = excluded.observed_at
                           WHERE device_reported_names.priority = 0
                             AND excluded.observed_at >= device_reported_names.observed_at""",
                        (mac, hostname, seen),
                    )
            if initial and notify:
                self._enqueue(db, "initial", now, count=len(observations) + dhcp_new)
            db.execute(
                """UPDATE monitor_status SET initialized = 1, heartbeat = ?, last_scan = ?,
                   started_at = NULL, scan_error = NULL WHERE id = 1""",
                (now, now),
            )
            return (*self._track_mdns_ips(db, arp_observations, previous_devices, now), reconnected & arp_observations.keys())

    def _record_return(self, db, device, now, notify, detail=""):
        flag = device["notify_on_return"]
        if not device["online"]:
            self._event(db, now, "online", device["mac"], detail)
            if flag and not device["approved"]:
                if notify:
                    self._enqueue(db, "return", now, device["mac"])
                return 0
        return flag

    def presence_owners(self, now):
        with self.connection() as db:
            return self._presence_owners(db, now)

    @staticmethod
    def _presence_owners(db, now):
        return {row["ip"]: row["mac"] for row in db.execute(
            """SELECT o.ip, o.mac FROM mdns_ipv4_owners AS o JOIN devices AS d ON o.mac = d.mac
               WHERE o.blocked_until <= ? AND EXISTS (SELECT 1 FROM json_each(d.ips) WHERE value = o.ip)
               UNION ALL
               SELECT a.value, MIN(d.mac) FROM devices AS d JOIN json_each(d.ips) AS a
               WHERE NOT EXISTS (SELECT 1 FROM mdns_ipv4_owners AS o WHERE o.ip = a.value)
               GROUP BY a.value HAVING COUNT(*) = 1""", (now,)
        )}

    def known_tcp_ports(self, mac):
        with self.connection() as db:
            rows = db.execute(
                """SELECT data FROM device_evidence WHERE mac = ? AND source IN ('tcp', 'spotify', 'upnp', 'http')
                   ORDER BY observed_at DESC, source""", (mac,),
            )
            ports = []
            for row in rows:
                data = json.loads(row["data"])
                ports.append(data["port"])
                if data["source"] == "tcp":
                    for label in data["details"].get("TCP 接続を確認", "").split("、"):
                        port, _, protocol = label.partition("/")
                        if protocol == "TCP" and port.isascii() and port.isdecimal() and len(port) <= 5:
                            ports.append(int(port))
            return ports

    @staticmethod
    def _track_mdns_ips(db, observations, previous_devices, now):
        """Use only unique current ARP owners and retain reuse protection across restarts."""
        current = {}
        for mac, observation in observations.items():
            for ip in observation.ips:
                current[ip] = mac if ip not in current else None
        prior = {row["ip"]: row for row in db.execute("SELECT * FROM mdns_ipv4_owners")}
        # On the first scan after an upgrade, seed from the most recent legacy
        # observations. Ties with different MACs count as an ambiguous owner.
        legacy = {}
        if current.keys() - prior.keys():
            for mac, device in previous_devices.items():
                seen = device["last_seen"]
                for ip in json.loads(device["ips"]):
                    if ip not in current or ip in prior:
                        continue
                    if ip not in legacy or legacy[ip][0] < seen:
                        legacy[ip] = (seen, mac)
                    elif legacy[ip][0] == seen:
                        legacy[ip] = (seen, None)
        eligible = {}
        ignored = {}
        for ip, mac in current.items():
            old = prior.get(ip)
            old_mac = old["mac"] if old else legacy.get(ip, (0, None))[1]
            until = old["blocked_until"] if old else 0
            known_hosts = json.loads(old["known_hosts"]) if old else {}
            if (old or ip in legacy) and old_mac != mac:
                until = now + MDNS_REASSIGN_DELAY
            if not old or old_mac != mac:
                db.execute(
                    """INSERT INTO mdns_ipv4_owners (ip, mac, blocked_until, known_hosts) VALUES (?, ?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET mac = excluded.mac, blocked_until = excluded.blocked_until""",
                    (ip, mac, until, "{}"),
                )
            if mac is not None and now >= until:
                eligible[ip] = mac
                ignored[ip] = {host for host, owner in known_hosts.items() if owner != mac}
        return eligible, ignored, observations.keys() - previous_devices.keys()

    def save_mdns_profiles(self, profiles, now):
        with self.connection(write=True) as db:
            for mac, profile in profiles.items():
                # A device may have been removed since discovery started.
                if db.execute("SELECT 1 FROM devices WHERE mac = ?", (mac,)).fetchone() is None:
                    continue
                prior = db.execute("SELECT data, observed_at FROM mdns_profiles WHERE mac = ?", (mac,)).fetchone()
                merged = merge_mdns_profile(profile, now, prior)
                db.execute(
                    """INSERT INTO mdns_profiles (mac, data, observed_at) VALUES (?, ?, ?)
                       ON CONFLICT(mac) DO UPDATE SET data = excluded.data, observed_at = excluded.observed_at""",
                    (mac, json.dumps(merged, ensure_ascii=False), now),
                )
                reported = profile.reported_name
                if reported is not None:
                    db.execute(
                        """INSERT INTO device_reported_names (mac, name, source, priority, observed_at)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(mac) DO UPDATE SET name = excluded.name, source = excluded.source,
                               priority = excluded.priority, observed_at = excluded.observed_at
                           WHERE excluded.priority >= device_reported_names.priority
                             AND excluded.observed_at >= device_reported_names.observed_at""",
                        (mac, reported.name, reported.source, reported.priority, now),
                    )
                for ip, hosts in profile.addresses.items():
                    owner = db.execute("SELECT known_hosts FROM mdns_ipv4_owners WHERE ip = ? AND mac = ?", (ip, mac)).fetchone()
                    if owner is None:
                        continue
                    known_hosts = json.loads(owner["known_hosts"])
                    additions = {host: mac for host in hosts if host not in known_hosts}
                    if additions:
                        # Bound retained hostnames on an address with frequent reuse.
                        known_hosts.update(additions)
                        db.execute(
                            "UPDATE mdns_ipv4_owners SET known_hosts = ? WHERE ip = ?",
                            (json.dumps(dict(list(known_hosts.items())[-64:])), ip),
                        )

    def mdns_profiles(self):
        with self.connection() as db:
            return {
                row["mac"]: {**json.loads(row["data"]), "observed_at": row["observed_at"]}
                for row in db.execute("SELECT * FROM mdns_profiles")
            }

    def mdns_profile(self, mac):
        with self.connection() as db:
            row = db.execute("SELECT data, observed_at FROM mdns_profiles WHERE mac = ?", (mac,)).fetchone()
            return {**json.loads(row["data"]), "observed_at": row["observed_at"]} if row else None

    def reported_names(self):
        with self.connection() as db:
            return {row["mac"]: row for row in db.execute("SELECT mac, name, source, observed_at FROM device_reported_names")}

    def reported_name(self, mac):
        with self.connection() as db:
            return db.execute(
                "SELECT name, source, observed_at FROM device_reported_names WHERE mac = ?", (mac,)
            ).fetchone()

    def investigation_data(self, mac=None):
        """Read saved evidence independently of the latest investigation outcome."""
        with self.connection() as db:
            db.execute("BEGIN")
            condition, params = (" WHERE mac = ?", (mac,)) if mac is not None else ("", ())
            states = {}
            for row in db.execute(
                """SELECT j.*, r.outcome, r.protocols FROM device_investigations AS j
                   LEFT JOIN investigation_results AS r ON j.mac = r.mac
                       AND j.finished_at = r.finished_at AND j.state IN ('complete', 'failed')"""
                + (" WHERE j.mac = ?" if mac is not None else ""), params,
            ):
                entry = dict(row)
                entry["protocols"] = json.loads(row["protocols"] or "{}")
                states[row["mac"]] = entry
            evidence = {}
            for row in db.execute("SELECT * FROM device_evidence" + condition + " ORDER BY source", params):
                evidence.setdefault(row["mac"], []).append({
                    **json.loads(row["data"]), "observed_at": row["observed_at"],
                })
            for key, job in states.items():
                if not job["outcome"]:
                    if job["state"] in {"complete", "failed"}:
                        current = [item for item in evidence.get(key, ()) if item["observed_at"] == job["finished_at"]]
                        job["outcome"] = result_outcome(current, {}, "error")
                    else:
                        job["outcome"] = job["state"]
            return states, evidence

    def enqueue_investigations(self, macs, now, manual, *, priority=(), policy=InvestigationPolicy()):
        priority = set(priority)
        with self.connection(write=True) as db:
            pending = db.execute(
                "SELECT COUNT(*) FROM device_investigations WHERE state IN ('queued', 'running')"
            ).fetchone()[0]
            routine_capacity = 64 - policy.auto_limit
            added = 0
            for mac in dict.fromkeys(macs):
                if (manual and pending + added >= routine_capacity) or (not manual and added >= policy.auto_limit):
                    break
                urgent = mac in priority and not manual
                capacity = 64 if urgent else routine_capacity
                if not urgent and pending + added >= capacity:
                    continue
                previous = db.execute(
                    "SELECT state, finished_at FROM device_investigations WHERE mac = ?", (mac,)
                ).fetchone()
                if previous:
                    if previous["state"] == "queued" and urgent:
                        db.execute("UPDATE device_investigations SET priority = 1 WHERE mac = ?", (mac,))
                    if previous["state"] in {"queued", "running"}:
                        continue
                    if manual:
                        wait = 60
                    elif urgent:
                        wait = policy.reconnect_cooldown
                    else:
                        wait = policy.failure_retry if previous["state"] == "failed" else policy.refresh_interval
                    if previous["finished_at"] is not None and now - previous["finished_at"] < wait:
                        continue
                if pending + added >= capacity:
                    continue
                added += db.execute(
                    """INSERT INTO device_investigations (mac, state, requested_at, manual, priority)
                       SELECT mac, 'queued', ?, ?, ? FROM devices WHERE mac = ? AND online = 1 AND last_seen_method = 'arp'
                       ON CONFLICT(mac) DO UPDATE SET state = 'queued', requested_at = excluded.requested_at,
                           manual = excluded.manual, priority = excluded.priority, message = ''""",
                    (now, int(manual), int(urgent), mac),
                ).rowcount
            return added

    def claim_investigation(self, now):
        with self.connection(write=True) as db:
            db.execute(
                """UPDATE device_investigations SET state = 'failed', finished_at = ?,
                   message = '待機時間を超えました' WHERE state = 'queued' AND requested_at < ?""",
                (now, now - 1800),
            )
            job = db.execute(
                """SELECT * FROM device_investigations WHERE state = 'queued'
                   ORDER BY priority DESC, manual DESC, requested_at, mac LIMIT 1"""
            ).fetchone()
            if job:
                db.execute("UPDATE device_investigations SET state = 'running' WHERE mac = ?", (job["mac"],))
                db.execute("DELETE FROM investigation_results WHERE mac = ?", (job["mac"],))
            return job

    def recover_investigations(self):
        with self.connection(write=True) as db:
            db.execute("UPDATE device_investigations SET state = 'queued' WHERE state = 'running'")

    def cancel_investigations(self, now, mac=None):
        with self.connection(write=True) as db:
            return db.execute(
                """UPDATE device_investigations SET state = 'canceled', finished_at = ?, message = '中止しました'
                   WHERE state IN ('queued', 'running') AND (? IS NULL OR mac = ?)""",
                (now, mac, mac),
            ).rowcount

    @staticmethod
    def _investigation_target(db, job, ip, now):
        row = db.execute(
            """SELECT 1 FROM device_investigations AS j
               JOIN devices AS d ON d.mac = j.mac
               JOIN mdns_ipv4_owners AS o ON o.mac = d.mac
               JOIN monitor_status AS s ON s.id = 1
               WHERE j.mac = ? AND j.requested_at = ? AND j.state = 'running'
                 AND o.ip = ? AND o.blocked_until <= ? AND d.online = 1
                 AND d.last_seen_method = 'arp'
                 AND s.scan_error IS NULL AND d.last_seen = s.last_scan
                 AND EXISTS (SELECT 1 FROM json_each(d.ips) WHERE value = o.ip)""",
            (job["mac"], job["requested_at"], ip, now),
        ).fetchone()
        return row is not None

    def investigation_target(self, job, ip, now):
        with self.connection() as db:
            return self._investigation_target(db, job, ip, now)

    def finish_investigation(self, job, ip, now, evidence, message, *, protocols=None, outcome=None):
        protocols = protocols or {}
        with self.connection(write=True) as db:
            if ip and not self._investigation_target(db, job, ip, now):
                evidence = []
                protocols = {
                    stage: [item | {"info": {}} for item in attempts] for stage, attempts in protocols.items()
                }
                outcome = "excluded"
                message = "接続状況または IP と MAC の対応が変わりました"
            result = outcome or result_outcome([asdict(item) for item in evidence], protocols)
            # Keep the legacy queue state so the installed schema can be rolled back.
            state = "complete" if result == "identified" or any(item.source != "tcp" for item in evidence) else "failed"
            changed = db.execute(
                """UPDATE device_investigations SET state = ?, finished_at = ?, message = ?
                   WHERE mac = ? AND requested_at = ? AND state = 'running'""",
                (state, now, message, job["mac"], job["requested_at"]),
            ).rowcount
            if not changed:
                return
            db.execute(
                """INSERT INTO investigation_results (mac, finished_at, outcome, protocols) VALUES (?, ?, ?, ?)
                   ON CONFLICT(mac) DO UPDATE SET finished_at = excluded.finished_at,
                       outcome = excluded.outcome, protocols = excluded.protocols""",
                (job["mac"], now, result,
                 json.dumps(protocols, ensure_ascii=False)),
            )
            for result in evidence:
                current = asdict(result)
                prior = db.execute(
                    "SELECT data FROM device_evidence WHERE mac = ? AND source = ?", (job["mac"], result.source)
                ).fetchone()
                if prior:
                    old = json.loads(prior["data"])
                    previous_rank = CONFIDENCE_RANK.get(old["confidence"], 0)
                    current_rank = CONFIDENCE_RANK[result.confidence]
                    if previous_rank > current_rank or (old["model"] and not result.model):
                        continue
                    if previous_rank == current_rank and old["model"] and old["model"].casefold() != result.model.casefold():
                        old["details"]["照合結果"] = "新しい型式情報と矛盾したため前回の判定を保持"
                        db.execute("UPDATE device_evidence SET data = ? WHERE mac = ? AND source = ?",
                                   (json.dumps(old, ensure_ascii=False), job["mac"], result.source))
                        continue
                db.execute(
                    """INSERT INTO device_evidence (mac, source, observed_at, data) VALUES (?, ?, ?, ?)
                       ON CONFLICT(mac, source) DO UPDATE SET data = excluded.data, observed_at = excluded.observed_at""",
                    (job["mac"], result.source, now, json.dumps(current, ensure_ascii=False)),
                )

    def fail_scan(self, now, detail):
        with self.connection(write=True) as db:
            self._event(db, now, "scan_error", detail=detail)
            db.execute(
                """UPDATE monitor_status SET heartbeat = ?, last_scan = ?, started_at = NULL,
                   scan_error = ? WHERE id = 1""",
                (now, now, detail),
            )

    def device(self, mac):
        with self.connection() as db:
            return db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()

    def save_device(self, mac, name, location, purpose, notes):
        with self.connection(write=True) as db:
            return db.execute(
                "UPDATE devices SET name = ?, location = ?, purpose = ?, notes = ? WHERE mac = ?",
                (name, location, purpose, notes, mac),
            ).rowcount == 1

    def approval(self, mac, approved, now):
        return bool(self.approve_devices([mac], approved, now)[0])

    def approve_devices(self, macs, approved, now):
        found = changed = 0
        with self.connection(write=True) as db:
            for mac in dict.fromkeys(macs):
                row = db.execute("SELECT approved FROM devices WHERE mac = ?", (mac,)).fetchone()
                if row is None:
                    continue
                found += 1
                if bool(row["approved"]) == approved:
                    continue
                db.execute(
                    "UPDATE devices SET approved = ?, notify_on_return = ? WHERE mac = ?",
                    (int(approved), int(not approved), mac),
                )
                self._event(db, now, "approve" if approved else "revoke", mac)
                changed += 1
        return found, changed

    def delete_devices(self, expected, now):
        """Delete only still-offline, unapproved records from a reviewed snapshot.

        expected is a sequence of (mac, first_seen, last_seen) tuples.
        Returns (deleted, skipped, scan_busy). All writes share one transaction.
        """
        deleted = skipped = 0
        with self.connection(write=True) as db:
            if db.execute("SELECT started_at FROM monitor_status WHERE id = 1").fetchone()[0] is not None:
                return 0, len(expected), True
            for mac, first_seen, last_seen in dict.fromkeys(tuple(item) for item in expected):
                row = db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
                if (row is None or row["online"] or row["approved"]
                        or row["first_seen"] != first_seen or row["last_seen"] != last_seen):
                    skipped += 1
                    continue
                # Keep address-reuse quarantine, not a foreign key to the deleted
                # device. Existing hostname exclusions still prevent stale mDNS
                # advertisements from identifying a different IP owner.
                db.execute(
                    """UPDATE mdns_ipv4_owners SET mac = NULL,
                       blocked_until = MAX(blocked_until, ?) WHERE mac = ?""",
                    (now + MDNS_REASSIGN_DELAY, mac),
                )
                for table in ("investigation_results", "device_investigations", "device_evidence",
                              "device_reported_names", "mdns_profiles", "notifications", "events"):
                    db.execute(f"DELETE FROM {table} WHERE mac = ?", (mac,))
                db.execute("DELETE FROM devices WHERE mac = ?", (mac,))
                # The audit record intentionally has no FK to the removed row.
                self._event(db, now, "delete", detail=f"削除したMAC: {mac}")
                deleted += 1
        return deleted, skipped, False

    def events(self, kind="", limit=None, before=None):
        with self.connection() as db:
            return db.execute(
                """SELECT * FROM events WHERE (? = '' OR kind = ?) AND (? IS NULL OR id < ?)
                   ORDER BY id DESC LIMIT ?""",
                (kind, kind, before, before, -1 if limit is None else limit),
            ).fetchall()

    def test_notification(self, now):
        with self.connection(write=True) as db:
            status = db.execute("SELECT notifications_enabled FROM monitor_status WHERE id = 1").fetchone()
            if not status["notifications_enabled"]:
                return "disabled"
            pending = db.execute(
                "SELECT 1 FROM notifications WHERE kind = 'test' AND sent_at IS NULL"
            ).fetchone()
            if pending:
                return "pending"
            self._enqueue(db, "test", now)
            return "queued"

    def due_notification(self, now):
        with self.connection() as db:
            return db.execute(
                """SELECT * FROM notifications WHERE sent_at IS NULL AND next_attempt <= ?
                   AND (SELECT notification_not_before FROM monitor_status WHERE id = 1) <= ?
                   ORDER BY next_attempt, id LIMIT 1""",
                (now, now),
            ).fetchone()

    def finish_notification(self, notice, now, error=None, retry_after=0):
        attempts = notice["attempts"] + 1
        with self.connection(write=True) as db:
            # A deletion can race an in-flight notification. Do not attach
            # its result to a deleted device or a reused notification ID.
            current = db.execute("SELECT * FROM notifications WHERE id = ?", (notice["id"],)).fetchone()
            if current is None or dict(current) != dict(notice):
                return
            label = NOTICE_LABELS[notice["kind"]]
            if error:
                delay = max(min(3600, 30 * 2 ** min(attempts - 1, 7)), retry_after)
                db.execute(
                    "UPDATE notifications SET attempts = ?, next_attempt = ? WHERE id = ?",
                    (attempts, now + delay, notice["id"]),
                )
                self._event(db, now, "notification_failed", notice["mac"], f"{label}：{error}")
            else:
                db.execute(
                    "UPDATE notifications SET attempts = ?, sent_at = ? WHERE id = ?",
                    (attempts, now, notice["id"]),
                )
                self._event(db, now, "notification_sent", notice["mac"], label)
            db.execute(
                """UPDATE monitor_status SET last_notification = ?, notification_error = ?,
                   notification_not_before = ? WHERE id = 1""",
                (now, error, now + max(5, retry_after)),
            )

    def reserve_login(self, address, now):
        """Count attempts before hashing, including concurrent requests."""
        with self.connection(write=True) as db:
            db.execute("DELETE FROM login_throttle WHERE window_start <= ?", (now - 300,))
            row = db.execute("SELECT failures FROM login_throttle WHERE address = ?", (address,)).fetchone()
            if row and row["failures"] >= 5:
                return False
            db.execute(
                """INSERT INTO login_throttle (address, window_start, failures) VALUES (?, ?, 1)
                   ON CONFLICT(address) DO UPDATE SET failures = failures + 1""",
                (address, now),
            )
            return True

    def clear_login_failures(self, address):
        with self.connection(write=True) as db:
            db.execute("DELETE FROM login_throttle WHERE address = ?", (address,))
