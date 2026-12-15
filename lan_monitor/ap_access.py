"""BUFFALO syslog observations and a separate AP approval ledger."""
import argparse
import logging
import re
import socket
import sqlite3
import time

AP_SCHEMA = """
CREATE TABLE IF NOT EXISTS ap_events (
    id INTEGER PRIMARY KEY,
    received_at INTEGER NOT NULL,
    source_ip TEXT NOT NULL,
    ap_mac TEXT NOT NULL,
    category TEXT NOT NULL,
    kind TEXT NOT NULL,
    station_mac TEXT,
    interface TEXT,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ap_events_station ON ap_events(station_mac, kind, id);
CREATE INDEX IF NOT EXISTS ap_events_time ON ap_events(received_at);
CREATE TABLE IF NOT EXISTS ap_requests (
    mac TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    desired INTEGER NOT NULL CHECK(desired IN (0, 1)),
    changed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ap_confirmations (
    mac TEXT NOT NULL REFERENCES ap_requests(mac) ON DELETE CASCADE,
    source_ip TEXT NOT NULL,
    present INTEGER NOT NULL CHECK(present IN (0, 1)),
    checked_at INTEGER NOT NULL,
    PRIMARY KEY(mac, source_ip)
);
CREATE TABLE IF NOT EXISTS ap_request_history (
    id INTEGER PRIMARY KEY,
    mac TEXT NOT NULL,
    action TEXT NOT NULL,
    source_ip TEXT,
    changed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ap_release_periods (
    id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, ended_at INTEGER,
    estimated INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS ap_release_open ON ap_release_periods((1)) WHERE ended_at IS NULL;
CREATE TABLE IF NOT EXISTS ap_release_candidates (
    period_id INTEGER NOT NULL REFERENCES ap_release_periods(id), mac TEXT NOT NULL,
    first_seen INTEGER NOT NULL, received_at INTEGER NOT NULL, source_ip TEXT NOT NULL,
    dismissed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(period_id,mac)
);
CREATE TABLE IF NOT EXISTS ap_release_migration (
    id INTEGER PRIMARY KEY CHECK(id=1)
);
CREATE TRIGGER IF NOT EXISTS ap_release_capture AFTER INSERT ON ap_events
WHEN NEW.kind='authenticated' AND NEW.station_mac IS NOT NULL
BEGIN
    INSERT INTO ap_release_candidates(period_id,mac,first_seen,received_at,source_ip)
    SELECT id,NEW.station_mac,NEW.received_at,NEW.received_at,NEW.source_ip
    FROM ap_release_periods WHERE ended_at IS NULL AND NEW.received_at>=started_at
    ON CONFLICT(period_id,mac) DO UPDATE SET
        first_seen=MIN(first_seen,excluded.first_seen),
        source_ip=CASE WHEN excluded.received_at>=received_at THEN excluded.source_ip ELSE source_ip END,
        received_at=MAX(received_at,excluded.received_at);
END;
"""
MAC = r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"
HEADER = re.compile(r"^(?:<\d{1,3}>)?\s*\[(" + MAC + r")\]\s+AP([0-9a-fA-F]{12})\s+([A-Z0-9_-]+):\s*(.*)$")
STATION = re.compile(r"^(wlan[0-9]+(?:-va[0-9]+)?) (had associated successfully|set key done in WPA2PSK|had disassociated|had deauthenticated):\s*(" + MAC + r")$")
KINDS = {
    ("WIRELESS", "had associated successfully"): "associated",
    ("AUTH", "set key done in WPA2PSK"): "authenticated",
    ("WIRELESS", "had disassociated"): "disassociated",
    ("WIRELESS", "had deauthenticated"): "deauthenticated",
}
KIND_LABELS = {"associated": "無線接続", "authenticated": "WPA2認証成功", "disassociated": "切断", "deauthenticated": "認証解除", "other": "その他"}
RETENTION = 30 * 86400
MAX_EVENTS = 50000


def normalize_mac(value):
    value = value.strip().replace("-", ":").lower()
    if not re.fullmatch(MAC, value):
        raise ValueError("MACアドレスの形式が無効です")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("端末のユニキャストMACアドレスを指定してください")
    return value


def parse_packet(data):
    # Bound the amount of untrusted text and never treat it as an authorization.
    if len(data) > 4096:
        return None
    text = data.decode("utf-8", errors="replace").strip("\r\n\0 ")
    text = "".join(char if char.isprintable() else " " for char in text)
    match = HEADER.fullmatch(text)
    if not match:
        return None
    ap_mac, identifier, category, message = match.groups()
    if ap_mac.replace(":", "").lower() != identifier.lower():
        return None
    station = STATION.fullmatch(message)
    kind, mac, interface = "other", None, None
    if station:
        iface, event, address = station.groups()
        kind = KINDS.get((category, event), "other")
        if kind != "other":
            try:
                mac = normalize_mac(address)
            except ValueError:
                return None
            interface = iface
    return ap_mac.lower(), category, kind, mac, interface, message[:2048]


def migrate_release_history(db):
    """One-time reconstruction from old verified operations and retained logs."""
    if db.execute("SELECT 1 FROM ap_release_migration WHERE id=1").fetchone():
        return
    window = db.execute("SELECT * FROM ap_filter_window WHERE id=1").fetchone()
    releases = db.execute("""SELECT j.id,j.state,MAX(b.checked_at) AS started
        FROM ap_jobs j JOIN ap_filter_jobs f ON f.job_id=j.id
        JOIN ap_job_backups b ON b.job_id=j.id
        WHERE j.mac IS NULL AND j.desired=0
        GROUP BY j.id HAVING COUNT(*)=2 ORDER BY j.id""").fetchall()
    for row in releases:
        end = db.execute("""SELECT finished_at FROM ap_jobs
            WHERE id>? AND mac IS NULL AND desired=1 AND state='done'
            ORDER BY id LIMIT 1""", (row["id"],)).fetchone()
        active = window is not None and row["id"] == releases[-1]["id"] and end is None
        if row["state"] != "done" and not active:
            continue
        if end is None and not active:
            continue
        ended = end["finished_at"] if end else None
        db.execute("INSERT OR IGNORE INTO ap_release_periods VALUES(?,?,?,1)", (row["id"], row["started"], ended))
        db.execute("""INSERT OR IGNORE INTO ap_release_candidates(period_id,mac,first_seen,received_at,source_ip)
            SELECT ?,e.station_mac,MIN(e.received_at),MAX(e.received_at),
            (SELECT x.source_ip FROM ap_events x WHERE x.station_mac=e.station_mac
                AND x.kind='authenticated' AND x.received_at>=? AND (? IS NULL OR x.received_at<=?)
                ORDER BY x.received_at DESC,x.id DESC LIMIT 1)
            FROM ap_events e WHERE e.kind='authenticated' AND e.station_mac IS NOT NULL
                AND e.received_at>=? AND (? IS NULL OR e.received_at<=?)
            GROUP BY e.station_mac""", (row["id"],row["started"],ended,ended,row["started"],ended,ended))
    db.execute("INSERT INTO ap_release_migration VALUES(1)")


class ApAccess:
    def __init__(self, store, sources):
        self.store = store
        self.sources = tuple(str(source) for source in sources)

    def record(self, source, data, now):
        if source not in self.sources:
            return False
        parsed = parse_packet(data)
        if parsed is None:
            return False
        with self.store.connection(write=True) as db:
            db.execute(
                "INSERT INTO ap_events(received_at,source_ip,ap_mac,category,kind,station_mac,interface,message) VALUES (?,?,?,?,?,?,?,?)",
                (now, source, *parsed),
            )
            db.execute("DELETE FROM ap_events WHERE received_at < ?", (now - RETENTION,))
            db.execute("DELETE FROM ap_events WHERE id <= (SELECT MAX(id)-? FROM ap_events)", (MAX_EVENTS,))
        return True

    def latest(self, now):
        # Latest successful authentication is historical evidence, not proof of
        # current association; UDP logs can be lost or reordered.
        if not self.sources:
            return {}
        placeholders = ",".join("?" for _ in self.sources)
        with self.store.connection() as db:
            rows = db.execute(f"""
                SELECT e.*, EXISTS(
                    SELECT 1 FROM ap_events d
                    WHERE d.station_mac=e.station_mac AND d.source_ip=e.source_ip
                    AND d.id>e.id AND d.kind IN ('disassociated','deauthenticated')
                ) AS disconnected
                FROM ap_events e JOIN (
                    SELECT station_mac, MAX(id) AS id FROM ap_events
                    WHERE kind='authenticated' AND received_at>=? AND source_ip IN ({placeholders})
                    GROUP BY station_mac
                ) last ON last.id=e.id
            """, (now - RETENTION, *self.sources)).fetchall()
        return {row["station_mac"]: row for row in rows}

    def recent(self, now, limit=100):
        if not self.sources:
            return []
        placeholders = ",".join("?" for _ in self.sources)
        with self.store.connection() as db:
            return db.execute(
                f"SELECT * FROM ap_events WHERE received_at>=? AND source_ip IN ({placeholders}) ORDER BY id DESC LIMIT ?",
                (now - RETENTION, *self.sources, limit),
            ).fetchall()

    def release_candidates(self):
        with self.store.connection() as db:
            periods = db.execute("SELECT * FROM ap_release_periods ORDER BY id DESC").fetchall()
            rows = db.execute("""SELECT c.*,p.started_at,p.ended_at,p.estimated
                FROM ap_release_candidates c JOIN ap_release_periods p ON p.id=c.period_id
                WHERE c.dismissed=0 ORDER BY c.received_at DESC,c.period_id DESC""").fetchall()
        return rows, periods

    def dismiss_candidate(self, mac, period_id):
        mac = normalize_mac(mac)
        with self.store.connection(write=True) as db:
            return db.execute("""UPDATE ap_release_candidates SET dismissed=1
                WHERE mac=? AND period_id<=? AND dismissed=0""", (mac, period_id)).rowcount

    def requests(self):
        with self.store.connection() as db:
            rows = db.execute("SELECT * FROM ap_requests ORDER BY changed_at DESC, mac").fetchall()
            checks = db.execute("SELECT * FROM ap_confirmations").fetchall()
        return rows, {(row["mac"], row["source_ip"]): row for row in checks}

    def set_request(self, mac, name, desired, now):
        with self.store.connection(write=True) as db:
            self.save_request(db, mac, name, desired, now)

    @staticmethod
    def save_request(db, mac, name, desired, now):
        """Save a validated request inside the caller's write transaction."""
        mac = normalize_mac(mac)
        name = name.strip()
        if len(name) > 100 or not name or desired not in (0, 1):
            raise ValueError("機器名と登録・削除の指定を確認してください")
        if db.execute("SELECT 1 FROM ap_jobs WHERE mac=? AND state IN ('queued','running')", (mac,)).fetchone():
            raise ValueError("AP処理中の申請は変更できません")
        prior = db.execute("SELECT * FROM ap_requests WHERE mac=?", (mac,)).fetchone()
        if prior is None:
            if db.execute("SELECT COUNT(*) FROM ap_requests").fetchone()[0] >= 4096:
                raise ValueError("登録件数の上限に達しました")
            db.execute("INSERT INTO ap_requests VALUES (?,?,?,?)", (mac, name, desired, now))
        elif prior["desired"] != desired or prior["name"] != name:
            db.execute("UPDATE ap_requests SET name=?,desired=?,changed_at=? WHERE mac=?", (name, desired, now, mac))
            if prior["desired"] != desired:
                db.execute("DELETE FROM ap_confirmations WHERE mac=?", (mac,))
        else:
            return
        db.execute("INSERT INTO ap_request_history(mac,action,changed_at) VALUES (?,?,?)",
                   (mac, "request_add" if desired else "request_remove", now))

    def confirm(self, mac, source, present, now):
        mac = normalize_mac(mac)
        if source not in self.sources or present not in (0, 1):
            raise ValueError("APと確認状態を指定してください")
        with self.store.connection(write=True) as db:
            if db.execute("SELECT 1 FROM ap_requests WHERE mac=?", (mac,)).fetchone() is None:
                raise ValueError("未登録の申請です")
            db.execute("""INSERT INTO ap_confirmations VALUES (?,?,?,?)
                          ON CONFLICT(mac,source_ip) DO UPDATE SET
                          present=excluded.present,checked_at=excluded.checked_at""",
                       (mac, source, present, now))
            db.execute("INSERT INTO ap_request_history(mac,action,source_ip,changed_at) VALUES (?,?,?,?)",
                       (mac, "confirmed_present" if present else "confirmed_absent", source, now))


def main():
    from .config import Config
    from .store import Store
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    config = Config.load(args.config)
    if not config.ap_sources:
        parser.error("[ap] sources に受信対象APを指定してください")
    store = Store(config.database)
    store.initialize()
    access = ApAccess(store, config.ap_sources)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((str(config.host), 514))
        logging.info("BUFFALO syslog UDP 514 受信開始")
        while True:
            data, address = sock.recvfrom(65535)
            try:
                access.record(address[0], data, int(time.time()))
            except sqlite3.Error:
                # Report the loss without logging MAC addresses or raw payloads.
                logging.error("APログをSQLiteに保存できませんでした")


if __name__ == "__main__":
    main()
