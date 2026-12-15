"""Verified filter operations for the two tested AirStations."""
import json
import re
import time
from html.parser import HTMLParser

import requests

MINUTES = (0, 5, 10, 30, 60)
SCHEMA = """
CREATE TABLE IF NOT EXISTS ap_filter_states (
 source_ip TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, band24 INTEGER NOT NULL, band5 INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ap_filter_jobs (
 job_id INTEGER PRIMARY KEY REFERENCES ap_jobs(id), minutes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ap_filter_window (
 id INTEGER PRIMARY KEY CHECK(id=1), deadline INTEGER, state TEXT NOT NULL
);
"""


class ApError(Exception):
    pass


def read_filter(text):
    class Parser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.states = {}

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            ident = a.get("id")
            if tag == "input" and ident in ("mac_enable_tmp", "mac_enable_tmp_5g"):
                if ident in self.states or a.get("type") != "checkbox" or "disabled" in a:
                    raise ApError("制限チェック項目異常")
                self.states[ident] = "checked" in a

    p = Parser()
    p.feed(text)
    if set(p.states) != {"mac_enable_tmp", "mac_enable_tmp_5g"} or "function setMACEnable" not in text:
        raise ApError("アクセス制限画面取得失敗")
    return tuple(p.states[key] for key in ("mac_enable_tmp", "mac_enable_tmp_5g"))


def filter_payload(text, enabled):
    from .buffalo import Form, pc_time
    read_filter(text)
    if not re.search(r"""KidsTimerEnable\s*=\s*['"]0['"]""", text):
        raise ApError("KidsTimer設定確認失敗")
    data = Form(text).data
    if set(data) != {"WIFIMACFilterEnable", "WIFIMACFilterEnable_5g", "nosave_session_num"} or not data["nosave_session_num"]:
        raise ApError("制限変更フォーム仕様不一致")
    if "function Apply" not in text or "asyncRequest" not in text or "'mac.html'" not in text:
        raise ApError("制限変更送信仕様不一致")
    data["WIFIMACFilterEnable"] = data["WIFIMACFilterEnable_5g"] = "1" if enabled else "0"
    return data, {} if enabled else {"timestampt": pc_time()}


class FilterJobs:
    def filter_view(self):
        with self.store.connection() as db:
            states = db.execute("SELECT * FROM ap_filter_states").fetchall()
            window = db.execute("SELECT * FROM ap_filter_window WHERE id=1").fetchone()
            last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac IS NULL AND desired IS NOT NULL").fetchone()[0]
        return {r["source_ip"]: r for r in states}, window, last

    def enqueue_filter(self, enabled, minutes=0, expected_last=None):
        from .buffalo import AP_MODELS
        if set(self.sources) != set(AP_MODELS) or enabled not in (0, 1) or minutes not in MINUTES or (enabled and minutes):
            raise ValueError("制限操作の指定が無効です")
        with self.store.connection(write=True) as db:
            if db.execute("SELECT 1 FROM ap_jobs WHERE state IN ('queued','running')").fetchone():
                raise ValueError("AP処理が実行中または待機中です")
            if not enabled:
                if db.execute("SELECT 1 FROM ap_filter_window").fetchone():
                    raise ValueError("先に両APの制限を有効化してください")
                last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac IS NULL AND desired IS NOT NULL").fetchone()[0]
                if expected_last is None or last != expected_last:
                    raise ValueError("確認後に操作履歴が変わりました。選び直してください")
            self._insert_filter(db, enabled, minutes, int(time.time()))

    @staticmethod
    def _insert_filter(db, enabled, minutes, now, detail=""):
        job = db.execute("INSERT INTO ap_jobs(mac,desired,state,created_at,detail) VALUES(NULL,?,'queued',?,?)",
                         (enabled, now, detail)).lastrowid
        db.execute("INSERT INTO ap_filter_jobs VALUES(?,?)", (job, minutes))

    def schedule_restore(self, db):
        now = int(time.time())
        window = db.execute("SELECT * FROM ap_filter_window WHERE id=1 AND state='active' AND deadline<=?", (now,)).fetchone()
        if window and not db.execute("SELECT 1 FROM ap_jobs WHERE state='running'").fetchone():
            cancelled = db.execute("UPDATE ap_jobs SET state='cancelled',finished_at=?,detail='自動復旧を優先したため取消。再申請してください' WHERE state='queued'", (now,)).rowcount
            if cancelled:
                db.execute("INSERT INTO notifications(kind,next_attempt) VALUES('ap_failed',?)", (now,))
            self._insert_filter(db, 1, 0, now, "自動復旧")
            db.execute("UPDATE ap_filter_window SET state='restoring' WHERE id=1")

    @staticmethod
    def interrupted_filter(db):
        row = db.execute("SELECT desired FROM ap_jobs WHERE state='running' AND mac IS NULL AND desired IS NOT NULL").fetchone()
        if row:
            if row["desired"] == 0:
                db.execute("UPDATE ap_filter_window SET deadline=?,state='active' WHERE id=1", (int(time.time()),))
            else:
                db.execute("INSERT INTO ap_filter_window VALUES(1,NULL,'failed') ON CONFLICT(id) DO UPDATE SET state='failed'")
            db.execute("DELETE FROM ap_filter_states")

    def filter_snapshot(self, ip, states):
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_filter_states VALUES(?,?,?,?) ON CONFLICT(source_ip) DO UPDATE SET checked_at=excluded.checked_at,band24=excluded.band24,band5=excluded.band5",
                       (ip, int(time.time()), *map(int, states)))

    def filter_read(self, ip, client):
        from .buffalo import read_list
        with self.store.connection(write=True) as db:
            db.execute("DELETE FROM ap_snapshots WHERE source_ip=?", (ip,))
            db.execute("DELETE FROM ap_filter_states WHERE source_ip=?", (ip,))
        values = read_list(client.page())
        self.snapshot(ip, values)
        text = client.filter_page()
        states = read_filter(text)
        self.filter_snapshot(ip, states)
        return text, states, values

    def filter_backup(self, job, ip, values):
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_job_backups VALUES(?,?,?,?)",
                       (job["id"], ip, int(time.time()), json.dumps(values)))

    def run_filter(self, job, clients):
        from .buffalo import AP_MODELS
        enabled = bool(job["desired"])
        detail = [job["detail"]] if job["detail"] else []
        error = False
        original = {}
        armed = False
        try:
            if set(clients) != set(AP_MODELS):
                raise ApError("両APの認証情報が必要です")
            # Both APs must be healthy and restricted before opening access.
            if not enabled:
                for ip, client in clients.items():
                    text, states, values = self.filter_read(ip, client)
                    if states != (True, True):
                        raise ApError("両APの制限が有効な状態で解除してください")
                    filter_payload(text, False)
                    original[ip] = values
                    self.filter_backup(job, ip, values)
                with self.store.connection(write=True) as db:
                    minutes = db.execute("SELECT minutes FROM ap_filter_jobs WHERE job_id=?", (job["id"],)).fetchone()[0]
                    started = int(time.time())
                    db.execute("INSERT INTO ap_filter_window VALUES(1,?,'active')",
                               (started + minutes * 60 if minutes else None,))
                    db.execute("INSERT INTO ap_release_periods(id,started_at) VALUES(?,?)",
                               (job["id"], started))
                armed = True
            for ip, client in clients.items():
                try:
                    text, states, values = self.filter_read(ip, client)
                    if not enabled and (states != (True, True) or values != original[ip]):
                        raise ApError("事前確認後の設定変化")
                    if enabled:
                        if not values:
                            raise ApError("空のMACリストでは制限を有効化できません")
                        self.filter_backup(job, ip, values)
                    if states != (enabled, enabled):
                        filter_payload(text, enabled)
                        with self.store.connection(write=True) as db:
                            db.execute("DELETE FROM ap_filter_states WHERE source_ip=?", (ip,))
                            db.execute("DELETE FROM ap_snapshots WHERE source_ip=?", (ip,))
                            db.execute("UPDATE ap_jobs SET detail=? WHERE id=?",
                                       (" / ".join(detail + [ip + " 制限変更確認中"]), job["id"]))
                        after_text, after = client.change_filter(text, enabled)
                        self.snapshot(ip, after)
                        actual = read_filter(after_text)
                        self.filter_snapshot(ip, actual)
                        if actual != (enabled, enabled) or set(after) != set(values):
                            raise ApError("変更後の制限またはMACリスト不一致")
                    detail.append(ip + " 確認済み")
                except (ApError, ValueError, requests.RequestException) as exc:
                    error = True
                    detail.append(ip + " " + (str(exc) if isinstance(exc, ApError) else "通信異常"))
                    # Restore independently even if one AP cannot be reached.
                    if not enabled:
                        break
        except (ApError, ValueError, requests.RequestException) as exc:
            error = True
            detail.append(str(exc) if isinstance(exc, ApError) else "通信異常")
        with self.store.connection(write=True) as db:
            if enabled:
                if error:
                    db.execute("INSERT INTO ap_filter_window VALUES(1,NULL,'failed') ON CONFLICT(id) DO UPDATE SET state='failed'")
                else:
                    db.execute("DELETE FROM ap_filter_window WHERE id=1")
                    db.execute("UPDATE ap_release_periods SET ended_at=? WHERE ended_at IS NULL", (int(time.time()),))
            elif error and armed:
                # New read-first recovery, not a replay of the disable POST.
                db.execute("UPDATE ap_filter_window SET deadline=?,state='active' WHERE id=1", (int(time.time()),))
        self.finish(job, "failed" if error else "done", " / ".join(detail) + ("。要確認" if error else "。MACリスト維持確認"))
