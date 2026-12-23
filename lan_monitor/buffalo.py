"""Explicit BUFFALO MAC changes; never retry a configuration POST."""
import argparse
import fcntl
import html
import json
import logging
import os
import re
import sqlite3
import time
from datetime import datetime
from html.parser import HTMLParser
from zoneinfo import ZoneInfo

import requests

from .ap_access import normalize_mac
from .ap_filter import SCHEMA as FILTER_SCHEMA, FilterJobs, read_filter, filter_payload, ApError

AP_MODELS = {"192.168.3.16": "WSR-1166DHPL2", "192.168.3.17": "WSR-1166DHPL"}
PROTECTED = frozenset(("c4:3c:ea:e6:c8:40", "58:27:8c:28:d5:18",
                       "b8:27:eb:83:40:40", "b8:27:eb:79:60:b3", "b8:27:eb:d6:15:15"))
REQUIRED = {"nosave_session_num", "SelectItem", "Editindex", "MACList",
            "WIFIAccessControlList", "saveflag"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS ap_jobs (
 id INTEGER PRIMARY KEY, mac TEXT, desired INTEGER, state TEXT NOT NULL,
 created_at INTEGER NOT NULL, finished_at INTEGER, detail TEXT NOT NULL DEFAULT ''
);
-- Migrate the legacy one-active-job index without dropping any rows.
DROP INDEX IF EXISTS ap_one_active;
CREATE UNIQUE INDEX IF NOT EXISTS ap_one_running ON ap_jobs((1))
 WHERE state='running';
CREATE UNIQUE INDEX IF NOT EXISTS ap_one_pending_mac ON ap_jobs(mac)
 WHERE mac IS NOT NULL AND state IN ('queued','running');
CREATE TABLE IF NOT EXISTS ap_snapshots (
 source_ip TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, macs TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ap_job_backups (
 job_id INTEGER NOT NULL REFERENCES ap_jobs(id), source_ip TEXT NOT NULL,
 checked_at INTEGER NOT NULL, macs TEXT NOT NULL, PRIMARY KEY(job_id,source_ip)
);
""" + FILTER_SCHEMA
class Form(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.data = {}
        self.inside = False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = True
        if tag == "input" and self.inside:
            name = a.get("name")
            if name and a.get("type", "text") in ("hidden", "text") and "disabled" not in a:
                value = a.get("value") or ""
                if name in self.data and self.data[name] != value:
                    raise ApError("フォーム初期値不一致")
                self.data[name] = value

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def read_list(text):
    counts = set(re.findall(r'var\s+macnum\s*=\s*"(\d+)"', text))
    if "function MacAdd" not in text or len(counts) != 1:
        raise ApError("MAC登録画面取得失敗")
    count = int(counts.pop())
    if not 0 <= count <= 64:
        raise ApError("登録件数異常")
    result = []
    for i in range(1, count + 1):
        match = re.search(r'id\s*=\s*["\']?mac_text' + str(i) +
                          r'(?:["\']|\s|>)[^>]*>', text, re.I)
        if not match:
            raise ApError("MAC取得失敗")
        raw = text[match.end():].split("</", 1)[0]
        try:
            result.append(normalize_mac(html.unescape(raw)))
        except ValueError:
            raise ApError("MAC形式異常") from None
    if len(set(result)) != count:
        raise ApError("登録件数不一致")
    return result


def pc_time():
    now = datetime.now(ZoneInfo("Asia/Tokyo"))
    return now.strftime("%a %b %d %Y %H:%M:%S GMT%z") + " (Japan Standard Time)"


def payload(text, mac, desired):
    current = read_list(text)
    data = Form(text).data
    if not REQUIRED.issubset(data) or not data["nosave_session_num"] or data["saveflag"] != "0":
        raise ApError("POSTフォーム初期状態異常")
    action = "add" if desired else "delete"
    name = "MacAdd" if desired else "MacDelete"
    match = re.search(r'function\s+' + name + r'\s*\([^)]*\).*?(?=\n\s*function\s|\s*</script>)', text, re.S)
    if not match:
        raise ApError("操作仕様確認失敗")
    js = match.group()
    if not re.search(r'id_selectItem["\']\s*\)\s*\.value\s*=\s*["\']' + action + r'["\']', js):
        raise ApError("操作命令確認失敗")
    if desired:
        if mac in current or len(current) >= 64:
            raise ApError("重複登録または登録上限")
        if not all(x in js for x in ("id_maclist", "id_wificontrollist_tmp", "id_saveflag")):
            raise ApError("追加仕様不一致")
        data.update(SelectItem="add", Editindex="", MACList=mac.upper(),
                    WIFIAccessControlList=mac.upper(), saveflag="0")
    else:
        if mac in PROTECTED or mac not in current or "id_edit_index" not in js:
            raise ApError("削除対象外または削除仕様不一致")
        data.update(SelectItem="delete", Editindex=str(current.index(mac) + 1))
    if "asyncRequest" in js:
        return data, {"timestampt": pc_time()}
    if ".submit()" in js:
        return data, {}
    raise ApError("送信仕様確認失敗")


class Buffalo:
    def __init__(self, ip, password, session_factory=requests.Session):
        if ip not in AP_MODELS or not password:
            raise ApError("APまたは認証情報が未設定")
        self.ip, self.password = ip, password
        self.base = "http://" + ip + "/"
        self.encoding = "utf-8" if ip.endswith(".16") else "cp932"
        self.session = session_factory()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": "Mozilla/5.0"})

    def get(self, page):
        r = self.session.get(self.base + page, timeout=5, allow_redirects=False)
        if r.status_code != 200:
            raise ApError("管理画面 HTTP 異常")
        r.encoding = self.encoding
        return r.text

    def authenticate(self, login):
        title = re.search(r"<title>\s*([^<]+)</title>", login, re.I)
        if not title or title.group(1).strip() != AP_MODELS[self.ip] + " - BUFFALO AirStation":
            raise ApError("機種確認失敗")
        form = Form(login).data
        if "authform" not in login or "nosave_session_num" not in form:
            raise ApError("認証フォーム取得失敗")
        self.session.cookies.set("mobile", "false")
        self.session.post(self.base + "login.html", data={
            "nosave_Username": "admin", "nosave_Password": self.password,
            "MobileDevice": "0", "nosave_session_num": form["nosave_session_num"]},
            headers={"Referer": self.base + "login.html", "Origin": self.base.rstrip("/")},
            timeout=10, allow_redirects=False)

    def page(self, recovery=False):
        # 35 seconds first, then probe at 5-second intervals for up to 120 seconds.
        start = time.monotonic()
        if recovery:
            time.sleep(35)
        attempted = False
        while True:
            try:
                page = self.get("mac_reg.html")
                if "function MacAdd" in page:
                    read_list(page)
                    return page
                # Only authenticate on the expected, confirmed login redirect.
                if not attempted and 'location.replace' in page:
                    if self.ip.endswith(".16") and "../login_time.html" in page:
                        initial = self.get("login_time.html")
                        token = Form(initial).data.get("nosave_session_num", "")
                        if token.isdecimal():
                            self.session.post(self.base + "redirect.html", data={
                                "PageName": "login_time.html", "nosave_PCTIME": pc_time(),
                                "nosave_session_num": token}, timeout=5, allow_redirects=False)
                            login = self.get("login.html")
                        else:
                            login = ""
                    elif "../login.html" in page:
                        login = self.get("login.html")
                    else:
                        login = ""
                    if "authform" in login:
                        attempted = True
                        self.authenticate(login)
                        page = self.get("mac_reg.html")
                        if "function MacAdd" in page:
                            read_list(page)
                            return page
                        # Do not submit another password if the first was rejected.
                        raise ApError("認証後の登録画面確認失敗")
            except requests.RequestException:
                if not recovery or attempted:
                    raise ApError("AP通信失敗") from None
            if not recovery or time.monotonic() - start >= 120:
                raise ApError("管理画面復帰・認証確認失敗")
            time.sleep(5)

    def change(self, text, mac, desired):
        data, params = payload(text, mac, desired)
        try:
            self.session.post(self.base + "mac_reg.html", data=data, params=params,
                              headers={"Referer": self.base + "mac_reg.html"},
                              timeout=20, allow_redirects=False)
        except requests.RequestException:
            pass  # Unknown result: only read/verify, never repeat POST.
        return self.page(recovery=True)

    def filter_page(self):
        text = self.get("mac.html")
        read_filter(text)
        return text

    def change_filter(self, text, enabled):
        data, params = filter_payload(text, enabled)
        try:
            self.session.post(self.base + "mac.html", data=data, params=params,
                              headers={"Referer": self.base + "mac.html", "Origin": self.base.rstrip("/")},
                              timeout=20, allow_redirects=False)
        except requests.RequestException:
            pass  # Only read and verify after an uncertain POST.
        macs = read_list(self.page(recovery=True))
        return self.filter_page(), macs


QUEUE_LIMIT = 50
COOLDOWN_SECONDS = 30


class Jobs(FilterJobs):
    def __init__(self, store, sources):
        self.store, self.sources = store, tuple(sources)

    @staticmethod
    def check_queue(db, mac):
        if mac is not None and db.execute("SELECT COUNT(*) FROM ap_jobs WHERE state='queued' AND mac IS NOT NULL").fetchone()[0] >= QUEUE_LIMIT:
            raise ValueError("AP待機件数の上限（50件）に達しました")
        if db.execute("SELECT 1 FROM ap_jobs WHERE state IN ('queued','running') AND mac IS NULL AND desired IS NOT NULL").fetchone():
            raise ValueError("アクセス制限変更中または待機中です")
        if db.execute("SELECT 1 FROM ap_jobs WHERE state IN ('queued','running') AND mac IS ?", (mac,)).fetchone():
            raise ValueError("同じ対象のAP処理が実行中または待機中です")

    def enqueue(self, mac=None, expected_desired=None):
        if set(self.sources) != set(AP_MODELS):
            raise ValueError("自動操作は検証済みの2台に限定しています")
        with self.store.connection(write=True) as db:
            if mac is not None:
                mac = normalize_mac(mac)
            self.check_queue(db, mac)
            if mac is not None:
                mac = normalize_mac(mac)
                row = db.execute("SELECT desired FROM ap_requests WHERE mac=?", (mac,)).fetchone()
                if row is None:
                    raise ValueError("申請を先に保存してください")
                desired = row["desired"]
                if expected_desired is not None and desired != expected_desired:
                    raise ValueError("申請内容が変わりました。画面を更新してください")
                if not desired and mac in PROTECTED:
                    raise ValueError("管理機器は削除できません")
            else:
                desired = None
            db.execute("INSERT INTO ap_jobs(mac,desired,state,created_at) VALUES(?,?,'queued',?)",
                       (mac, desired, int(time.time())))

    def approve_and_register(self, names, now):
        """Approve new LAN devices and queue AP registration in one transaction.

        Any rejected AP request rolls back the entire approval batch.
        Actual AP changes are performed asynchronously by the existing worker.
        """
        from .ap_access import ApAccess
        if set(self.sources) != set(AP_MODELS):
            raise ValueError("自動操作は検証済みの2台に限定しています")

        def queue(db, mac):
            if normalize_mac(mac) != mac:
                raise ValueError("MACアドレスが無効です")
            if self.paused(db):
                raise ValueError("AP処理が異常停止中です。一覧取得で状態を確認してください")
            self.check_queue(db, mac)
            ApAccess.save_request(db, mac, names[mac], 1, now)
            db.execute("INSERT INTO ap_jobs(mac,desired,state,created_at) VALUES(?,1,'queued',?)",
                       (mac, now))

        return self.store.approve_devices(names, True, now, on_change=queue)

    def revoke_and_remove(self, names, expected, now):
        """Revoke LAN approval and queue confirmed AP removals atomically."""
        from .ap_access import ApAccess
        if set(self.sources) != set(AP_MODELS):
            raise ValueError("自動操作は検証済みの2台に限定しています")

        def queue(db, mac):
            if normalize_mac(mac) != mac or mac in PROTECTED:
                raise ValueError("管理機器または無効なMACは削除できません")
            if self.paused(db):
                raise ValueError("AP処理が異常停止中です。一覧取得で状態を確認してください")
            current = db.execute("SELECT first_seen FROM devices WHERE mac=?", (mac,)).fetchone()
            last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac=?", (mac,)).fetchone()[0]
            if (current["first_seen"], last) != tuple(expected[mac]):
                raise ValueError("確認後に機器またはAP操作履歴が変わりました。選択し直してください")
            self.check_queue(db, mac)
            ApAccess.save_request(db, mac, names[mac], 0, now)
            db.execute("INSERT INTO ap_jobs(mac,desired,state,created_at) VALUES(?,0,'queued',?)",
                       (mac, now))

        return self.store.approve_devices(names, False, now, on_change=queue)

    def submit(self, mac, name, desired, expected_job_id=None):
        """Persist the request and queue exactly one job atomically."""
        from .ap_access import ApAccess
        if set(self.sources) != set(AP_MODELS):
            raise ValueError("自動操作は検証済みの2台に限定しています")
        mac = normalize_mac(mac)
        if desired not in (0, 1):
            raise ValueError("登録・削除の指定を確認してください")
        if not desired and mac in PROTECTED:
            raise ValueError("管理機器は削除できません")
        now = int(time.time())
        with self.store.connection(write=True) as db:
            self.check_queue(db, mac)
            if expected_job_id is not None:
                last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac=?", (mac,)).fetchone()[0]
                if last != expected_job_id:
                    raise ValueError("確認後に操作履歴が変わりました。削除を選び直してください")
            ApAccess.save_request(db, mac, name, desired, now)
            db.execute("INSERT INTO ap_jobs(mac,desired,state,created_at) VALUES(?,?,'queued',?)",
                       (mac, desired, now))

    def view(self):
        with self.store.connection() as db:
            jobs = db.execute("""SELECT * FROM ap_jobs WHERE state IN ('queued','running')
                OR id IN (SELECT id FROM ap_jobs ORDER BY id DESC LIMIT 30)
                ORDER BY id DESC""").fetchall()
            rows = db.execute("SELECT * FROM ap_snapshots").fetchall()
        return jobs, {r["source_ip"]: (r["checked_at"], set(json.loads(r["macs"]))) for r in rows}

    @staticmethod
    def paused(db):
        last = db.execute("""SELECT state FROM ap_jobs
            WHERE state='failed' OR (state='done' AND mac IS NULL AND desired IS NULL)
            ORDER BY COALESCE(finished_at,created_at) DESC,id DESC LIMIT 1""").fetchone()
        return bool(last and last["state"] == "failed")

    def claim(self):
        # Idle polling must not compete for SQLite's single writer lock.
        with self.store.connection() as db:
            pending = db.execute("SELECT 1 FROM ap_jobs WHERE state='queued'").fetchone()
            restore = db.execute("SELECT 1 FROM ap_filter_window WHERE id=1 AND state='active' AND deadline<=?", (int(time.time()),)).fetchone()
            if not pending and not restore:
                return None
        with self.store.connection(write=True) as db:
            if db.execute("SELECT 1 FROM ap_jobs WHERE state='running'").fetchone():
                return None
            self.schedule_restore(db)
            if self.paused(db):
                row = db.execute("""SELECT * FROM ap_jobs WHERE state='queued'
                    AND mac IS NULL AND (desired IS NULL OR desired=1)
                    ORDER BY CASE WHEN desired=1 THEN 0 ELSE 1 END,id LIMIT 1""").fetchone()
            else:
                row = db.execute("SELECT * FROM ap_jobs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
            if row:
                now = int(time.time())
                if row["mac"] is None and now - row["created_at"] > 300:
                    db.execute("UPDATE ap_jobs SET state='cancelled',finished_at=?,detail='待機期限切れ。再申請してください' WHERE id=?", (now,row["id"]))
                    return None
                if row["mac"] is not None or (row["mac"] is None and row["desired"] == 0):
                    previous = db.execute("SELECT MAX(finished_at) FROM ap_jobs WHERE desired IS NOT NULL AND state IN ('done','failed')").fetchone()[0]
                    if previous is not None and now < previous + COOLDOWN_SECONDS:
                        return None
                db.execute("UPDATE ap_jobs SET state='running' WHERE id=?", (row["id"],))
            return row

    def recover_interrupted(self):
        with self.store.connection(write=True) as db:
            if not db.execute("SELECT 1 FROM ap_jobs WHERE state='running'").fetchone():
                return
            self.interrupted_filter(db)
            db.execute("DELETE FROM ap_snapshots")
            db.execute("UPDATE ap_jobs SET state='failed',finished_at=?,detail='処理中断。自動再送なし。実機一覧を確認してください' WHERE state='running'", (int(time.time()),))
            db.execute("INSERT INTO notifications(kind,next_attempt) VALUES('ap_failed',?)", (int(time.time()),))

    def finish(self, job, state, detail):
        now = int(time.time())
        with self.store.connection(write=True) as db:
            db.execute("UPDATE ap_jobs SET state=?,detail=?,finished_at=? WHERE id=?",
                       (state, detail, now, job["id"]))
            if state != "done":
                db.execute("INSERT INTO notifications(kind,next_attempt) VALUES('ap_failed',?)", (now,))

    def snapshot(self, ip, values):
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_snapshots VALUES(?,?,?) ON CONFLICT(source_ip) DO UPDATE SET checked_at=excluded.checked_at,macs=excluded.macs",
                       (ip, int(time.time()), json.dumps(values)))

    def run(self, job, clients):
        if job["mac"] is None and job["desired"] is not None:
            self.run_filter(job, clients)
            return
        mac, desired = job["mac"], job["desired"]
        detail = []
        try:
            # Preflight both APs before modifying either. Persist full lists.
            original = {}
            for ip, client in clients.items():
                with self.store.connection(write=True) as db:
                    db.execute("DELETE FROM ap_snapshots WHERE source_ip=?", (ip,))
                text = client.page()
                values = read_list(text)
                original[ip] = values
                self.snapshot(ip, values)
                if mac is not None:
                    if bool(mac in values) != bool(desired):
                        payload(text, mac, desired)  # validate both forms before first write
                    with self.store.connection(write=True) as db:
                        db.execute("INSERT INTO ap_job_backups VALUES(?,?,?,?)",
                                   (job["id"], ip, int(time.time()), json.dumps(values)))
            if mac is None:
                for ip, client in clients.items():
                    with self.store.connection(write=True) as db:
                        db.execute("DELETE FROM ap_filter_states WHERE source_ip=?", (ip,))
                    self.filter_snapshot(ip, read_filter(client.filter_page()))
                self.finish(job, "done", "両AP一覧・制限状態取得完了")
                return
            for ip, client in clients.items():
                with self.store.connection() as db:
                    row = db.execute("SELECT desired FROM ap_requests WHERE mac=?", (mac,)).fetchone()
                if row is None or row["desired"] != desired:
                    raise ApError("申請内容変更のため停止")
                text = client.page()
                values = read_list(text)
                if values != original[ip]:
                    raise ApError("事前確認後の登録リスト変化")
                expected = set(values)
                if bool(mac in values) != bool(desired):
                    if desired:
                        expected.add(mac)
                    else:
                        expected.remove(mac)
                    # Mark old snapshot unknown before any possible write.
                    with self.store.connection(write=True) as db:
                        db.execute("DELETE FROM ap_snapshots WHERE source_ip=?", (ip,))
                        db.execute("DELETE FROM ap_confirmations WHERE source_ip=? AND mac=?", (ip, mac))
                        db.execute("UPDATE ap_jobs SET detail=? WHERE id=?",
                                   (" / ".join(detail + [ip + " 変更結果確認中"]), job["id"]))
                    after = read_list(client.change(text, mac, desired))
                    self.snapshot(ip, after)
                    if set(after) != expected:
                        raise ApError("変更後の登録リスト不一致")
                else:
                    self.snapshot(ip, values)
                from .ap_access import ApAccess
                ApAccess(self.store, self.sources).confirm(mac, ip, desired, int(time.time()))
                detail.append(ip + " 確認済み")
            self.finish(job, "done", " / ".join(detail))
        except (ApError, ValueError, requests.RequestException) as exc:
            # Never log HTTP bodies, URLs, credentials or exception representations.
            reason = str(exc) if isinstance(exc, ApError) else "通信または登録情報異常"
            self.finish(job, "failed", " / ".join(detail + [reason + "。自動再送なし。一覧取得で確認してください"]))


def main():
    from .config import Config
    from .store import Store, db_busy
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    config = Config.load(args.config)
    if set(config.ap_sources) != set(AP_MODELS):
        parser.error("検証済みのAPを設定してください")
    passwords = {ip: os.environ.get("BUFFALO_AP" + ip.rsplit(".", 1)[1] + "_PASSWORD", "")
                 for ip in AP_MODELS}
    if not all(passwords.values()):
        parser.error("両APの管理パスワードを設定してください")
    store = Store(config.database)
    store.initialize()
    jobs = Jobs(store, config.ap_sources)
    with config.database.with_name("ap-worker.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        logging.info("AP専用処理サービス起動")
        recover = True
        while True:
            try:
                if recover:
                    jobs.recover_interrupted()
                    recover = False
                job = jobs.claim()
                if not job:
                    time.sleep(2)
                    continue
                recover = True
                clients = {ip: Buffalo(ip, password) for ip, password in passwords.items()}
                try:
                    jobs.run(job, clients)
                    recover = False
                finally:
                    for client in clients.values():
                        client.session.close()
            except sqlite3.OperationalError as exc:
                if not db_busy(exc):
                    raise
                logging.warning("AP処理 SQLite ロック。DB復旧確認まで実機操作を停止（自動再送なし）")
                time.sleep(2)


if __name__ == "__main__":
    main()
