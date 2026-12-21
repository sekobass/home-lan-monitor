"""Single worker for scans and persistent notification delivery."""

import base64
import fcntl
import logging
import signal
import sqlite3
import threading
from contextlib import contextmanager, nullcontext
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .investigation import Investigator
from .mdns import DiscoveryError, discover
from .presence import AuxiliaryPresence
from .scanner import ScanError, scan
from .store import Store, timestamp, db_busy

LOGGER = logging.getLogger(__name__)


class WorkerAlreadyRunning(RuntimeError):
    pass


@contextmanager
def worker_lock(database):
    # Hold a single lock for the lifetime of the worker. Keep the file in
    # place so that concurrent starters always lock the same inode.
    path = database.with_name(database.name + ".worker.lock")
    with path.open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WorkerAlreadyRunning("監視サービスはすでに稼働中です") from None
        yield


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # The topic and bearer token must stay with the configured server.
        return None


def notice_content(notice):
    if notice["kind"] == "ap_failed":
        return "自宅LAN AP設定処理異常", "AP接続管理の操作結果を確認してください。自動再送は行いません。"
    if notice["kind"] == "initial":
        return (
            "自宅LAN監視 初回登録",
            f"初回スキャンが完了しました。{notice['initial_count']}台の機器を検出しました。管理画面から機器を確認してください。",
        )
    if notice["kind"] == "test":
        return "自宅LAN監視 テスト通知", "管理画面から送信したテスト通知です。"
    if notice["kind"] == "return":
        return "自宅LAN 機器の再接続", "承認解除後の機器が再接続しました。管理画面から確認してください。"
    return "自宅LAN 新規機器検出", "未確認のネットワーク機器を検出しました。管理画面から確認してください。"


def send_notice(config, notice):
    title, message = notice_content(notice)
    # ntfy accepts RFC 2047 header values for non-ASCII titles.
    encoded_title = base64.b64encode(title.encode("utf-8")).decode("ascii")
    headers = {"Title": f"=?UTF-8?B?{encoded_title}?=", "Content-Type": "text/plain; charset=utf-8"}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"
    request = Request(f"{config.server}/{config.topic}", message.encode("utf-8"), headers, method="POST")
    try:
        with build_opener(NoRedirects()).open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                return f"HTTP {response.status}", 0
    except HTTPError as exc:
        try:
            value = exc.headers.get("Retry-After", "")
            retry = min(int(value), 86400) if value.isascii() and value.isdecimal() and len(value) <= 10 else 0
            return f"HTTP {exc.code}", retry
        finally:
            exc.close()
    except (URLError, OSError, ValueError, HTTPException):
        return "HTTPS 通信または応答の確認に失敗しました", 0
    return None, 0


class Monitor:
    def __init__(self, config, notifications, *, scanner=scan, sender=send_notice, clock=timestamp):
        self.config = config
        self.notifications = notifications
        self.scanner = scanner
        self.sender = sender
        self.clock = clock
        self.store = Store(config.database)
        self.auxiliary_presence = AuxiliaryPresence(config, self.store) if config.auxiliary_presence else None
        self.mdns_error = None
        self.investigator = None

    def tick(self):
        scanned = self.store.claim_scan(self.clock(), self.config.interval)
        mdns_scan = None
        ownership = new_macs = None
        if scanned:
            try:
                observations = self.scanner(self.config)
            except ScanError as exc:
                self.store.fail_scan(self.clock(), str(exc))
                LOGGER.warning("スキャン失敗: %s", exc)
                if self.investigator:
                    self.investigator.publish({}, {}, set())
            else:
                path = getattr(observations, "probe_path", None)
                auxiliary = self.auxiliary_presence.confirm(observations, path, self.clock()) if path and self.auxiliary_presence else {}
                ownership, ignored, new_macs, reconnected = self.store.complete_scan(
                    observations, self.clock(), self.notifications.enabled,
                    interval=self.config.interval, offline_after=self.config.offline_after, auxiliary=auxiliary,
                )
                LOGGER.info("スキャン完了: ARP %d 台、補助 %d 台", len(observations), len(auxiliary))
                if self.config.mdns_enabled:
                    mdns_scan = (observations, ownership, ignored, new_macs | reconnected)
        notice = None
        if self.notifications.enabled:
            notice = self.store.due_notification(self.clock())
            if notice is not None:
                error, retry_after = self.sender(self.notifications, notice)
                self.store.finish_notification(notice, self.clock(), error, retry_after)
                if error:
                    LOGGER.warning("ntfy 送信失敗: %s", error)
        profiles = self.refresh_mdns(*mdns_scan) if mdns_scan is not None else {}
        if self.investigator and ownership is not None:
            paths = {mac: device.probe_path for mac, device in observations.items() if device.probe_path}
            self.investigator.publish(ownership, profiles, new_macs, paths,
                                      reconnected=reconnected,
                                      mdns_error=self.mdns_error if mdns_scan is not None else None)
        return scanned or notice is not None

    def refresh_mdns(self, observations, owners, ignored, new_macs):
        try:
            profiles = discover(self.config, observations, owners, ignored, new_macs, self.clock())
        except DiscoveryError as exc:
            if str(exc) != self.mdns_error:
                self.mdns_error = str(exc)
                LOGGER.warning("mDNS 取得をスキップ: %s", exc)
            return {}
        self.mdns_error = None
        if profiles:
            self.store.save_mdns_profiles(profiles, self.clock())
        return profiles

    def run(self):
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        with worker_lock(self.config.database):
            self.store.initialize()
            self.store.begin_monitor(self.clock(), self.notifications.enabled)
            investigator = (
                Investigator(self.config, self.store, self.clock) if self.config.enhanced_discovery else nullcontext()
            )
            try:
                with investigator as self.investigator:
                    recover = False
                    while not stop.is_set():
                        try:
                            if recover:
                                self.store.begin_monitor(self.clock(), self.notifications.enabled)
                                recover = False
                            if not self.tick():
                                stop.wait(2)
                        except sqlite3.OperationalError as exc:
                            if not db_busy(exc):
                                raise
                            recover = True
                            LOGGER.warning("LAN監視 SQLite ロック。次回に新規スキャンで復旧します")
                            stop.wait(2)
            finally:
                self.investigator = None
                self.store.stop_monitor()
