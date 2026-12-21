"""Local operator CLI; no direct AP writes or credential handling."""
import argparse
from datetime import datetime
from zoneinfo import ZoneInfo

from .ap_access import normalize_mac
from .buffalo import AP_MODELS, Jobs
from .config import Config
from .store import Store


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/home-lan-monitor/config.toml")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("refresh", "compare", "status"):
        sub.add_parser(command)
    add = sub.add_parser("add")
    add.add_argument("mac")
    add.add_argument("--name", required=True)
    remove = sub.add_parser("remove")
    remove.add_argument("mac")
    remove.add_argument("--name", default="旧登録MAC")
    remove.add_argument("--yes", action="store_true", required=True)
    args = parser.parse_args()
    config = Config.load(args.config)
    if not config.database.is_file():
        parser.error("既存DBが見つかりません")
    store = Store(config.database)
    jobs = Jobs(store, config.ap_sources)
    try:
        if args.command == "refresh":
            jobs.enqueue()
            print("一覧取得を待機列に追加しました")
        elif args.command in ("add", "remove"):
            mac = normalize_mac(args.mac)
            jobs.submit(mac, args.name, int(args.command == "add"))
            print("両APへの変更要求を待機列に追加しました:", mac)
        elif args.command == "status":
            rows, _ = jobs.view()
            with store.connection() as db:
                print("異常後の待機停止:", jobs.paused(db))
            for row in rows:
                print(row["id"], row["mac"], row["desired"], row["state"], row["detail"])
        else:
            _, snapshots = jobs.view()
            with store.connection() as db:
                approved = {r["mac"] for r in db.execute("SELECT mac FROM devices WHERE approved=1")}
            print("LAN承認済み:", len(approved))
            for ip in AP_MODELS:
                if ip not in snapshots:
                    print(ip, "未取得・確認不能")
                    continue
                at, registered = snapshots[ip]
                print(ip, datetime.fromtimestamp(at, ZoneInfo("Asia/Tokyo")), "登録数:", len(registered))
                print("AP登録あり・LAN未承認:", ", ".join(sorted(registered - approved)) or "なし")
                print("LAN承認済み・AP未登録:", ", ".join(sorted(approved - registered)) or "なし")
            if set(snapshots) == set(AP_MODELS):
                a, b = (snapshots[ip][1] for ip in AP_MODELS)
                print("AP間の差分:", ", ".join(sorted(a ^ b)) or "なし")
            else:
                return 1
    except ValueError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
