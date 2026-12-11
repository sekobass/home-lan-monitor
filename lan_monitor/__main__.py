"""Command-line entry points for installation and service startup."""

import argparse
import logging
import sqlite3
import sys

from .config import Config, NotificationConfig
from .store import Store


def main():
    parser = argparse.ArgumentParser(prog="python -m lan_monitor")
    parser.add_argument("--config", default="config.local.toml")
    parser.add_argument("command", choices=("init-db", "set-password", "monitor", "dashboard", "update-oui"))
    parser.add_argument("--group", help="set-password が作成する認証ファイルの読み取りグループ")
    parser.add_argument("--shared", action="store_true", help="init-db で DB ファイルをグループ書き込み可能にする")
    args = parser.parse_args()
    if args.group is not None and args.command != "set-password":
        parser.error("--group は set-password 専用です")
    if args.shared and args.command != "init-db":
        parser.error("--shared は init-db 専用です")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        config = Config.load(args.config)
        if args.command == "set-password":
            from .auth import set_password

            set_password(config.auth_file, group=args.group)
        elif args.command == "init-db":
            Store(config.database).initialize(shared=args.shared)
        elif args.command == "update-oui":
            from .oui import download_registry

            count = download_registry(config.database.with_name("oui.json"))
            logging.info("IEEE メーカー情報を更新しました（%d 件）", count)
        elif args.command == "monitor":
            from .monitor import Monitor

            Monitor(config, NotificationConfig.from_environment()).run()
        else:
            from waitress import create_server

            from .web import create_app

            try:
                server = create_server(
                    create_app(config), host=str(config.host), port=config.port,
                    expose_tracebacks=False, clear_untrusted_proxy_headers=True,
                    ident="home-lan-monitor", max_request_body_size=65536,
                )
            except OSError as exc:
                logging.error("管理画面を %s:%s で起動できません（OS エラー %s）", config.host, config.port, exc.errno)
                return 1
            logging.info("管理画面を起動しました: %s:%s", config.host, config.port)
            server.run()
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, sqlite3.Error) as exc:
        # Some parser errors include configuration values. Keep service logs generic.
        logging.error("%s の実行に失敗しました（%s）。設定、ファイル権限、DB を確認してください。", args.command, type(exc).__name__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
