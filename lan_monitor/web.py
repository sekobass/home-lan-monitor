"""Authenticated Flask dashboard. All privileged work is requested through SQLite."""

import csv
import hmac
import io
import ipaddress
import json
import secrets
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from flask import (
    Flask, Response, abort, flash, redirect, render_template, request, session, url_for,
)
from werkzeug.exceptions import SecurityError
from werkzeug.security import check_password_hash

from .auth import Auth
from .scanner import UNKNOWN
from .store import EVENT_LABELS, Store, timestamp

JAPAN = ZoneInfo("Asia/Tokyo")
EDIT_FIELDS = {"name": 100, "location": 100, "purpose": 100, "notes": 1000}
SORT_LABELS = {
    "recent": "最終検出が新しい順",
    "first": "初回検出が新しい順",
    "name": "機器名順",
    "ip": "IPアドレス順",
    "mac": "MACアドレス順",
}
EDIT_LABELS = {"name": "手動登録名称", "location": "設置場所", "purpose": "用途", "notes": "備考"}
MDNS_FIELD_LABELS = {
    "name": "自動識別名称", "maker": "メーカー", "model": "推定型式",
    "kind": "機器種別", "services": "公開サービス",
}


def display_time(value):
    return "—" if value is None else datetime.fromtimestamp(value, JAPAN).strftime("%Y-%m-%d %H:%M:%S")


def display_ips(value):
    return ", ".join(json.loads(value)) if value else "—"


def visible_name(row, profiles):
    auto_name = profiles.get(row["mac"], {}).get("name", UNKNOWN)
    manual_name = row["name"] if row["name"] != UNKNOWN else ""
    if not auto_name or auto_name == UNKNOWN:
        return manual_name
    if manual_name and auto_name.casefold() != manual_name.casefold():
        return f"{auto_name}（{manual_name}）"
    return auto_name


def filtered_devices(rows, args, profiles):
    approval = args.get("approval", "")
    online = args.get("online", "")
    sort = args.get("sort", "recent")
    query = args.get("q", "").strip()[:200].casefold()
    matches = []
    for row in rows:
        if approval in {"0", "1"} and row["approved"] != int(approval):
            continue
        if online in {"0", "1"} and row["online"] != int(online):
            continue
        if query:
            profile = profiles.get(row["mac"], {})
            values = (
                *(row[field] for field in (*EDIT_FIELDS, "mac", "ips", "vendor")),
                profile.get("name", ""), profile.get("maker", ""), profile.get("model", ""),
                *profile.get("hostnames", ()), *profile.get("services", ()),
            )
            if not any(query in value.casefold() for value in values):
                continue
        matches.append(row)
    key = {
        "recent": lambda row: -row["last_seen"],
        "first": lambda row: -row["first_seen"],
        "name": lambda row: visible_name(row, profiles).casefold(),
        "ip": lambda row: tuple(map(ipaddress.IPv4Address, json.loads(row["ips"]))),
        "mac": lambda row: row["mac"],
    }.get(sort, lambda row: -row["last_seen"])
    return sorted(matches, key=lambda row: (key(row), row["mac"]))


def csv_response(filename, headers, rows):
    def encode_row(values):
        output = io.StringIO()
        safe = []
        for value in values:
            # Prevent spreadsheet formula execution, including whitespace-prefixed values.
            if isinstance(value, str) and (
                value.startswith(("\t", "\r", "\n")) or value.lstrip()[:1] in ("=", "+", "-", "@")
            ):
                value = "'" + value
            safe.append(value)
        csv.writer(output).writerow(safe)
        return output.getvalue()

    def generate():
        yield "\ufeff" + encode_row(headers)
        for row in rows:
            yield encode_row(row)

    return Response(
        generate(), content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def create_app(config, auth=None):
    if auth is None:
        auth = Auth.load(config.auth_file)
    store = Store(config.database)
    store.initialize()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=auth.secret_key, TRUSTED_HOSTS=[str(config.host)],
        SESSION_COOKIE_NAME="home_lan_monitor_session", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8), SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=65536,
    )
    app.add_template_filter(display_time, "datetime")
    app.add_template_filter(display_ips, "ips")

    @app.context_processor
    def template_globals():
        def csrf_token():
            if "_csrf" not in session:
                session["_csrf"] = secrets.token_urlsafe(32)
            return session["_csrf"]

        return {"csrf_token": csrf_token}

    @app.before_request
    def validate_request():
        try:
            client = ipaddress.IPv4Address(request.remote_addr or "")
        except ipaddress.AddressValueError:
            abort(403)
        if client not in config.network:
            abort(403)
        if request.endpoint in (None, "static"):
            return
        if request.endpoint != "login" and not session.get("authenticated"):
            return redirect(url_for("login"), code=303)
        if request.method == "POST":
            submitted = request.form.get("_csrf", "")
            expected = session.get("_csrf")
            if not expected or not hmac.compare_digest(expected.encode(), submitted.encode()):
                abort(400)

    @app.after_request
    def security_headers(response):
        response.headers.update({
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
                "base-uri 'none'; form-action 'self'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        })
        return response

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def error_page(error):
        if isinstance(error, SecurityError):
            # No trusted URL adapter exists for an invalid Host.
            return Response("無効なホストです。", status=400, mimetype="text/plain")
        wording = {
            400: "リクエストを処理できません。画面を開き直してください。",
            403: "このネットワークからはアクセスできません。",
            404: "指定されたページや機器が見つかりません。",
            413: "送信された内容が大きすぎます。",
        }
        return render_template("error.html", message=wording[error.code]), error.code

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("authenticated"):
            return redirect(url_for("dashboard"), code=303)
        if request.method == "POST":
            address = request.remote_addr
            if not store.reserve_login(address, timestamp()):
                flash("試行回数の上限に達しました。時間をおいて再試行してください。", "error")
                return render_template("login.html"), 429
            password = request.form.get("password", "")
            if 1 <= len(password) <= 256 and check_password_hash(auth.password_hash, password):
                store.clear_login_failures(address)
                session.clear()
                session.permanent = True
                session["authenticated"] = True
                return redirect(url_for("dashboard"), code=303)
            flash("パスワードが正しくありません。", "error")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.get("/")
    def dashboard():
        status, rows = store.dashboard()
        profiles = store.mdns_profiles()
        online = sum(row["online"] for row in rows)
        approved = sum(row["approved"] for row in rows)
        now = timestamp()
        heartbeat = status["heartbeat"]
        running = heartbeat is not None and 0 <= now - heartbeat <= config.timeout + 35
        return render_template(
            "dashboard.html", status=status, running=running, rows=filtered_devices(rows, request.args, profiles),
            total=len(rows), online=online, approved=approved, sort_labels=SORT_LABELS,
            profiles=profiles, visible_name=visible_name, mdns_field_labels=MDNS_FIELD_LABELS,
        )

    @app.route("/devices/<mac>/edit", methods=["GET", "POST"])
    def edit(mac):
        row = store.device(mac)
        if row is None:
            abort(404)
        profile = store.mdns_profile(mac)
        if request.method == "POST":
            form = {field: request.form.get(field, "").strip() for field in EDIT_FIELDS}
            if any(len(form[field]) > maximum for field, maximum in EDIT_FIELDS.items()):
                flash("各項目の文字数制限を確認してください。", "error")
                return render_template(
                    "edit.html", row=row, form=form, fields=EDIT_FIELDS, labels=EDIT_LABELS, profile=profile,
                ), 400
            store.save_device(mac, **form)
            flash("機器情報を保存しました。", "success")
            return redirect(url_for("dashboard"), code=303)
        return render_template("edit.html", row=row, form=row, fields=EDIT_FIELDS, labels=EDIT_LABELS, profile=profile)

    @app.post("/devices/<mac>/<action>")
    def change_approval(mac, action):
        if action not in {"approve", "revoke"} or not store.approval(mac, action == "approve", timestamp()):
            abort(404)
        flash("機器を承認しました。" if action == "approve" else "機器の承認を解除しました。", "success")
        return redirect(url_for("dashboard"), code=303)

    @app.post("/scan")
    def manual_scan():
        if store.request_scan():
            flash("スキャンをリクエストしました。監視サービスが順次実行します。", "success")
        else:
            flash("スキャンは実行中または待機中です。", "info")
        return redirect(url_for("dashboard"), code=303)

    @app.post("/notifications/test")
    def test_notification():
        result = store.test_notification(timestamp())
        messages = {
            "queued": ("テスト通知をキューに追加しました。", "success"),
            "pending": ("テスト通知はすでに送信待ちです。", "info"),
            "disabled": ("通知は無効です。監視サービスの設定と稼働状態を確認してください。", "error"),
        }
        flash(*messages[result])
        return redirect(url_for("dashboard"), code=303)

    @app.get("/history")
    def history():
        kind = request.args.get("kind", "")
        if kind and kind not in EVENT_LABELS:
            abort(400)
        before = request.args.get("before", type=int)
        if before is not None and not 1 <= before <= 2**63 - 1:
            abort(400)
        rows = store.events(kind, limit=51, before=before)
        return render_template(
            "history.html", rows=rows[:50], kind=kind, labels=EVENT_LABELS,
            next_cursor=rows[49]["id"] if len(rows) > 50 else None, before=before,
        )

    @app.get("/devices.csv")
    def devices_csv():
        _, rows = store.dashboard()
        profiles = store.mdns_profiles()
        return csv_response(
            "home-lan-devices.csv",
            ("承認状態", "接続状態", "機器名", "IPアドレス", "MACアドレス", "メーカー", "設置場所", "用途",
             "初回検出（JST）", "最終検出（JST）", "備考"),
            (
                ("承認済み" if row["approved"] else "未確認", "オンライン" if row["online"] else "オフライン",
                 row["name"], display_ips(row["ips"]), row["mac"], row["vendor"], row["location"], row["purpose"],
                 display_time(row["first_seen"]), display_time(row["last_seen"]), row["notes"])
                for row in filtered_devices(rows, request.args, profiles)
            ),
        )

    @app.get("/history.csv")
    def history_csv():
        kind = request.args.get("kind", "")
        if kind and kind not in EVENT_LABELS:
            abort(400)
        return csv_response(
            "home-lan-history.csv", ("日時（JST）", "イベント", "MACアドレス", "詳細", "変更前IP", "検出・変更後IP"),
            (
                (display_time(row["occurred_at"]), EVENT_LABELS[row["kind"]], row["mac"], row["detail"],
                 display_ips(row["old_ips"]), display_ips(row["new_ips"]))
                for row in store.events(kind)
            ),
        )

    return app
