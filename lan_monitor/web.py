"""Authenticated Flask dashboard. All privileged work is requested through SQLite."""

import csv
import hmac
import io
import ipaddress
import json
import secrets
from collections import Counter
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from flask import (
    Flask, Response, abort, flash, redirect, render_template, request, session, url_for,
)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.exceptions import SecurityError
from werkzeug.security import check_password_hash

from .ap_access import ApAccess, normalize_mac
from .ap_filter import MINUTES
from .buffalo import Jobs, AP_MODELS, PROTECTED
from .auth import Auth
from .investigation import PROTOCOL_LABELS, PROTOCOL_STATES, SOURCE_LABELS, STATE_HELP, STATE_LABELS, combined_information
from .lan_probe import PORT_LABELS
from .oui import locally_administered, lookup
from .scanner import UNKNOWN
from .store import CONFIDENCE_RANK, DETECTED_AUXILIARY, EVENT_LABELS, Store, timestamp

JAPAN = ZoneInfo("Asia/Tokyo")
EDIT_FIELDS = {"name": 100, "location": 100, "purpose": 100, "notes": 1000}
DEVICE_COLUMNS = (
    ("approval", "承認状態", 106), ("online", "接続状態", 116),
    ("name", "名称", 224), ("ip", "IPアドレス", 150), ("mac", "MACアドレス", 175),
    ("reported_name", "機器申告名称", 232), ("maker", "メーカー", 142),
    ("model", "推定型式", 152), ("kind", "機器種別", 140), ("confidence", "識別確度", 104),
    ("location", "設置場所", 130), ("purpose", "用途", 130),
    ("first", "初回検出日時", 175), ("recent", "最終検出日時", 175),
    ("notes", "備考", 192), ("details", "mDNS・Bonjour詳細", 202), ("actions", "操作", 275),
)
SORT_COLUMNS = {key for key, _, _ in DEVICE_COLUMNS[:-2]}
DEFAULT_DEVICE_SORT = "default"
TEXT_FILTER_COLUMNS = DEVICE_COLUMNS[2:-2]
SUMMARY_COLUMNS = (("actions", "操作"), ("approval", "承認状態"), ("online", "接続状態"),
                   ("name", "名称"), ("ip", "IPアドレス"), ("maker", "メーカー"),
                   ("model", "推定型式"), ("outcome", "調査結果"))
EDIT_LABELS = {"name": "手動登録名称", "location": "設置場所", "purpose": "用途", "notes": "備考"}
MDNS_FIELD_LABELS = {
    "name": "自動識別名称", "maker": "メーカー", "model": "推定型式",
    "kind": "機器種別", "services": "公開サービス",
}


def display_time(value, unavailable="—"):
    return unavailable if value is None else datetime.fromtimestamp(value, JAPAN).strftime("%Y-%m-%d %H:%M:%S")


def display_ips(value):
    return ", ".join(json.loads(value)) if value else "—"


def visible_name(manual_name, auto_name):
    manual_name = manual_name if manual_name != UNKNOWN else ""
    if not auto_name or auto_name == UNKNOWN:
        return manual_name
    if manual_name and auto_name.casefold() != manual_name.casefold():
        return f"{auto_name}（{manual_name}）"
    return auto_name


def device_values(row, profile, reported):
    auto_name = profile.get("name") or UNKNOWN
    model = profile.get("model") or UNKNOWN
    maker = profile.get("maker")
    auxiliary = row["last_seen_method"] == DETECTED_AUXILIARY
    if model != UNKNOWN:
        if auto_name == UNKNOWN:
            auto_name = model
        elif auto_name == "BUFFALO ルーター":
            auto_name = f"BUFFALO {model}"
    return {
        "approval": "承認済み" if row["approved"] else "未確認",
        "online": ("補助オンライン" if auxiliary else "オンライン") if row["online"] else "オフライン",
        "detection_method": "TCP と近隣キャッシュ" if auxiliary else "ARP",
        "name": visible_name(row["name"], auto_name) or "名称未設定",
        "auto_name": auto_name,
        "ip": (display_ips(row["ips"]) if row["ips"] else "") or UNKNOWN,
        "mac": row["mac"],
        "reported_name": reported["name"] if reported else UNKNOWN,
        "maker": maker if maker and maker != UNKNOWN else (
            profile.get("oui_vendor", row["vendor"]) or UNKNOWN
        ),
        "model": model,
        "kind": profile.get("kind") or UNKNOWN,
        "confidence": profile.get("confidence") or UNKNOWN,
        "location": row["location"] or "—",
        "purpose": row["purpose"] or "—",
        "first": display_time(row["first_seen"], UNKNOWN),
        "recent": display_time(row["last_seen"], UNKNOWN),
        "notes": row["notes"] or "—",
    }


def device_filters(args):
    filters = {}
    for key in ("q", "approval", "online", *(f"filter_{column}" for column, _, _ in TEXT_FILTER_COLUMNS)):
        value = args.get(key, "").strip()[:256]
        if value:
            filters[key] = value
    sort = args.get("sort", DEFAULT_DEVICE_SORT)
    filters["sort"] = sort if sort in SORT_COLUMNS else DEFAULT_DEVICE_SORT
    direction = args.get("direction")
    filters["direction"] = direction if direction in {"asc", "desc"} else (
        "desc" if filters["sort"] in {"recent", "first"} else "asc"
    )
    return filters


def filtered_devices(rows, filters, profiles, reported_names):
    approval = filters.get("approval", "")
    online = filters.get("online", "")
    query = filters.get("q", "").casefold()
    column_terms = [(key, filters[f"filter_{key}"].casefold()) for key, _, _ in TEXT_FILTER_COLUMNS
                    if f"filter_{key}" in filters]
    matches = []
    for row in rows:
        if approval in {"0", "1"} and row["approved"] != int(approval):
            continue
        if online in {"0", "1"} and row["online"] != int(online):
            continue
        profile = profiles.get(row["mac"], {})
        values = device_values(row, profile, reported_names.get(row["mac"]))
        if any(term not in values[key].casefold() for key, term in column_terms):
            continue
        searchable = (*values.values(), row["name"], row["vendor"],
                      *profile.get("hostnames", ()), *profile.get("services", ()))
        if query and not any(query in value.casefold() for value in searchable):
            continue
        matches.append((row, values))

    sort = filters["sort"]

    def key(record):
        row, values = record
        if sort == DEFAULT_DEVICE_SORT:
            return row["approved"], -row["online"], tuple(map(ipaddress.IPv4Address, json.loads(row["ips"])))
        if sort == "ip":
            return tuple(map(ipaddress.IPv4Address, json.loads(row["ips"])))
        if sort in {"first", "recent"}:
            return row["first_seen" if sort == "first" else "last_seen"]
        if sort == "confidence":
            return CONFIDENCE_RANK.get(values[sort], 0)
        return values[sort].casefold()

    # Keep the MAC tie-break stable when the chosen direction changes.
    matches.sort(key=lambda record: record[0]["mac"])
    return sorted(matches, key=key, reverse=sort != DEFAULT_DEVICE_SORT and filters["direction"] == "desc")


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
    ap_access = ApAccess(store, config.ap_sources)
    ap_jobs = Jobs(store, config.ap_sources)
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
        if request.endpoint in {"bulk_approval", "request_investigation", "delete_devices"}:
            request.max_content_length = 262144
        try:
            client = ipaddress.IPv4Address(request.remote_addr or "")
        except ipaddress.AddressValueError:
            abort(403)
        if client not in config.network:
            abort(403)
        if request.endpoint in (None, "static"):
            return
        if request.endpoint != "login" and not session.get("authenticated"):
            mobile = request.endpoint in {"wifi_mobile", "wifi_refresh"} or (request.endpoint in {"ap_filter", "ap_request", "ap_candidate_dismiss"} and request.form.get("view") == "mobile")
            return redirect(url_for("login", **({"view": "mobile"} if mobile else {})), code=303)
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
        mobile = request.args.get("view") == "mobile"
        destination = "wifi_mobile" if mobile else "dashboard"
        template = "wifi_login.html" if mobile else "login.html"
        if session.get("authenticated"):
            return redirect(url_for(destination), code=303)
        if request.method == "POST":
            address = request.remote_addr
            if not store.reserve_login(address, timestamp()):
                flash("試行回数の上限に達しました。時間をおいて再試行してください。", "error")
                return render_template(template), 429
            password = request.form.get("password", "")
            if 1 <= len(password) <= 256 and check_password_hash(auth.password_hash, password):
                store.clear_login_failures(address)
                session.clear()
                session.permanent = True
                session["authenticated"] = True
                return redirect(url_for(destination), code=303)
            flash("パスワードが正しくありません。", "error")
            return render_template(template), 401
        return render_template(template)

    @app.post("/logout")
    def logout():
        mobile = request.form.get("view") == "mobile"
        session.clear()
        return redirect(url_for("login", **({"view": "mobile"} if mobile else {})), code=303)

    @app.get("/")
    def dashboard():
        status, rows = store.dashboard()
        profiles = store.mdns_profiles()
        online = sum(row["online"] for row in rows)
        approved = sum(row["approved"] for row in rows)
        filters = device_filters(request.args)
        reported_names = store.reported_names()
        investigations, evidence = store.investigation_data()
        combined, labels, details = discovery_views(rows, profiles, reported_names, evidence)
        sort_links = {
            key: url_for("dashboard", _anchor="devices", **(
                filters | {"sort": key, "direction": "desc" if filters["sort"] == key and filters["direction"] == "asc" else "asc"}
            ))
            for key in SORT_COLUMNS
        }
        now = timestamp()
        heartbeat = status["heartbeat"]
        running = heartbeat is not None and 0 <= now - heartbeat <= config.timeout + 35
        return render_template(
            "dashboard.html", status=status, running=running,
            rows=filtered_devices(rows, filters, combined, labels),
            total=len(rows), online=online, approved=approved, columns=SUMMARY_COLUMNS,
            filters=filters, text_filter_columns=TEXT_FILTER_COLUMNS, sort_links=sort_links,
            sort_columns=DEVICE_COLUMNS[:-2],
            column_filters_active=any(key.startswith("filter_") for key in filters),
            profiles=profiles, reported_names=reported_names, mdns_field_labels=MDNS_FIELD_LABELS,
            investigations=investigations, investigation_counts=Counter(item["outcome"] for item in investigations.values()),
            enhanced_discovery=config.enhanced_discovery, investigation_labels=STATE_LABELS, investigation_help=STATE_HELP,
            details=details, ap_last=ap_access.latest(now),
            ap_approval_supported=set(config.ap_sources) == set(AP_MODELS),
            protocol_labels=PROTOCOL_LABELS, protocol_states=PROTOCOL_STATES, source_labels=SOURCE_LABELS,
            port_labels=PORT_LABELS,
        )

    def dashboard_return_url(anchor=None):
        filters = device_filters(request.args) if request.args else {}
        return url_for("dashboard", _anchor=anchor, **filters)

    def mac_vendor(row):
        if locally_administered(row["mac"]):
            return "", "ローカル管理MAC"
        vendor = lookup(config.database, row["mac"])
        if vendor:
            return vendor, "IEEE OUI"
        return row["vendor"] if row["vendor"] != UNKNOWN else "", "arp-scan"

    def discovery_views(rows, profiles, reported, evidence):
        combined, labels, details = {}, dict(reported), {}
        for row in rows:
            mac = row["mac"]
            vendor, vendor_source = mac_vendor(row)
            findings = evidence.get(mac, ())
            identity, label, conflicts, echo = combined_information(profiles.get(mac), labels.get(mac), findings, vendor)
            identity["oui_vendor"] = f"{vendor}（OUI）" if vendor else UNKNOWN
            identity["hostnames"] = (profiles.get(mac) or {}).get("hostnames", ())
            identity["services"] = (profiles.get(mac) or {}).get("services", ())
            combined[mac] = identity
            details[mac] = dict(vendor=vendor, vendor_source=vendor_source, conflicts=conflicts, echo=echo,
                                shown_reported=label, findings=findings)
            if label:
                labels[mac] = label
        return combined, labels, details

    def ap_name(mac, supplied=""):
        """Resolve an optional label from existing discovery data, never authorize automatically."""
        mac = normalize_mac(mac)
        name = supplied.strip()
        if name:
            if len(name) > 100:
                raise ValueError("機器名は100文字以内で指定してください")
            return name
        row = store.device(mac)
        with store.connection() as db:
            prior = db.execute("SELECT name FROM ap_requests WHERE mac=?", (mac,)).fetchone()
        reported = store.reported_name(mac)
        profile = store.mdns_profile(mac) or {}
        _, evidence = store.investigation_data(mac)
        identity, label, _, _ = combined_information(profile, reported, evidence.get(mac, ()), row["vendor"] if row else UNKNOWN)
        fallback = "名称不明 (" + mac.upper() + ")"
        values = [row["name"] if row else None, prior["name"] if prior else None,
                  label["name"] if label else None, identity.get("name"), identity.get("model")]
        for value in values:
            if not isinstance(value, str):
                continue
            value = " ".join(value.split())
            if value and value not in (UNKNOWN, "名称未設定", fallback, mac, mac.upper()) and not value.startswith("名称不明 ("):
                return value[:100]
        return fallback

    def ap_candidates(snapshots):
        # Persistent release-window history, not live station membership.
        rows, periods = ap_access.release_candidates()
        if set(snapshots) != set(AP_MODELS):
            return [], periods
        candidates = {}
        for event in rows:
            mac = event["mac"]
            if mac in PROTECTED:
                continue
            missing = [ip for ip in AP_MODELS if mac not in snapshots[ip][1]]
            if not missing:
                continue
            if mac in candidates:
                candidates[mac]["period_id"] = max(candidates[mac]["period_id"], event["period_id"])
                continue
            candidates[mac] = dict(mac=mac, name=ap_name(mac), missing=missing,
                                   source=event["source_ip"], received_at=event["received_at"],
                                   first_seen=event["first_seen"], started_at=event["started_at"],
                                   ended_at=event["ended_at"], estimated=event["estimated"],
                                   period_id=event["period_id"])
        return list(candidates.values()), periods

    @app.post("/ap-access/candidate-dismiss")
    def ap_candidate_dismiss():
        mobile = request.form.get("view") == "mobile"
        destination = "wifi_mobile" if mobile else "ap_management"
        signer = URLSafeTimedSerializer(app.secret_key, salt="ap-candidate-dismiss-v1")
        try:
            if "confirmation" in request.form:
                try:
                    data = signer.loads(request.form["confirmation"], max_age=300)
                except BadSignature:
                    raise ValueError("削除確認が無効です。選び直してください") from None
                if data["csrf"] != session["_csrf"]:
                    abort(400)
                count = ap_access.dismiss_candidate(data["mac"], data["period_id"])
                flash("候補一覧から削除しました。" if count else "既に削除済みです。", "success")
            else:
                mac = normalize_mac(request.form.get("mac", ""))
                _, snapshots = ap_jobs.view()
                candidates, _ = ap_candidates(snapshots)
                candidate = next((item for item in candidates if item["mac"] == mac), None)
                if candidate is None:
                    raise ValueError("対象候補がありません。画面を更新してください")
                confirmation = signer.dumps({"csrf": session["_csrf"], "mac": mac,
                                             "period_id": candidate["period_id"]})
                return render_template("ap_candidate_dismiss.html", item=candidate,
                                       mobile=mobile, confirmation=confirmation)
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for(destination), code=303)

    @app.get("/wifi")
    def wifi_mobile():
        jobs, snapshots = ap_jobs.view()
        filter_states, filter_window, _ = ap_jobs.filter_view()
        active = next((job for job in jobs if job["state"] in ("queued", "running")), None)
        # Refresh the page while a job is outstanding, or when a timer reaches its deadline.
        now = timestamp()
        deadline = filter_window["deadline"] if filter_window and filter_window["state"] == "active" else None
        delay = 8 if active else (max(8, min(60, deadline - now + 2)) if deadline is not None else 0)
        candidates, periods = ap_candidates(snapshots)
        return render_template("wifi_mobile.html", sources=tuple(AP_MODELS), snapshots=snapshots,
                               filter_states=filter_states, filter_window=filter_window,
                               active=active, latest=jobs[0] if jobs else None,
                               candidates=candidates, release_periods=periods, candidates_known=set(snapshots) == set(AP_MODELS),
                               refresh_delay=delay, supported=set(config.ap_sources) == set(AP_MODELS))

    @app.post("/wifi/refresh")
    def wifi_refresh():
        try:
            ap_jobs.enqueue()
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            ap_queued()
        return redirect(url_for("wifi_mobile"), code=303)

    @app.get("/ap-access")
    def ap_management():
        items, confirmations = ap_access.requests()
        prefill_mac = request.args.get("mac", "")
        prefill_name = ""
        if prefill_mac:
            try:
                prefill_mac = normalize_mac(prefill_mac)
            except ValueError:
                abort(400)
            prefill_name = ap_name(prefill_mac)
            if prefill_name.startswith("名称不明 ("):
                prefill_name = ""
        jobs, snapshots = ap_jobs.view()
        filter_states, filter_window, _ = ap_jobs.filter_view()
        diff = None
        if set(snapshots) == set(AP_MODELS):
            a, b = (snapshots[ip][1] for ip in AP_MODELS)
            diff = (sorted(a - b), sorted(b - a))
        candidates, periods = ap_candidates(snapshots)
        with store.connection() as db:
            approved = {r["mac"] for r in db.execute("SELECT mac FROM devices WHERE approved=1")}
            queue_paused = ap_jobs.paused(db)
        approval_diff = {ip: (sorted(values - approved), sorted(approved - values))
                         for ip, (_, values) in snapshots.items()}
        return render_template("ap_access.html", approval_diff=approval_diff, queue_paused=queue_paused, sources=ap_access.sources,
                               jobs=jobs, snapshots=snapshots, diff=diff,
                               filter_states=filter_states, filter_window=filter_window,
                               candidates=candidates, release_periods=periods, candidates_known=set(snapshots) == set(AP_MODELS),
                               automation_supported=set(config.ap_sources) == set(AP_MODELS),
                               requests=items, confirmations=confirmations,
                               events=ap_access.recent(timestamp()), prefill_mac=prefill_mac,
                               prefill_name=prefill_name)

    def ap_delete_preview(mac, name):
        mac = normalize_mac(mac)
        name = name.strip()
        if not name or len(name) > 100:
            raise ValueError("機器名を確認してください")
        if mac in PROTECTED:
            raise ValueError("管理機器は削除できません")
        if set(config.ap_sources) != set(AP_MODELS):
            raise ValueError("自動操作は検証済みの2台に限定しています")
        with store.connection() as db:
            last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac=?", (mac,)).fetchone()[0]
        signer = URLSafeTimedSerializer(app.secret_key, salt="ap-delete-v1")
        confirmation = signer.dumps({"csrf": session["_csrf"], "mac": mac, "name": name, "last": last})
        return render_template("ap_delete.html", mac=mac, name=name, confirmation=confirmation)

    def ap_queued():
        flash("AP処理を待機列に追加しました。専用サービスで実行します。画面を更新して結果を確認してください。", "success")

    @app.post("/ap-access/request")
    def ap_request():
        mobile = request.form.get("view") == "mobile"
        destination = "wifi_mobile" if mobile else "ap_management"
        try:
            desired = request.form.get("desired")
            if desired not in {"0", "1"}:
                raise ValueError("操作が無効です")
            mac = normalize_mac(request.form.get("mac", ""))
            if mobile and (desired != "1" or set(config.ap_sources) != set(AP_MODELS)):
                raise ValueError("iPhone画面では両APへの登録のみ実行できます")
            name = ap_name(mac, request.form.get("name", ""))
            if set(config.ap_sources) == set(AP_MODELS):
                if desired == "0":
                    return ap_delete_preview(mac, name)
                ap_jobs.submit(mac, name, 1)
                ap_queued()
            else:
                ap_access.set_request(mac, name, int(desired), timestamp())
                flash("希望状態を保存しました。APの設定は変更していません。", "success")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for(destination), code=303)

    @app.post("/ap-access/delete")
    def ap_delete():
        signer = URLSafeTimedSerializer(app.secret_key, salt="ap-delete-v1")
        try:
            data = signer.loads(request.form.get("confirmation", ""), max_age=300)
        except BadSignature:
            flash("削除確認の有効期限が切れたか、内容が無効です。選び直してください。", "error")
            return redirect(url_for("ap_management"), code=303)
        if data["csrf"] != session["_csrf"]:
            abort(400)
        try:
            ap_jobs.submit(data["mac"], data["name"], 0, expected_job_id=data["last"])
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            ap_queued()
        return redirect(url_for("ap_management"), code=303)

    @app.post("/ap-access/apply")
    def ap_apply():
        try:
            mac = request.form.get("mac") or None
            if mac is None:
                if request.form.get("action") != "refresh":
                    raise ValueError("申請を選択してください")
                ap_jobs.enqueue()
            else:
                mac = normalize_mac(mac)
                with store.connection() as db:
                    row = db.execute("SELECT * FROM ap_requests WHERE mac=?", (mac,)).fetchone()
                if row is None:
                    raise ValueError("申請を先に保存してください")
                displayed = request.form.get("desired")
                if displayed is not None and displayed != str(row["desired"]):
                    raise ValueError("申請内容が変わりました。画面を更新してください")
                if row["desired"] == 0:
                    return ap_delete_preview(mac, row["name"])
                ap_jobs.enqueue(mac, expected_desired=1)
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            ap_queued()
        return redirect(url_for("ap_management"), code=303)

    @app.post("/ap-access/filter")
    def ap_filter():
        mobile = request.form.get("view") == "mobile"
        destination = "wifi_mobile" if mobile else "ap_management"
        if set(config.ap_sources) != set(AP_MODELS):
            abort(400)
        signer = URLSafeTimedSerializer(app.secret_key, salt="ap-filter-v1")
        try:
            if "confirmation" in request.form:
                try:
                    data = signer.loads(request.form["confirmation"], max_age=300)
                except BadSignature:
                    raise ValueError("解除確認の有効期限切れまたは不正な内容です") from None
                if data["csrf"] != session["_csrf"]:
                    abort(400)
                ap_jobs.enqueue_filter(0, data["minutes"], expected_last=data["last"])
            elif request.form.get("action") == "enable":
                ap_jobs.enqueue_filter(1)
            elif request.form.get("action") == "disable":
                minutes = int(request.form.get("minutes", ""))
                if minutes not in MINUTES:
                    raise ValueError("復旧時間を指定してください")
                _, window, last = ap_jobs.filter_view()
                if window:
                    raise ValueError("先に両APの制限を有効化してください")
                confirmation = signer.dumps({"csrf": session["_csrf"], "minutes": minutes, "last": last})
                return render_template("ap_filter_confirm.html", minutes=minutes, confirmation=confirmation, mobile=mobile)
            else:
                raise ValueError("制限操作が無効です")
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            ap_queued()
        return redirect(url_for(destination), code=303)

    @app.post("/ap-access/cancel")
    def ap_cancel():
        job_id = request.form.get("job_id", type=int)
        if "job_id" in request.form and job_id is None:
            abort(400)
        with store.connection(write=True) as db:
            count = db.execute("""UPDATE ap_jobs SET state='cancelled',finished_at=?,detail='実行前に取消'
                WHERE state='queued' AND (mac IS NOT NULL OR desired IS NULL OR desired=0)
                AND (? IS NULL OR id=?)""", (timestamp(), job_id, job_id)).rowcount
        flash("待機中の操作を取り消しました。" if count else "取消可能な待機操作はありません。実行中・制限有効化は中止できません。", "info")
        return redirect(url_for("ap_management"), code=303)

    @app.post("/ap-access/confirm")
    def ap_confirm():
        try:
            present = request.form.get("present")
            if present not in {"0", "1"}:
                raise ValueError("確認状態が無効です")
            ap_access.confirm(request.form.get("mac", ""), request.form.get("source", ""),
                              int(present), timestamp())
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            flash("APの手動確認結果を保存しました。", "success")
        return redirect(url_for("ap_management"), code=303)

    @app.get("/investigations")
    def investigations():
        states, evidence = store.investigation_data()
        _, rows = store.dashboard()
        devices = {row["mac"]: row for row in rows}
        latest = sorted(states.values(), key=lambda item: (-item["requested_at"], item["mac"]))
        return render_template("investigations.html", jobs=latest, devices=devices, evidence=evidence,
                               labels=STATE_LABELS, counts=Counter(item["outcome"] for item in latest),
                               back_url=dashboard_return_url("devices"), filters=device_filters(request.args))

    @app.post("/investigations/request")
    def request_investigation():
        if not config.enhanced_discovery:
            abort(400)
        scope = request.form.get("scope", "selected")
        if scope == "selected":
            macs = request.form.getlist("mac")[:4096]
        elif scope in {"unapproved", "insufficient"}:
            _, rows = store.dashboard()
            combined, _, _ = discovery_views(rows, store.mdns_profiles(), {}, store.investigation_data()[1])
            macs = [row["mac"] for row in rows if
                    (not row["approved"] if scope == "unapproved" else combined[row["mac"]]["model"] == UNKNOWN)]
        else:
            abort(400)
        count = store.enqueue_investigations(macs, timestamp(), manual=True, policy=config.investigation)
        flash(f"{count} 台を詳細調査の待機列に追加しました。" if count else
              "追加できる機器がありません。接続状態、待機列、前回調査からの間隔を確認してください。",
              "success" if count else "info")
        return redirect(dashboard_return_url("devices"), code=303)

    @app.post("/investigations/cancel")
    def cancel_investigation():
        count = store.cancel_investigations(timestamp(), request.form.get("mac") or None)
        flash(f"{count} 台の調査を中止しました。", "info")
        return redirect(url_for("investigations", **device_filters(request.args)), code=303)

    @app.route("/devices/<mac>/edit", methods=["GET", "POST"])
    def edit(mac):
        row = store.device(mac)
        if row is None:
            abort(404)
        form = row
        status = 200
        if request.method == "POST":
            form = {field: request.form.get(field, "").strip() for field in EDIT_FIELDS}
            if all(len(form[field]) <= maximum for field, maximum in EDIT_FIELDS.items()):
                store.save_device(mac, **form)
                flash("機器情報を保存しました。", "success")
                return redirect(dashboard_return_url(), code=303)
            flash("各項目の文字数制限を確認してください。", "error")
            status = 400
        profile = store.mdns_profile(mac)
        reported = store.reported_name(mac)
        states, evidence = store.investigation_data(mac)
        combined, labels, details = discovery_views([row], {mac: profile}, {mac: reported}, evidence)
        return render_template(
            "edit.html", row=row, form=form, fields=EDIT_FIELDS, labels=EDIT_LABELS, profile=profile,
            reported=reported, values=device_values(row, combined[mac], labels.get(mac)), mdns_field_labels=MDNS_FIELD_LABELS,
            back_url=dashboard_return_url("devices"), investigation=states.get(mac), detail=details[mac],
            port_labels=PORT_LABELS, source_labels=SOURCE_LABELS, investigation_labels=STATE_LABELS,
            protocol_labels=PROTOCOL_LABELS, protocol_states=PROTOCOL_STATES,
        ), status

    def approval_with_ap(macs):
        if set(config.ap_sources) != set(AP_MODELS):
            raise ValueError("両APへの自動登録は利用できません")
        names = {mac: ap_name(mac) for mac in dict.fromkeys(macs) if store.device(mac) is not None}
        found, changed = ap_jobs.approve_and_register(names, timestamp())
        flash(f"{found} 台のうち {changed} 台を承認し、両APへの登録を待機列に追加しました。"
              "実機の登録完了はAP接続管理で確認してください。" if changed else
              "新たに承認・登録する機器はありません。", "success" if changed else "info")
        return found

    def revoke_ap_preview(macs):
        if set(config.ap_sources) != set(AP_MODELS):
            raise ValueError("両APへの自動操作は利用できません")
        selected = set(macs)
        if not selected or len(selected) > 50:
            raise ValueError("解除・AP削除対象を1〜50台選択してください")
        _, rows = store.dashboard()
        rows = [row for row in rows if row["mac"] in selected and row["approved"]]
        if not rows:
            raise ValueError("承認済みの対象機器がありません")
        if any(row["mac"] in PROTECTED for row in rows):
            raise ValueError("管理機器が含まれるためAP登録を削除できません")
        devices = []
        for row in rows:
            mac = row["mac"]
            with store.connection() as db:
                last = db.execute("SELECT COALESCE(MAX(id),0) FROM ap_jobs WHERE mac=?", (mac,)).fetchone()[0]
            devices.append({"mac": mac, "name": ap_name(mac), "first": row["first_seen"], "last": last})
        signer = URLSafeTimedSerializer(app.secret_key, salt="approval-ap-removal-v1")
        signed = signer.dumps({"csrf": session["_csrf"], "devices": devices})
        return render_template("approval_ap_remove.html", devices=devices, confirmation=signed,
                               filters=device_filters(request.args), back_url=dashboard_return_url("devices"))

    @app.post("/devices/approval")
    def bulk_approval():
        action = request.form.get("action")
        if action == "revoke_ap":
            try:
                return revoke_ap_preview(request.form.getlist("mac"))
            except ValueError as exc:
                flash(str(exc), "error")
            return redirect(dashboard_return_url("devices"), code=303)
        if action == "revoke_ap_confirm":
            signer = URLSafeTimedSerializer(app.secret_key, salt="approval-ap-removal-v1")
            try:
                payload = signer.loads(request.form.get("confirmation", ""), max_age=300)
            except BadSignature:
                flash("削除確認が無効または期限切れです。選択し直してください。", "error")
                return redirect(dashboard_return_url("devices"), code=303)
            if payload["csrf"] != session["_csrf"]:
                abort(400)
            devices = payload["devices"]
            names = {d["mac"]: d["name"] for d in devices}
            expected = {d["mac"]: (d["first"], d["last"]) for d in devices}
            try:
                found, changed = ap_jobs.revoke_and_remove(names, expected, timestamp())
            except ValueError as exc:
                flash(f"承認解除・AP削除を中止しました（変更なし）：{exc}", "error")
            else:
                flash(f"{changed} 台の承認を解除し、両APからの削除を待機列に追加しました。"
                      "実機の完了はAP接続管理で確認してください。" if changed else
                      "新たに解除・削除する機器はありません。", "success" if changed else "info")
            return redirect(dashboard_return_url("devices"), code=303)
        if action == "approve_ap":
            try:
                approval_with_ap(request.form.getlist("mac")[:4096])
            except ValueError as exc:
                flash(f"承認・AP登録を中止しました（変更なし）：{exc}", "error")
            return redirect(dashboard_return_url("devices"), code=303)
        if action not in {"approve", "revoke"}:
            abort(400)
        found, changed = store.approve_devices(request.form.getlist("mac")[:4096], action == "approve", timestamp())
        verb = "承認" if action == "approve" else "承認解除"
        flash(f"選択した {found} 台のうち {changed} 台を{verb}しました。", "success" if changed else "info")
        return redirect(dashboard_return_url("devices"), code=303)

    @app.post("/devices/delete")
    def delete_devices():
        # The signed preview binds the exact device generation and last
        # observation to this authenticated session, not just the MAC.
        signer = URLSafeTimedSerializer(app.secret_key, salt="device-deletion-v1")
        confirmation = request.form.get("confirmation")
        if confirmation is not None:
            try:
                payload = signer.loads(confirmation, max_age=300)
            except BadSignature:
                flash("削除確認の有効期限が切れたか、内容が無効です。選択し直してください。", "error")
                return redirect(dashboard_return_url("devices"), code=303)
            if payload["csrf"] != session["_csrf"]:
                abort(400)
            deleted, skipped, busy = store.delete_devices(payload["devices"], timestamp())
            if busy:
                flash("スキャン中のため削除しませんでした。完了後に選択し直してください。", "info")
            else:
                flash(f"{deleted} 台を削除しました。対象外・状態変更等により {skipped} 台を除外しました。",
                      "success" if deleted else "info")
            return redirect(dashboard_return_url("devices"), code=303)

        macs = set(request.form.getlist("mac"))
        if not macs or len(macs) > 200:
            flash("削除対象を1〜200台選択してください。", "info")
            return redirect(dashboard_return_url("devices"), code=303)
        _, rows = store.dashboard()
        selected = [row for row in rows if row["mac"] in macs and not row["online"] and not row["approved"]]
        if not selected:
            flash("削除できる機器がありません。未承認かつオフラインの機器のみ削除できます。", "info")
            return redirect(dashboard_return_url("devices"), code=303)
        combined, labels, _ = discovery_views(selected, store.mdns_profiles(), store.reported_names(),
                                              store.investigation_data()[1])
        values = [device_values(row, combined[row["mac"]], labels.get(row["mac"])) for row in selected]
        signed = signer.dumps({"csrf": session["_csrf"],
                               "devices": [(row["mac"], row["first_seen"], row["last_seen"]) for row in selected]})
        return render_template("delete_devices.html", devices=values, confirmation=signed,
                               skipped=len(macs) - len(selected), filters=device_filters(request.args),
                               back_url=dashboard_return_url("devices"))

    @app.post("/devices/<mac>/<action>")
    def change_approval(mac, action):
        if action in {"approve_choice", "revoke_choice"}:
            row = store.device(mac)
            if row is None:
                abort(404)
            revoking = action == "revoke_choice"
            if bool(row["approved"]) != revoking:
                flash("機器の承認状態が変わりました。選択し直してください。", "info")
                return redirect(dashboard_return_url("devices"), code=303)
            return render_template("approval_choice.html", mac=mac, name=ap_name(mac), revoking=revoking,
                                   filters=device_filters(request.args), back_url=dashboard_return_url("devices"),
                                   protected=mac in PROTECTED,
                                   ap_supported=set(config.ap_sources) == set(AP_MODELS))
        if action == "approve_ap":
            if store.device(mac) is None:
                abort(404)
            try:
                approval_with_ap([mac])
            except ValueError as exc:
                flash(f"承認・AP登録を中止しました（変更なし）：{exc}", "error")
            return redirect(dashboard_return_url("devices"), code=303)
        if action not in {"approve", "revoke"} or not store.approval(mac, action == "approve", timestamp()):
            abort(404)
        flash("機器を承認しました。" if action == "approve" else "機器の承認を解除しました。", "success")
        return redirect(dashboard_return_url(), code=303)

    @app.post("/scan")
    def manual_scan():
        if store.request_scan():
            flash("スキャンをリクエストしました。監視サービスが順次実行します。", "success")
        else:
            flash("スキャンは実行中または待機中です。", "info")
        return redirect(dashboard_return_url(), code=303)

    @app.post("/notifications/test")
    def test_notification():
        result = store.test_notification(timestamp())
        messages = {
            "queued": ("テスト通知をキューに追加しました。", "success"),
            "pending": ("テスト通知はすでに送信待ちです。", "info"),
            "disabled": ("通知は無効です。監視サービスの設定と稼働状態を確認してください。", "error"),
        }
        flash(*messages[result])
        return redirect(dashboard_return_url(), code=303)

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

    @app.route("/devices.csv", methods=["GET", "POST"])
    def devices_csv():
        _, rows = store.dashboard()
        profiles = store.mdns_profiles()
        reported_names = store.reported_names()
        include_reported = request.method == "POST" and request.form.get("include_reported_name") == "1"
        scope = request.form.get("scope") if request.method == "POST" else request.args.get("scope")
        filters = device_filters(request.args)
        if scope == "all":
            filters = {key: filters[key] for key in ("sort", "direction")}
        columns = [(key, label) for key, label, _ in DEVICE_COLUMNS[:-2]
                   if key != "reported_name" or include_reported]
        combined, labels, _ = discovery_views(rows, profiles, reported_names, store.investigation_data()[1])
        selected = filtered_devices(rows, filters, combined, labels)
        return csv_response(
            "home-lan-devices-all.csv" if scope == "all" else "home-lan-devices.csv",
            [label for _, label in columns],
            ([values[key] for key, _ in columns] for _, values in selected),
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
