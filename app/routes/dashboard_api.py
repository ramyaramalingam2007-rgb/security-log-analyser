"""Dashboard KPIs, Chart.js datasets, report exports, and notification settings APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, Response, current_app, g, jsonify, request

from app.auth import api_auth_required, csrf_protect
from app.services.notifier import dispatch_alert_notification
from app.services.report_exporter import export_records_as_csv, export_records_as_json
from app.services.repository import (
    get_dashboard_charts,
    get_dashboard_summary,
    get_notification_settings,
    list_alerts,
    list_blocked_ips,
    list_security_logs,
    list_threats,
    record_audit_log,
    update_notification_settings,
)
from app.services.sanitizer import (
    is_safe_webhook_url,
    parse_timestamp,
    sanitize_text,
    validate_ip,
    validate_severity,
)

dashboard_bp = Blueprint("dashboard_api", __name__)


@dashboard_bp.route("/dashboard/summary", methods=["GET"])
@api_auth_required()
def dashboard_summary() -> Any:
    return jsonify({"summary": get_dashboard_summary()})


@dashboard_bp.route("/dashboard/charts", methods=["GET"])
@api_auth_required()
def dashboard_charts() -> Any:
    return jsonify({"charts": get_dashboard_charts()})


@dashboard_bp.route("/reports/export", methods=["GET"])
@api_auth_required()
def export_report() -> Any:
    report_type = (request.args.get("type") or "threats").strip().lower()
    fmt = (request.args.get("format") or "csv").strip().lower()
    if fmt not in {"csv", "json"}:
        return jsonify({"error": "Export format must be 'csv' or 'json'."}), 400
    if report_type not in {"threats", "alerts", "logs", "blocked_ips"}:
        return jsonify({"error": "Report type must be one of: threats, alerts, logs, blocked_ips."}), 400

    filters = {
        "severity": validate_severity(request.args.get("severity")) if request.args.get("severity") else None,
        "status": sanitize_text(request.args.get("status"), 24).lower() if request.args.get("status") else None,
        "ip": validate_ip(request.args.get("ip")) if request.args.get("ip") else None,
        "start_date": parse_timestamp(request.args.get("start_date")) if request.args.get("start_date") else None,
        "end_date": parse_timestamp(request.args.get("end_date")) if request.args.get("end_date") else None,
    }

    if report_type == "threats":
        records, _ = list_threats(filters, limit=2000, offset=0)
        columns = [
            "id", "threat_type", "detection_source", "severity", "confidence",
            "mitre_tactic", "mitre_technique", "source_ip", "username",
            "event_count", "first_seen", "last_seen", "title", "explanation", "recommended_action",
        ]
    elif report_type == "alerts":
        records, _ = list_alerts(filters, limit=2000, offset=0)
        columns = [
            "id", "severity", "status", "threat_type", "detection_source",
            "source_ip", "confidence", "mitre_technique", "title", "summary",
            "acknowledged_by_name", "resolved_by_name", "resolution_note", "created_at",
        ]
    elif report_type == "blocked_ips":
        records = list_blocked_ips(status_filter=filters.get("status"))
        columns = [
            "id", "ip_address", "status", "severity", "reason",
            "blocked_by_name", "blocked_at", "expires_at", "unblocked_by_name", "unblocked_at",
        ]
    else:
        records, _ = list_security_logs(filters, limit=5000, offset=0)
        columns = [
            "id", "event_time", "source_category", "event_type", "source_ip",
            "username", "endpoint", "http_method", "status_code", "bytes_sent", "raw_message",
        ]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"sentinel_{report_type}_{stamp}.{fmt}"

    user = getattr(g, "current_user", None)
    record_audit_log(
        actor_id=user["id"] if user else None,
        action="report.export",
        target_type=report_type,
        target_id=fmt,
        ip_address=request.remote_addr,
        details={"rows": len(records)},
    )

    if fmt == "json":
        content = export_records_as_json(records, report_type=report_type, filters=filters)
        return Response(
            content,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    csv_content = export_records_as_csv(records, columns=columns)
    return Response(
        csv_content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@dashboard_bp.route("/settings/notifications", methods=["GET"])
@api_auth_required()
def get_notif_settings() -> Any:
    return jsonify({"settings": get_notification_settings()})


@dashboard_bp.route("/settings/notifications", methods=["PUT", "POST"])
@api_auth_required(roles=("admin",))
@csrf_protect
def save_notif_settings() -> Any:
    body = request.get_json(silent=True) or {}
    mode = (body.get("mode") or "mock").strip().lower()
    if mode not in {"mock", "live"}:
        return jsonify({"error": "Mode must be 'mock' or 'live'."}), 400

    webhook_url = sanitize_text(body.get("webhook_url"), 500)
    if webhook_url and not is_safe_webhook_url(webhook_url):
        return jsonify({"error": "Webhook URL must start with http:// or https://."}), 400

    data = {
        "mode": mode,
        "min_severity": validate_severity(body.get("min_severity"), default="High"),
        "webhook_enabled": bool(body.get("webhook_enabled")),
        "webhook_url": webhook_url,
        "email_enabled": bool(body.get("email_enabled")),
        "email_to": sanitize_text(body.get("email_to"), 255),
    }
    user = getattr(g, "current_user", None)
    saved = update_notification_settings(data, actor_id=user["id"] if user else None)
    record_audit_log(
        actor_id=user["id"] if user else None,
        action="settings.notifications_update",
        target_type="notification_settings",
        target_id="1",
        ip_address=request.remote_addr,
        details=data,
    )
    return jsonify({"message": "Notification settings saved.", "settings": saved})


@dashboard_bp.route("/settings/notifications/test", methods=["POST"])
@api_auth_required(roles=("admin",))
@csrf_protect
def test_notif_settings() -> Any:
    settings = get_notification_settings()
    sample_alert = {
        "id": 0,
        "severity": "Critical",
        "title": "SentinelAI SOC Test Alert",
        "summary": "This is a verification alert triggered from the SOC Reports & Settings console.",
        "source_ip": "192.0.2.1",
    }
    smtp_cfg = {
        "host": current_app.config["ALERT_SMTP_HOST"],
        "port": current_app.config["ALERT_SMTP_PORT"],
        "use_tls": current_app.config["ALERT_SMTP_USE_TLS"],
        "user": current_app.config["ALERT_SMTP_USER"],
        "password": current_app.config["ALERT_SMTP_PASSWORD"],
        "from_addr": current_app.config["ALERT_SMTP_FROM"],
    }
    result = dispatch_alert_notification(
        sample_alert,
        settings,
        smtp_config=smtp_cfg if current_app.config["ALERT_SMTP_ENABLED"] else None,
        webhook_secret=current_app.config["ALERT_WEBHOOK_SECRET"],
        webhook_timeout=current_app.config["ALERT_WEBHOOK_TIMEOUT_SECONDS"],
    )
    return jsonify({"test_result": result})
