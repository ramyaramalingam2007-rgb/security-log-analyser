"""Log ingestion, file upload, synthetic demo generation, and log query APIs."""

from __future__ import annotations

import json
import os
from typing import Any

from flask import Blueprint, current_app, g, jsonify, request
from werkzeug.utils import secure_filename

from app.auth import api_auth_required, csrf_protect
from app.services.log_parser import (
    parse_csv_text,
    parse_dict_record,
    parse_json_payload,
    parse_syslog_text,
)
from app.services.notifier import dispatch_alert_notification
from app.services.repository import (
    block_ip,
    create_ingestion_batch,
    get_logs_for_analysis,
    get_notification_settings,
    get_security_log_by_id,
    insert_security_logs,
    list_security_logs,
    mark_logs_analyzed,
    persist_threats_and_alerts,
    record_audit_log,
    save_feature_windows,
    update_alert_notification,
)
from app.services.sanitizer import (
    parse_non_negative_int,
    parse_status_code,
    parse_timestamp,
    sanitize_event_type,
    sanitize_source_category,
    sanitize_text,
    sanitize_username,
    validate_ip,
)
from app.services.threat_engine import run_hybrid_detection
from app.services.threat_rules import ThreatDetectionConfig
from ml.anomaly_detector import AnomalyDetector
from ml.synthetic_data import generate_synthetic_logs

logs_bp = Blueprint("logs_api", __name__)

ALLOWED_UPLOAD_EXTENSIONS = {".json", ".ndjson", ".csv", ".log", ".txt", ".syslog"}


def _build_detection_config() -> ThreatDetectionConfig:
    return ThreatDetectionConfig(
        failed_login_threshold=current_app.config["FAILED_LOGIN_THRESHOLD"],
        brute_force_threshold=current_app.config["BRUTE_FORCE_THRESHOLD"],
        request_rate_threshold=float(current_app.config["REQUEST_RATE_THRESHOLD"]),
        suspicious_ips=set(current_app.config["SUSPICIOUS_IP_LIST"]),
        business_hours_start=current_app.config["BUSINESS_HOURS_START"],
        business_hours_end=current_app.config["BUSINESS_HOURS_END"],
    )


def _execute_detection_pipeline(batch_id: int | None = None, actor_id: int | None = None) -> dict[str, Any]:
    logs = get_logs_for_analysis(batch_id=batch_id, limit=5000)
    if not logs:
        return {"stats": {"logs_analyzed": 0, "total_threats": 0}, "new_alerts": 0}

    detector: AnomalyDetector = current_app.extensions["anomaly_detector"]
    config = _build_detection_config()
    result = run_hybrid_detection(
        logs,
        config=config,
        detector=detector,
        window_minutes=current_app.config["DETECTION_WINDOW_MINUTES"],
    )

    save_feature_windows(result["feature_windows"])
    created_alerts = persist_threats_and_alerts(result["threats"])
    mark_logs_analyzed([int(l["id"]) for l in logs if l.get("id") is not None])

    # Dispatch alert notifications safely (mock by default)
    notif_settings = get_notification_settings()
    smtp_cfg = {
        "host": current_app.config["ALERT_SMTP_HOST"],
        "port": current_app.config["ALERT_SMTP_PORT"],
        "use_tls": current_app.config["ALERT_SMTP_USE_TLS"],
        "user": current_app.config["ALERT_SMTP_USER"],
        "password": current_app.config["ALERT_SMTP_PASSWORD"],
        "from_addr": current_app.config["ALERT_SMTP_FROM"],
    }
    dispatched = 0
    for alert in created_alerts:
        dispatch = dispatch_alert_notification(
            alert,
            notif_settings,
            smtp_config=smtp_cfg if current_app.config["ALERT_SMTP_ENABLED"] else None,
            webhook_secret=current_app.config["ALERT_WEBHOOK_SECRET"],
            webhook_timeout=current_app.config["ALERT_WEBHOOK_TIMEOUT_SECONDS"],
        )
        update_alert_notification(alert["id"], bool(dispatch.get("sent")), dispatch)
        if dispatch.get("sent"):
            dispatched += 1

        # Optional automated IP blocking policy for Critical threats
        if current_app.config["AUTO_BLOCK_CRITICAL_IPS"] and alert["severity"] == "Critical":
            block_ip(
                ip_address=alert["source_ip"],
                reason=f"Auto-blocked due to Critical threat: {alert['title']}",
                severity="Critical",
                actor_id=actor_id,
                expires_hours=24,
                threat_id=alert.get("threat_id"),
            )

    return {
        "stats": result["stats"],
        "new_alerts": len(created_alerts),
        "notifications_sent": dispatched,
    }


@logs_bp.route("/ingest", methods=["POST"])
@api_auth_required(allow_api_key=True)
@csrf_protect
def ingest_logs() -> Any:
    """Ingest a single log JSON object, array of logs, `{logs: [...]}` envelope, or raw syslog text."""
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    auto_analyze = str(request.args.get("analyze", "true")).lower() in {"1", "true", "yes"}

    if request.is_json:
        raw_body = request.get_data(as_text=True)
        records, errors = parse_json_payload(raw_body)
        source_type = "api"
    else:
        raw_body = request.get_data(as_text=True)
        if not raw_body.strip():
            return jsonify({"error": "Request body is empty."}), 400
        records, errors = parse_syslog_text(raw_body)
        source_type = "api"

    if not records:
        return jsonify({
            "error": "No valid log entries found.",
            "rejected_count": len(errors),
            "validation_errors": errors[:25],
        }), 400

    batch_id = create_ingestion_batch(
        source_type=source_type,
        filename=None,
        total_records=len(records) + len(errors),
        accepted_count=len(records),
        rejected_count=len(errors),
        uploaded_by=actor_id,
        notes="API ingest",
    )
    inserted, duplicates = insert_security_logs(records, batch_id=batch_id)

    analysis_summary = None
    if auto_analyze and inserted > 0:
        analysis_summary = _execute_detection_pipeline(batch_id=batch_id, actor_id=actor_id)

    record_audit_log(
        actor_id=actor_id,
        action="logs.ingest",
        target_type="batch",
        target_id=str(batch_id),
        ip_address=request.remote_addr,
        details={"inserted": inserted, "duplicates": duplicates, "rejected": len(errors)},
    )

    return jsonify({
        "batch_id": batch_id,
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "rejected_count": len(errors),
        "validation_errors": errors[:25],
        "analysis": analysis_summary,
    }), 201


@logs_bp.route("/upload", methods=["POST"])
@api_auth_required()
@csrf_protect
def upload_log_file() -> Any:
    """Upload CSV, JSON, NDJSON, or Syslog file for parsing, storage, and detection."""
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    uploaded = request.files.get("file")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select a log file to upload."}), 400

    safe_name = secure_filename(uploaded.filename)
    _, ext = os.path.splitext(safe_name.lower())
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        return jsonify({
            "error": f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}."
        }), 400

    raw_bytes = uploaded.read()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raw_text = raw_bytes.decode("latin-1", errors="replace")

    if ext == ".csv":
        records, errors = parse_csv_text(raw_text)
        source_type = "csv_upload"
    elif ext in {".json", ".ndjson"}:
        records, errors = parse_json_payload(raw_text)
        source_type = "json_upload"
    else:
        records, errors = parse_syslog_text(raw_text)
        source_type = "syslog_upload"

    if not records:
        return jsonify({
            "error": "No valid log records could be parsed from the uploaded file.",
            "rejected_count": len(errors),
            "validation_errors": errors[:25],
        }), 400

    batch_id = create_ingestion_batch(
        source_type=source_type,
        filename=safe_name,
        total_records=len(records) + len(errors),
        accepted_count=len(records),
        rejected_count=len(errors),
        uploaded_by=actor_id,
        notes=f"Uploaded {safe_name}",
    )
    inserted, duplicates = insert_security_logs(records, batch_id=batch_id)

    auto_analyze = str(request.form.get("auto_analyze", "true")).lower() in {"1", "true", "yes"}
    analysis_summary = _execute_detection_pipeline(batch_id=batch_id, actor_id=actor_id) if (auto_analyze and inserted > 0) else None

    record_audit_log(
        actor_id=actor_id,
        action="logs.upload",
        target_type="batch",
        target_id=str(batch_id),
        ip_address=request.remote_addr,
        details={"filename": safe_name, "inserted": inserted, "duplicates": duplicates, "rejected": len(errors)},
    )

    return jsonify({
        "batch_id": batch_id,
        "filename": safe_name,
        "source_type": source_type,
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "rejected_count": len(errors),
        "validation_errors": errors[:25],
        "analysis": analysis_summary,
    }), 201


@logs_bp.route("/demo-generate", methods=["POST"])
@api_auth_required()
@csrf_protect
def demo_generate() -> Any:
    """Generate realistic synthetic attack & baseline logs, store in MySQL, and run detection."""
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    body = request.get_json(silent=True) or {}
    normal_count = max(20, min(300, parse_non_negative_int(body.get("normal_count"), default=80)))

    raw_logs = generate_synthetic_logs(normal_count=normal_count, include_attacks=True)
    records = []
    errors = []
    for idx, item in enumerate(raw_logs):
        rec, err = parse_dict_record(item)
        if rec:
            records.append(rec)
        else:
            errors.append({"index": idx, "error": err})

    batch_id = create_ingestion_batch(
        source_type="demo_synthetic",
        filename="synthetic_demo.json",
        total_records=len(raw_logs),
        accepted_count=len(records),
        rejected_count=len(errors),
        uploaded_by=actor_id,
        notes="Generated demo logs (brute force, data exfiltration, scanning, privilege escalation)",
    )
    inserted, duplicates = insert_security_logs(records, batch_id=batch_id)
    analysis_summary = _execute_detection_pipeline(batch_id=None, actor_id=actor_id)

    record_audit_log(
        actor_id=actor_id,
        action="logs.demo_generate",
        target_type="batch",
        target_id=str(batch_id),
        ip_address=request.remote_addr,
        details={"inserted": inserted, "duplicates": duplicates},
    )

    return jsonify({
        "batch_id": batch_id,
        "generated": len(raw_logs),
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "analysis": analysis_summary,
    }), 201


@logs_bp.route("", methods=["GET"])
@api_auth_required()
def get_logs() -> Any:
    limit = max(1, min(200, parse_non_negative_int(request.args.get("limit"), default=50)))
    page = max(1, parse_non_negative_int(request.args.get("page"), default=1))
    offset = (page - 1) * limit

    filters = {
        "ip": validate_ip(request.args.get("ip")) if request.args.get("ip") else None,
        "username": sanitize_username(request.args.get("username")) if request.args.get("username") else None,
        "event_type": sanitize_event_type(request.args.get("event_type")) if request.args.get("event_type") else None,
        "source_category": sanitize_source_category(request.args.get("source_category")) if request.args.get("source_category") else None,
        "status_code": parse_status_code(request.args.get("status_code")) if request.args.get("status_code") else None,
        "start_date": parse_timestamp(request.args.get("start_date")) if request.args.get("start_date") else None,
        "end_date": parse_timestamp(request.args.get("end_date")) if request.args.get("end_date") else None,
        "q": sanitize_text(request.args.get("q"), 120) if request.args.get("q") else None,
    }
    rows, total = list_security_logs(filters, limit=limit, offset=offset)
    return jsonify({
        "logs": rows,
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total + limit - 1) // limit if limit else 1,
        },
    })


@logs_bp.route("/<int:log_id>", methods=["GET"])
@api_auth_required()
def get_log_detail(log_id: int) -> Any:
    row = get_security_log_by_id(log_id)
    if not row:
        return jsonify({"error": "Log entry not found."}), 404
    return jsonify({"log": row})
