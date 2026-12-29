"""Threat analysis, ML status, feature inspection, and manual detection trigger APIs."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, g, jsonify, request

from app.auth import api_auth_required, csrf_protect
from app.routes.logs_api import _execute_detection_pipeline
from app.services.repository import (
    get_logs_for_analysis,
    list_feature_windows,
    list_threats,
    record_audit_log,
)
from app.services.sanitizer import parse_non_negative_int, sanitize_text, validate_ip, validate_severity
from ml.anomaly_detector import AnomalyDetector

analysis_bp = Blueprint("analysis_api", __name__)


@analysis_bp.route("/run", methods=["POST"])
@api_auth_required()
@csrf_protect
def run_analysis() -> Any:
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    result = _execute_detection_pipeline(batch_id=None, actor_id=actor_id)
    record_audit_log(
        actor_id=actor_id,
        action="analysis.run",
        target_type="system",
        target_id="hybrid_engine",
        ip_address=request.remote_addr,
        details=result.get("stats"),
    )
    return jsonify(result)


@analysis_bp.route("/threats", methods=["GET"])
@api_auth_required()
def get_threats() -> Any:
    limit = max(1, min(200, parse_non_negative_int(request.args.get("limit"), default=50)))
    page = max(1, parse_non_negative_int(request.args.get("page"), default=1))
    offset = (page - 1) * limit
    filters = {
        "severity": validate_severity(request.args.get("severity")) if request.args.get("severity") else None,
        "threat_type": sanitize_text(request.args.get("threat_type"), 100) if request.args.get("threat_type") else None,
        "detection_source": sanitize_text(request.args.get("detection_source"), 16).lower() if request.args.get("detection_source") else None,
        "ip": validate_ip(request.args.get("ip")) if request.args.get("ip") else None,
    }
    rows, total = list_threats(filters, limit=limit, offset=offset)
    return jsonify({
        "threats": rows,
        "pagination": {"page": page, "limit": limit, "total": total, "pages": (total + limit - 1) // limit},
    })


@analysis_bp.route("/features", methods=["GET"])
@api_auth_required()
def get_features() -> Any:
    anomalies_only = str(request.args.get("anomalies_only", "false")).lower() in {"1", "true", "yes"}
    limit = max(1, min(200, parse_non_negative_int(request.args.get("limit"), default=60)))
    return jsonify({"windows": list_feature_windows(limit=limit, anomalies_only=anomalies_only)})


@analysis_bp.route("/model-status", methods=["GET"])
@api_auth_required()
def model_status() -> Any:
    detector: AnomalyDetector = current_app.extensions["anomaly_detector"]
    return jsonify({"model": detector.status()})


@analysis_bp.route("/retrain", methods=["POST"])
@api_auth_required(roles=("admin",))
@csrf_protect
def retrain_model() -> Any:
    from app.services.feature_extractor import extract_ip_window_features

    detector: AnomalyDetector = current_app.extensions["anomaly_detector"]
    logs = get_logs_for_analysis(batch_id=None, limit=5000)
    windows = extract_ip_window_features(
        logs,
        window_minutes=current_app.config["DETECTION_WINDOW_MINUTES"],
        business_start=current_app.config["BUSINESS_HOURS_START"],
        business_end=current_app.config["BUSINESS_HOURS_END"],
    )
    result = detector.fit(windows, save=True)
    user = getattr(g, "current_user", None)
    record_audit_log(
        actor_id=user["id"] if user else None,
        action="ml.retrain",
        target_type="model",
        target_id=detector.backend,
        ip_address=request.remote_addr,
        details=result,
    )
    return jsonify({"retrain": result, "status": detector.status()})
