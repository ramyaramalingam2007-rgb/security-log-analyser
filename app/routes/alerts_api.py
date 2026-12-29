"""Alert management APIs (list, live feed, acknowledge, resolve)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, g, jsonify, request

from app.auth import api_auth_required, csrf_protect
from app.services.repository import (
    acknowledge_alert,
    list_alerts,
    list_recent_critical_alerts,
    record_audit_log,
    resolve_alert,
)
from app.services.sanitizer import parse_non_negative_int, sanitize_text, validate_ip, validate_severity

alerts_bp = Blueprint("alerts_api", __name__)

_ALLOWED_STATUSES = {"open", "acknowledged", "resolved"}


@alerts_bp.route("", methods=["GET"])
@api_auth_required()
def get_alerts() -> Any:
    limit = max(1, min(200, parse_non_negative_int(request.args.get("limit"), default=50)))
    page = max(1, parse_non_negative_int(request.args.get("page"), default=1))
    offset = (page - 1) * limit

    raw_status = (request.args.get("status") or "").strip().lower()
    filters = {
        "status": raw_status if raw_status in _ALLOWED_STATUSES else None,
        "severity": validate_severity(request.args.get("severity")) if request.args.get("severity") else None,
        "ip": validate_ip(request.args.get("ip")) if request.args.get("ip") else None,
        "threat_type": sanitize_text(request.args.get("threat_type"), 100) if request.args.get("threat_type") else None,
        "q": sanitize_text(request.args.get("q"), 120) if request.args.get("q") else None,
    }
    rows, total = list_alerts(filters, limit=limit, offset=offset)
    return jsonify({
        "alerts": rows,
        "pagination": {"page": page, "limit": limit, "total": total, "pages": (total + limit - 1) // limit},
    })


@alerts_bp.route("/feed", methods=["GET"])
@api_auth_required()
def critical_feed() -> Any:
    limit = max(1, min(30, parse_non_negative_int(request.args.get("limit"), default=8)))
    return jsonify({"alerts": list_recent_critical_alerts(limit=limit)})


@alerts_bp.route("/<int:alert_id>/acknowledge", methods=["PATCH", "POST"])
@api_auth_required()
@csrf_protect
def ack_alert(alert_id: int) -> Any:
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    updated = acknowledge_alert(alert_id, actor_id=actor_id)
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    record_audit_log(
        actor_id=actor_id,
        action="alert.acknowledge",
        target_type="alert",
        target_id=str(alert_id),
        ip_address=request.remote_addr,
    )
    return jsonify({"message": "Alert acknowledged.", "alert": updated})


@alerts_bp.route("/<int:alert_id>/resolve", methods=["PATCH", "POST"])
@api_auth_required()
@csrf_protect
def res_alert(alert_id: int) -> Any:
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    body = request.get_json(silent=True) or {}
    note = sanitize_text(body.get("note") or body.get("resolution_note"), 500) or "Resolved via SOC console."
    updated = resolve_alert(alert_id, actor_id=actor_id, note=note)
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    record_audit_log(
        actor_id=actor_id,
        action="alert.resolve",
        target_type="alert",
        target_id=str(alert_id),
        ip_address=request.remote_addr,
        details={"note": note},
    )
    return jsonify({"message": "Alert resolved.", "alert": updated})
