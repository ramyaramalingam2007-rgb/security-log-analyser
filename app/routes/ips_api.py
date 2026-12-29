"""Admin IP response policy APIs (block/unblock stored as policy state in MySQL)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, g, jsonify, request

from app.auth import api_auth_required, csrf_protect
from app.services.repository import (
    block_ip,
    get_ip_reputation,
    list_blocked_ips,
    record_audit_log,
    unblock_ip,
)
from app.services.sanitizer import (
    parse_non_negative_int,
    sanitize_text,
    validate_ip,
    validate_ip_or_cidr,
    validate_severity,
)

ips_bp = Blueprint("ips_api", __name__)


@ips_bp.route("/blocked", methods=["GET"])
@api_auth_required()
def get_blocked() -> Any:
    status = (request.args.get("status") or "").strip().lower() or None
    return jsonify({"blocked_ips": list_blocked_ips(status_filter=status)})


@ips_bp.route("/block", methods=["POST"])
@api_auth_required(roles=("admin",))
@csrf_protect
def add_block() -> Any:
    body = request.get_json(silent=True) or {}
    ip_addr = validate_ip_or_cidr(body.get("ip_address") or body.get("ip"))
    if not ip_addr:
        return jsonify({"error": "Please provide a valid IPv4, IPv6, or CIDR address."}), 400

    reason = sanitize_text(body.get("reason"), 500) or "Blocked by SOC administrator"
    severity = validate_severity(body.get("severity"), default="High")
    expires_hours = parse_non_negative_int(body.get("expires_hours"), default=0, maximum=24 * 365) or None
    threat_id = parse_non_negative_int(body.get("threat_id"), default=0) or None

    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    row = block_ip(
        ip_address=ip_addr,
        reason=reason,
        severity=severity,
        actor_id=actor_id,
        expires_hours=expires_hours,
        threat_id=threat_id,
    )
    record_audit_log(
        actor_id=actor_id,
        action="ip.block",
        target_type="ip",
        target_id=ip_addr,
        ip_address=request.remote_addr,
        details={"reason": reason, "severity": severity, "expires_hours": expires_hours},
    )
    return jsonify({
        "message": f"Policy block active for {ip_addr} (no OS firewall modified).",
        "policy": row,
    }), 201


@ips_bp.route("/unblock", methods=["POST"])
@api_auth_required(roles=("admin",))
@csrf_protect
def release_block() -> Any:
    body = request.get_json(silent=True) or {}
    ip_addr = validate_ip_or_cidr(body.get("ip_address") or body.get("ip"))
    if not ip_addr:
        return jsonify({"error": "Please provide a valid IPv4, IPv6, or CIDR address."}), 400

    note = sanitize_text(body.get("note"), 500) or "Released by SOC administrator"
    user = getattr(g, "current_user", None)
    actor_id = user["id"] if user else None
    row = unblock_ip(ip_addr, actor_id=actor_id, note=note)
    if not row:
        return jsonify({"error": f"No block record found for {ip_addr}."}), 404

    record_audit_log(
        actor_id=actor_id,
        action="ip.unblock",
        target_type="ip",
        target_id=ip_addr,
        ip_address=request.remote_addr,
        details={"note": note},
    )
    return jsonify({"message": f"IP {ip_addr} released from block policy.", "policy": row})


@ips_bp.route("/reputation/<path:ip_addr>", methods=["GET"])
@api_auth_required()
def reputation(ip_addr: str) -> Any:
    cleaned = validate_ip(ip_addr)
    if not cleaned:
        return jsonify({"error": "Invalid IP address."}), 400
    return jsonify({"reputation": get_ip_reputation(cleaned)})
