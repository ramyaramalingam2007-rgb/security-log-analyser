"""Authentication API endpoints (session login/logout, CSRF token, profile)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, jsonify, request

from app.auth import (
    api_auth_required,
    csrf_protect,
    current_user,
    get_csrf_token,
    login_user_session,
    logout_user_session,
    verify_password,
)
from app.services.repository import get_user_by_username, record_audit_log, update_user_last_login
from app.services.sanitizer import sanitize_text

auth_bp = Blueprint("auth_api", __name__)


@auth_bp.route("/csrf", methods=["GET"])
def get_csrf() -> Any:
    return jsonify({"csrf_token": get_csrf_token()})


@auth_bp.route("/me", methods=["GET"])
@api_auth_required()
def me() -> Any:
    return jsonify({"user": current_user()})


@auth_bp.route("/login", methods=["POST"])
@csrf_protect
def login() -> Any:
    body = request.get_json(silent=True) or request.form or {}
    username = sanitize_text(body.get("username"), 64)
    password = str(body.get("password") or "")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = get_user_by_username(username)
    if not user or not user.get("is_active") or not verify_password(user.get("password_hash", ""), password):
        record_audit_log(
            actor_id=None,
            action="auth.login_failed",
            target_type="user",
            target_id=username,
            ip_address=request.remote_addr,
            details={"reason": "invalid_credentials"},
        )
        return jsonify({"error": "Invalid username or password."}), 401

    login_user_session(user)
    update_user_last_login(int(user["id"]))
    record_audit_log(
        actor_id=int(user["id"]),
        action="auth.login_success",
        target_type="user",
        target_id=str(user["id"]),
        ip_address=request.remote_addr,
    )
    return jsonify({
        "message": "Login successful.",
        "user": current_user(),
        "csrf_token": get_csrf_token(),
    })


@auth_bp.route("/logout", methods=["POST"])
@api_auth_required()
@csrf_protect
def logout() -> Any:
    user = current_user()
    if user:
        record_audit_log(
            actor_id=user["id"],
            action="auth.logout",
            target_type="user",
            target_id=str(user["id"]),
            ip_address=request.remote_addr,
        )
    logout_user_session()
    return jsonify({"message": "Logged out successfully."})
