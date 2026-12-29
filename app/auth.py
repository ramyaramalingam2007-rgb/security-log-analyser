"""Session authentication, RBAC decorators, password hashing, and CSRF protection."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Any, Callable

from flask import current_app, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_request() -> bool:
    """Validate CSRF token from X-CSRF-Token header or form field for state-changing requests."""
    session_token = session.get("_csrf_token")
    if not session_token:
        return False
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.headers.get("X-CSRFToken")
        or (request.form.get("csrf_token") if request.form else None)
    )
    if not provided and request.is_json:
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict):
            provided = body.get("csrf_token")
    if not provided:
        return False
    return hmac.compare_digest(str(session_token), str(provided))


def login_user_session(user: dict[str, Any]) -> None:
    """Establish a clean authenticated session with fresh CSRF token (session fixation protection)."""
    session.clear()
    session.permanent = True
    session["user_id"] = int(user["id"])
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["email"] = user.get("email", "")
    session["_csrf_token"] = secrets.token_urlsafe(32)


def logout_user_session() -> None:
    session.clear()


def current_user() -> dict[str, Any] | None:
    uid = session.get("user_id")
    if not uid:
        return None
    return {
        "id": int(uid),
        "username": session.get("username", ""),
        "role": session.get("role", "analyst"),
        "email": session.get("email", ""),
    }


def is_ingest_api_key_valid() -> bool:
    configured = (current_app.config.get("ALLOWED_INGEST_API_KEY") or "").strip()
    if not configured:
        return False
    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        return False
    return hmac.compare_digest(configured, provided)


def login_required_view(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not current_user():
            return redirect(url_for("views.login_page", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def api_auth_required(roles: tuple[str, ...] | None = None, allow_api_key: bool = False) -> Callable[..., Any]:
    """Require authenticated session (optionally restricted to roles) or ingest API key."""
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if allow_api_key and is_ingest_api_key_valid():
                g.api_key_auth = True
                return fn(*args, **kwargs)

            user = current_user()
            if not user:
                return jsonify({"error": "Authentication required."}), 401
            if roles and user["role"] not in roles:
                return jsonify({"error": "Insufficient privileges for this action."}), 403
            g.current_user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def csrf_protect(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Protect state-changing cookie-authenticated endpoints against CSRF."""
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if getattr(g, "api_key_auth", False):
            return fn(*args, **kwargs)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not validate_csrf_request():
                return jsonify({"error": "Missing or invalid CSRF token."}), 403
        return fn(*args, **kwargs)

    return wrapper
