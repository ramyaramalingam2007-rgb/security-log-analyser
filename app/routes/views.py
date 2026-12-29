"""HTML page routes for SentinelAI SOC dashboard."""

from __future__ import annotations

from urllib.parse import urlparse

from flask import Blueprint, redirect, render_template, request, url_for

from app.auth import current_user, login_required_view

views_bp = Blueprint("views", __name__)


def _is_safe_next_url(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


@views_bp.route("/login", methods=["GET"])
def login_page() -> str:
    if current_user():
        return redirect(url_for("views.dashboard_page"))
    next_url = request.args.get("next")
    safe_next = next_url if _is_safe_next_url(next_url) else "/"
    return render_template("login.html", next_url=safe_next)


@views_bp.route("/", methods=["GET"])
@login_required_view
def dashboard_page() -> str:
    return render_template("dashboard.html", active_page="dashboard")


@views_bp.route("/logs", methods=["GET"])
@login_required_view
def logs_page() -> str:
    return render_template("logs.html", active_page="logs")


@views_bp.route("/alerts", methods=["GET"])
@login_required_view
def alerts_page() -> str:
    return render_template("alerts.html", active_page="alerts")


@views_bp.route("/blocked-ips", methods=["GET"])
@login_required_view
def blocked_ips_page() -> str:
    return render_template("blocked_ips.html", active_page="blocked_ips")


@views_bp.route("/reports", methods=["GET"])
@login_required_view
def reports_page() -> str:
    return render_template("reports.html", active_page="reports")
