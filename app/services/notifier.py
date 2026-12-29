"""Alert notification dispatcher: safe mock mode, webhook (HMAC-signed), and SMTP email."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any

from app.services.sanitizer import is_safe_webhook_url, sanitize_text
from app.services.threat_rules import SEVERITY_RANK

logger = logging.getLogger(__name__)


def _should_notify(severity: str, min_severity: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(min_severity, 3)


def dispatch_alert_notification(
    alert: dict[str, Any],
    settings: dict[str, Any],
    smtp_config: dict[str, Any] | None = None,
    webhook_secret: str = "",
    webhook_timeout: int = 5,
) -> dict[str, Any]:
    """Dispatch an alert notification using mock logging, webhook POST, or SMTP."""
    severity = alert.get("severity", "Medium")
    min_severity = settings.get("min_severity", "High")
    mode = (settings.get("mode") or "mock").lower()

    result: dict[str, Any] = {
        "dispatched_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "mode": mode,
        "severity": severity,
        "min_severity": min_severity,
        "channels": [],
        "sent": False,
    }

    if not _should_notify(severity, min_severity):
        result["skipped_reason"] = f"Severity {severity} is below notification threshold {min_severity}."
        return result

    payload = {
        "event": "sentinel_soc_alert",
        "alert_id": alert.get("id"),
        "severity": severity,
        "title": sanitize_text(alert.get("title"), 200),
        "summary": sanitize_text(alert.get("summary"), 1000),
        "source_ip": alert.get("source_ip"),
        "timestamp": result["dispatched_at"],
    }

    # Always record safe in-app / mock delivery when mode == 'mock'
    if mode == "mock":
        logger.info("MOCK ALERT [%s] %s (%s)", severity, payload["title"], payload["source_ip"])
        result["channels"].append({
            "channel": "mock_hook",
            "status": "simulated",
            "payload_preview": payload,
        })
        result["sent"] = True
        return result

    # Live webhook channel
    webhook_enabled = bool(settings.get("webhook_enabled"))
    webhook_url = (settings.get("webhook_url") or "").strip()
    if webhook_enabled and webhook_url:
        if not is_safe_webhook_url(webhook_url):
            result["channels"].append({
                "channel": "webhook",
                "status": "rejected",
                "error": "Webhook URL must use http:// or https:// with a valid hostname.",
            })
        else:
            wh_res = _send_webhook(webhook_url, payload, secret=webhook_secret, timeout=webhook_timeout)
            result["channels"].append(wh_res)
            if wh_res["status"] == "sent":
                result["sent"] = True

    # Live SMTP channel
    email_enabled = bool(settings.get("email_enabled"))
    email_to = (settings.get("email_to") or "").strip()
    if email_enabled and email_to and smtp_config:
        mail_res = _send_email(email_to, payload, smtp_config)
        result["channels"].append(mail_res)
        if mail_res["status"] == "sent":
            result["sent"] = True

    if not result["channels"]:
        result["channels"].append({
            "channel": "in_app_only",
            "status": "recorded",
            "note": "No external webhook or email channel is enabled.",
        })
    return result


def _send_webhook(url: str, payload: dict[str, Any], secret: str = "", timeout: int = 5) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SentinelAI-SOC/1.0",
    }
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Sentinel-Signature"] = f"sha256={sig}"

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"channel": "webhook", "status": "sent", "http_status": resp.status}
    except urllib.error.HTTPError as exc:
        logger.warning("Webhook HTTP error: %s", exc.code)
        return {"channel": "webhook", "status": "failed", "error": f"HTTP {exc.code}"}
    except Exception as exc:
        logger.warning("Webhook dispatch failed: %s", exc)
        return {"channel": "webhook", "status": "failed", "error": sanitize_text(str(exc), 200)}


def _send_email(recipient: str, payload: dict[str, Any], smtp_config: dict[str, Any]) -> dict[str, Any]:
    msg = EmailMessage()
    msg["Subject"] = f"[SentinelAI SOC] {payload['severity']} Alert: {payload['title']}"
    msg["From"] = smtp_config.get("from_addr", "sentinel-alerts@example.local")
    msg["To"] = recipient
    msg.set_content(
        f"Severity: {payload['severity']}\n"
        f"Source IP: {payload['source_ip']}\n"
        f"Time (UTC): {payload['timestamp']}\n\n"
        f"Summary:\n{payload['summary']}\n"
    )

    host = smtp_config.get("host", "localhost")
    port = int(smtp_config.get("port", 1025))
    use_tls = bool(smtp_config.get("use_tls", False))
    user = smtp_config.get("user") or ""
    password = smtp_config.get("password") or ""

    try:
        with smtplib.SMTP(host, port, timeout=5) as server:
            if use_tls:
                server.starttls()
            if user and password:
                server.login(user, password)
            server.send_message(msg)
        return {"channel": "email", "status": "sent", "recipient": recipient}
    except Exception as exc:
        logger.warning("SMTP dispatch failed: %s", exc)
        return {"channel": "email", "status": "failed", "error": sanitize_text(str(exc), 200)}
