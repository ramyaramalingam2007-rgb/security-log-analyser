"""Windowed behavioral feature extraction for hybrid Rule + ML threat detection."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

SENSITIVE_ENDPOINT_TOKENS = (
    "/admin",
    "/api/export",
    "/api/users/all",
    "/api/customers/export",
    "/backup",
    "/db/",
    "/dump",
    "/etc/passwd",
    "/etc/shadow",
    "/.env",
    "/secrets",
    "/config",
    "/wp-admin",
    "/api/keys",
    "/api/payroll",
    "/api/reports/dump",
    "/actuator",
    "sql",
)

FAILED_EVENT_TYPES = {
    "login_failed",
    "invalid_user",
    "auth_failure",
    "unauthorized_login",
    "mfa_failed",
    "ssh_failed",
}

SUCCESS_EVENT_TYPES = {
    "login_success",
    "auth_success",
    "ssh_accepted",
}

PRIVILEGE_EVENT_TYPES = {
    "privilege_escalation",
    "sudo_attempt",
    "role_change",
    "admin_grant",
}

DATA_EVENT_TYPES = {
    "data_export",
    "sensitive_data_access",
    "bulk_download",
    "suspicious_query",
    "database_dump",
}

FEATURE_COLUMNS = (
    "total_events",
    "failed_logins",
    "successful_logins",
    "unique_endpoints",
    "unique_users",
    "error_4xx_count",
    "error_5xx_count",
    "sensitive_hits",
    "data_events",
    "privilege_events",
    "off_hours_ratio",
    "request_rate_per_min",
    "bytes_sent_total",
    "fail_ratio",
)


def is_off_hours(dt: datetime, business_start: int = 7, business_end: int = 20) -> bool:
    """Return True if timestamp falls outside configured business hours (UTC)."""
    return dt.hour < business_start or dt.hour >= business_end


def is_sensitive_endpoint(endpoint: str | None) -> bool:
    if not endpoint:
        return False
    lower = endpoint.lower()
    return any(token in lower for token in SENSITIVE_ENDPOINT_TOKENS)


def is_failed_login(log: dict[str, Any]) -> bool:
    evt = (log.get("event_type") or "").lower()
    status = log.get("status_code")
    msg = (log.get("raw_message") or "").lower()
    if evt in FAILED_EVENT_TYPES:
        return True
    if status == 401 and ("login" in (log.get("endpoint") or "").lower() or "auth" in evt or "password" in msg):
        return True
    return False


def is_successful_login(log: dict[str, Any]) -> bool:
    evt = (log.get("event_type") or "").lower()
    return evt in SUCCESS_EVENT_TYPES


def _floor_window(dt: datetime, window_minutes: int) -> datetime:
    minute_bucket = (dt.minute // window_minutes) * window_minutes
    return dt.replace(minute=minute_bucket, second=0, microsecond=0)


def extract_ip_window_features(
    logs: list[dict[str, Any]],
    window_minutes: int = 15,
    business_start: int = 7,
    business_end: int = 20,
) -> list[dict[str, Any]]:
    """Aggregate normalized logs into (source_ip, time_window) behavioral feature rows."""
    buckets: dict[tuple[str, datetime], list[dict[str, Any]]] = defaultdict(list)

    for log in logs:
        ts = log.get("event_time")
        ip = log.get("source_ip")
        if not isinstance(ts, datetime) or not ip:
            continue
        win_start = _floor_window(ts, window_minutes)
        buckets[(ip, win_start)].append(log)

    windows: list[dict[str, Any]] = []
    for (ip, win_start), items in sorted(buckets.items(), key=lambda x: (x[0][1], x[0][0])):
        win_end = win_start + timedelta(minutes=window_minutes)
        total = len(items)
        failed_logins = 0
        successful_logins = 0
        unauthorized_hits = 0
        error_4xx = 0
        error_5xx = 0
        sensitive_hits = 0
        data_events = 0
        privilege_events = 0
        off_hours_count = 0
        bytes_total = 0
        endpoints: set[str] = set()
        users: set[str] = set()
        sensitive_endpoints_seen: set[str] = set()
        log_ids: list[int] = []
        times: list[datetime] = []

        for item in items:
            ts = item["event_time"]
            times.append(ts)
            if item.get("id") is not None:
                log_ids.append(int(item["id"]))

            evt = (item.get("event_type") or "").lower()
            status = item.get("status_code")
            ep = item.get("endpoint")
            user = item.get("username")

            if user:
                users.add(user)
            if ep:
                endpoints.add(ep)
                if is_sensitive_endpoint(ep):
                    sensitive_hits += 1
                    sensitive_endpoints_seen.add(ep)

            if is_failed_login(item):
                failed_logins += 1
            if is_successful_login(item):
                successful_logins += 1
            if status in (401, 403) or evt in {"unauthorized_login", "unauthorized_access"}:
                unauthorized_hits += 1
            if status is not None and 400 <= status <= 499:
                error_4xx += 1
            if status is not None and 500 <= status <= 599:
                error_5xx += 1
            if evt in DATA_EVENT_TYPES:
                data_events += 1
            if evt in PRIVILEGE_EVENT_TYPES:
                privilege_events += 1
            if is_off_hours(ts, business_start, business_end):
                off_hours_count += 1
            bytes_total += int(item.get("bytes_sent") or 0)

        first_seen = min(times)
        last_seen = max(times)
        effective_minutes = max(1.0, (last_seen - first_seen).total_seconds() / 60.0)
        request_rate_per_min = round(total / effective_minutes, 2)
        window_rate_per_min = round(total / float(window_minutes), 2)
        off_hours_ratio = round(off_hours_count / total, 4) if total else 0.0
        fail_ratio = round(failed_logins / total, 4) if total else 0.0

        primary_user = next(iter(sorted(users))) if len(users) == 1 else (sorted(users)[0] if users else None)

        windows.append({
            "window_start": win_start,
            "window_end": win_end,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "source_ip": ip,
            "username": primary_user,
            "users": sorted(users),
            "unique_users": len(users),
            "total_events": total,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "unauthorized_hits": unauthorized_hits,
            "unique_endpoints": len(endpoints),
            "sensitive_endpoints": sorted(sensitive_endpoints_seen),
            "error_4xx_count": error_4xx,
            "error_5xx_count": error_5xx,
            "sensitive_hits": sensitive_hits,
            "data_events": data_events,
            "privilege_events": privilege_events,
            "off_hours_count": off_hours_count,
            "off_hours_ratio": off_hours_ratio,
            "request_rate_per_min": request_rate_per_min,
            "window_rate_per_min": window_rate_per_min,
            "bytes_sent_total": bytes_total,
            "fail_ratio": fail_ratio,
            "log_ids": log_ids,
            "logs": items,
        })

    return windows


def extract_user_activity_profiles(
    logs: list[dict[str, Any]],
    business_start: int = 7,
    business_end: int = 20,
) -> dict[str, dict[str, Any]]:
    """Summarize per-user activity to spot unusual user behavior (multi-IP, off-hours, privilege)."""
    per_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        user = log.get("username")
        if user and user.lower() not in {"-", "unknown", "anonymous"}:
            per_user[user].append(log)

    profiles: dict[str, dict[str, Any]] = {}
    for user, items in per_user.items():
        ips = sorted({i["source_ip"] for i in items if i.get("source_ip")})
        off_hours = sum(1 for i in items if isinstance(i.get("event_time"), datetime) and is_off_hours(i["event_time"], business_start, business_end))
        sensitive = sum(1 for i in items if is_sensitive_endpoint(i.get("endpoint")))
        priv = sum(1 for i in items if (i.get("event_type") or "").lower() in PRIVILEGE_EVENT_TYPES)
        bytes_total = sum(int(i.get("bytes_sent") or 0) for i in items)
        times = [i["event_time"] for i in items if isinstance(i.get("event_time"), datetime)]
        profiles[user] = {
            "username": user,
            "total_events": len(items),
            "unique_ips": ips,
            "off_hours_events": off_hours,
            "sensitive_hits": sensitive,
            "privilege_events": priv,
            "bytes_sent_total": bytes_total,
            "first_seen": min(times) if times else None,
            "last_seen": max(times) if times else None,
            "log_ids": [int(i["id"]) for i in items if i.get("id") is not None],
        }
    return profiles


def feature_row_to_vector(feature_row: dict[str, Any]) -> list[float]:
    """Convert a feature window dict into a numeric vector matching FEATURE_COLUMNS."""
    return [float(feature_row.get(col, 0.0) or 0.0) for col in FEATURE_COLUMNS]
