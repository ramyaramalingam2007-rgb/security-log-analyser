"""Input validation, IP checks, and payload/CSV sanitization helpers."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

# Strip C0 control characters (keep tab/newline/CR only where appropriate)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_TOKEN_RE = re.compile(r"[^a-zA-Z0-9._:@/+=-]")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ALLOWED_HTTP_METHODS = {
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"
}
_ALLOWED_CATEGORIES = {"auth", "web", "system", "database", "api", "unknown"}
_SEVERITY_LEVELS = ("Low", "Medium", "High", "Critical")

_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%Y/%m/%d %H:%M:%S",
)


def sanitize_text(value: Any, max_len: int = 1000, keep_newlines: bool = False) -> str:
    """Remove null bytes and control chars, trim, and bound length."""
    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_CHARS_RE.sub("", text)
    if not keep_newlines:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = re.sub(r"[ ]{2,}", " ", text).strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


def sanitize_username(value: Any, max_len: int = 128) -> str | None:
    """Normalize username strings while blocking script/SQL control noise."""
    cleaned = sanitize_text(value, max_len=max_len)
    if not cleaned:
        return None
    cleaned = _SAFE_TOKEN_RE.sub("", cleaned)
    return cleaned or None


def sanitize_endpoint(value: Any, max_len: int = 512) -> str | None:
    """Sanitize URL paths/endpoints while preserving query chars for threat inspection."""
    cleaned = sanitize_text(value, max_len=max_len)
    if not cleaned:
        return None
    return cleaned


def sanitize_event_type(value: Any, max_len: int = 64) -> str:
    """Normalize event type keys into lowercase snake_case."""
    cleaned = sanitize_text(value, max_len=max_len).lower()
    cleaned = re.sub(r"[^a-z0-9_.-]+", "_", cleaned).strip("_")
    return cleaned or "unknown_event"


def sanitize_source_category(value: Any) -> str:
    cleaned = sanitize_text(value, max_len=32).lower()
    if cleaned in _ALLOWED_CATEGORIES:
        return cleaned
    if cleaned in {"login", "ssh", "iam", "identity", "authentication"}:
        return "auth"
    if cleaned in {"http", "nginx", "apache", "access", "web_access"}:
        return "web"
    if cleaned in {"sys", "syslog", "os", "kernel", "host"}:
        return "system"
    if cleaned in {"db", "sql", "mysql", "postgres"}:
        return "database"
    return "unknown"


def sanitize_http_method(value: Any) -> str | None:
    if value is None:
        return None
    method = sanitize_text(value, max_len=16).upper()
    return method if method in _ALLOWED_HTTP_METHODS else None


def validate_ip(value: Any) -> str | None:
    """Validate IPv4/IPv6 address and return canonical string or None."""
    if value is None:
        return None
    candidate = sanitize_text(value, max_len=45)
    # Strip enclosing brackets for IPv6 if present
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def validate_ip_or_cidr(value: Any) -> str | None:
    """Validate an IPv4/IPv6 host address or CIDR range."""
    if value is None:
        return None
    candidate = sanitize_text(value, max_len=64)
    try:
        if "/" in candidate:
            return str(ipaddress.ip_network(candidate, strict=False))
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def parse_status_code(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        code = int(value)
    except (TypeError, ValueError):
        return None
    if 100 <= code <= 599:
        return code
    return None


def parse_non_negative_int(value: Any, default: int = 0, maximum: int = 2_000_000_000) -> int:
    if value is None or value == "":
        return default
    try:
        num = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(0, min(maximum, num))


def parse_timestamp(value: Any, default_now: bool = False) -> datetime | None:
    """Parse ISO-8601, Apache/Nginx, or syslog timestamps into naive UTC datetime."""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    if value is None:
        return datetime.now(timezone.utc).replace(tzinfo=None) if default_now else None

    raw = sanitize_text(value, max_len=64)
    if not raw:
        return datetime.now(timezone.utc).replace(tzinfo=None) if default_now else None

    # Python fromisoformat handles offsets in 3.11+
    iso_candidate = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            continue

    # Syslog RFC 3164: "Dec 28 14:22:10" (no year)
    try:
        dt = datetime.strptime(raw, "%b %d %H:%M:%S")
        now = datetime.now(timezone.utc)
        return dt.replace(year=now.year)
    except ValueError:
        pass

    return datetime.now(timezone.utc).replace(tzinfo=None) if default_now else None


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in exported CSV cells."""
    text = sanitize_text(value, max_len=4000)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def validate_severity(value: Any, default: str = "Medium") -> str:
    cleaned = sanitize_text(value, max_len=16).capitalize()
    return cleaned if cleaned in _SEVERITY_LEVELS else default


def is_safe_webhook_url(url: str) -> bool:
    """Allow only http/https webhook URLs with a non-empty hostname."""
    from urllib.parse import urlparse

    cleaned = sanitize_text(url, max_len=500)
    if not cleaned:
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
