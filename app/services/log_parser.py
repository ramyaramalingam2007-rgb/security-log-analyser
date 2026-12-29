"""Unified log parser for JSON, CSV, Syslog (RFC 3164/5424), Auth, and Web Access logs."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

from app.services.sanitizer import (
    parse_non_negative_int,
    parse_status_code,
    parse_timestamp,
    sanitize_endpoint,
    sanitize_event_type,
    sanitize_http_method,
    sanitize_source_category,
    sanitize_text,
    sanitize_username,
    validate_ip,
)

# Apache / Nginx combined log format
_APACHE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<endpoint>\S+)(?:\s+HTTP/[0-9.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

# RFC 3164 Syslog header: optionally preceded by <PRI>
_SYSLOG_3164_RE = re.compile(
    r'^(?:<(?P<pri>\d{1,3})>)?'
    r'(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*'
    r'(?P<msg>.*)$'
)

# RFC 5424 Syslog header
_SYSLOG_5424_RE = re.compile(
    r'^<(?P<pri>\d{1,3})>\d+\s+'
    r'(?P<ts>\S+)\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<proc>\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(?P<msg>.*)$'
)

_IP_EXTRACT_RE = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
)
_SSH_FAILED_RE = re.compile(
    r'Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(?P<user>[\w.@+-]+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)
_SSH_ACCEPTED_RE = re.compile(
    r'Accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+(?P<user>[\w.@+-]+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)
_INVALID_USER_RE = re.compile(
    r'Invalid\s+user\s+(?P<user>[\w.@+-]+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)
_KV_USER_RE = re.compile(r'\b(?:user|username|usr)=["\']?([\w.@+-]+)["\']?', re.IGNORECASE)
_KV_IP_RE = re.compile(r'\b(?:ip|src|src_ip|rhost|client)=["\']?([0-9a-fA-F.:]+)["\']?', re.IGNORECASE)
_KV_ENDPOINT_RE = re.compile(r'\b(?:endpoint|path|uri|url)=["\']?([^"\'\s]+)["\']?', re.IGNORECASE)
_KV_STATUS_RE = re.compile(r'\b(?:status|code|http_status)=(\d{3})\b', re.IGNORECASE)


def compute_log_hash(record: dict[str, Any]) -> str:
    """Deterministic SHA-256 fingerprint for deduplication."""
    event_time = record["event_time"]
    ts_str = event_time.isoformat() if isinstance(event_time, datetime) else str(event_time)
    parts = [
        ts_str,
        record.get("source_ip") or "",
        record.get("username") or "",
        record.get("event_type") or "",
        record.get("endpoint") or "",
        str(record.get("status_code") or ""),
        record.get("raw_message") or "",
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()


def _infer_event_type_from_message(msg: str, status_code: int | None, endpoint: str | None) -> tuple[str, str]:
    """Infer (source_category, event_type) from raw log content when absent."""
    lower = msg.lower()
    ep_lower = (endpoint or "").lower()

    if "brute" in lower:
        return "auth", "login_failed"
    if "failed password" in lower or "login failed" in lower or "authentication failure" in lower:
        return "auth", "login_failed"
    if "invalid user" in lower:
        return "auth", "invalid_user"
    if "accepted password" in lower or "accepted publickey" in lower or "login success" in lower:
        return "auth", "login_success"
    if "unauthorized" in lower or "forbidden" in lower or status_code in (401, 403):
        if any(tok in ep_lower for tok in ("login", "auth", "signin", "token")):
            return "auth", "unauthorized_login"
        return "web", "unauthorized_access"
    if "privilege" in lower or "sudo" in lower or "root" in lower:
        return "system", "privilege_escalation"
    if "export" in lower or "dump" in lower or "exfil" in lower:
        return "database", "data_export"
    if "select " in lower or "union " in lower or "sql" in lower:
        return "database", "suspicious_query"
    if any(tok in ep_lower for tok in ("/api/export", "/admin/dump", "/backup", "/db/", "/api/users/all", "/secrets")):
        return "database", "sensitive_data_access"
    if status_code is not None and status_code >= 500:
        return "web", "server_error"
    if status_code is not None and status_code >= 400:
        return "web", "client_error"
    if endpoint:
        return "web", "http_request"
    return "system", "system_event"


def _build_normalized_record(
    *,
    event_time: datetime,
    source_ip: str,
    username: str | None,
    endpoint: str | None,
    http_method: str | None,
    status_code: int | None,
    bytes_sent: int,
    user_agent: str | None,
    event_type: str | None,
    source_category: str | None,
    raw_message: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    inferred_cat, inferred_evt = _infer_event_type_from_message(raw_message, status_code, endpoint)
    final_category = sanitize_source_category(source_category) if source_category else inferred_cat
    if final_category == "unknown":
        final_category = inferred_cat
    final_event_type = sanitize_event_type(event_type) if event_type else inferred_evt
    if final_event_type == "unknown_event":
        final_event_type = inferred_evt

    record = {
        "event_time": event_time,
        "source_category": final_category,
        "event_type": final_event_type,
        "source_ip": source_ip,
        "username": username,
        "endpoint": endpoint,
        "http_method": http_method,
        "status_code": status_code,
        "bytes_sent": bytes_sent,
        "user_agent": user_agent,
        "raw_message": sanitize_text(raw_message, max_len=2000),
        "metadata_json": metadata or {},
    }
    record["log_hash"] = compute_log_hash(record)
    return record


def parse_dict_record(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Validate and normalize a single structured JSON/CSV dict log record."""
    if not isinstance(payload, dict):
        return None, "Log entry must be a JSON object."

    raw_message = sanitize_text(
        payload.get("raw_message")
        or payload.get("message")
        or payload.get("msg")
        or payload.get("raw")
        or "",
        max_len=2000,
    )

    ip_raw = (
        payload.get("source_ip")
        or payload.get("ip")
        or payload.get("client_ip")
        or payload.get("src_ip")
        or payload.get("remote_addr")
    )
    source_ip = validate_ip(ip_raw)
    if not source_ip and raw_message:
        match = _IP_EXTRACT_RE.search(raw_message)
        if match:
            source_ip = validate_ip(match.group(0))
    if not source_ip:
        return None, "Missing or invalid source IP address."

    ts_raw = (
        payload.get("event_time")
        or payload.get("timestamp")
        or payload.get("time")
        or payload.get("@timestamp")
    )
    event_time = parse_timestamp(ts_raw, default_now=(ts_raw is None))
    if event_time is None:
        return None, f"Invalid timestamp format: {sanitize_text(ts_raw, 40)}"

    username = sanitize_username(
        payload.get("username") or payload.get("user") or payload.get("account")
    )
    endpoint = sanitize_endpoint(
        payload.get("endpoint") or payload.get("path") or payload.get("url") or payload.get("uri")
    )
    http_method = sanitize_http_method(payload.get("http_method") or payload.get("method"))
    status_code = parse_status_code(
        payload.get("status_code") if "status_code" in payload else payload.get("status")
    )
    bytes_sent = parse_non_negative_int(
        payload.get("bytes_sent") if "bytes_sent" in payload else payload.get("bytes"),
        default=0,
    )
    user_agent = sanitize_text(payload.get("user_agent") or payload.get("ua"), max_len=512) or None
    event_type = payload.get("event_type") or payload.get("event") or payload.get("action")
    source_category = payload.get("source_category") or payload.get("source") or payload.get("category")

    if not raw_message:
        parts = [
            f"event={sanitize_event_type(event_type) if event_type else 'event'}",
            f"ip={source_ip}",
        ]
        if username:
            parts.append(f"user={username}")
        if endpoint:
            parts.append(f"endpoint={endpoint}")
        if status_code is not None:
            parts.append(f"status={status_code}")
        raw_message = " ".join(parts)

    extra_keys = set(payload.keys()) - {
        "event_time", "timestamp", "time", "@timestamp",
        "source_ip", "ip", "client_ip", "src_ip", "remote_addr",
        "username", "user", "account",
        "endpoint", "path", "url", "uri",
        "http_method", "method",
        "status_code", "status",
        "bytes_sent", "bytes",
        "user_agent", "ua",
        "event_type", "event", "action",
        "source_category", "source", "category",
        "raw_message", "message", "msg", "raw",
    }
    metadata = {
        sanitize_text(k, 40): sanitize_text(payload[k], 200)
        for k in sorted(extra_keys)
        if payload[k] is not None and str(payload[k]).strip() != ""
    }

    return (
        _build_normalized_record(
            event_time=event_time,
            source_ip=source_ip,
            username=username,
            endpoint=endpoint,
            http_method=http_method,
            status_code=status_code,
            bytes_sent=bytes_sent,
            user_agent=user_agent,
            event_type=str(event_type) if event_type else None,
            source_category=str(source_category) if source_category else None,
            raw_message=raw_message,
            metadata=metadata,
        ),
        None,
    )


def parse_log_line(line: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a raw syslog, SSH/auth, Apache/Nginx combined, or JSON line."""
    text = sanitize_text(line, max_len=2500)
    if not text:
        return None, "Empty log line."

    # 1. JSON line (NDJSON)
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return parse_dict_record(obj)
        except json.JSONDecodeError:
            pass

    # 2. Apache / Nginx Combined Log Format
    apache_match = _APACHE_RE.match(text)
    if apache_match:
        groups = apache_match.groupdict()
        source_ip = validate_ip(groups["ip"])
        if not source_ip:
            return None, "Invalid IP in access log."
        event_time = parse_timestamp(groups["time"], default_now=True) or datetime.now(timezone.utc).replace(tzinfo=None)
        user = None if groups["user"] == "-" else sanitize_username(groups["user"])
        bytes_val = 0 if groups["bytes"] == "-" else parse_non_negative_int(groups["bytes"])
        return (
            _build_normalized_record(
                event_time=event_time,
                source_ip=source_ip,
                username=user,
                endpoint=sanitize_endpoint(groups["endpoint"]),
                http_method=sanitize_http_method(groups["method"]),
                status_code=parse_status_code(groups["status"]),
                bytes_sent=bytes_val,
                user_agent=sanitize_text(groups.get("ua"), 512) or None,
                event_type=None,
                source_category="web",
                raw_message=text,
                metadata={"format": "combined_access"},
            ),
            None,
        )

    # 3. Syslog RFC 5424 / RFC 3164
    syslog_match = _SYSLOG_5424_RE.match(text) or _SYSLOG_3164_RE.match(text)
    if syslog_match:
        sg = syslog_match.groupdict()
        event_time = parse_timestamp(sg["ts"], default_now=True) or datetime.now(timezone.utc).replace(tzinfo=None)
        msg = sg["msg"]
        proc = sanitize_text(sg["proc"], 64)
        host = sanitize_text(sg["host"], 64)

        username = None
        source_ip = None
        event_type = None
        category = "auth" if proc.lower() in {"sshd", "sudo", "login", "pam", "auth"} else "system"
        status_code = None
        endpoint = None

        m_fail = _SSH_FAILED_RE.search(msg)
        m_acc = _SSH_ACCEPTED_RE.search(msg)
        m_inv = _INVALID_USER_RE.search(msg)

        if m_fail:
            username = sanitize_username(m_fail.group("user"))
            source_ip = validate_ip(m_fail.group("ip"))
            event_type = "login_failed"
            status_code = 401
            category = "auth"
        elif m_inv:
            username = sanitize_username(m_inv.group("user"))
            source_ip = validate_ip(m_inv.group("ip"))
            event_type = "invalid_user"
            status_code = 401
            category = "auth"
        elif m_acc:
            username = sanitize_username(m_acc.group("user"))
            source_ip = validate_ip(m_acc.group("ip"))
            event_type = "login_success"
            status_code = 200
            category = "auth"
        else:
            m_u = _KV_USER_RE.search(msg)
            m_i = _KV_IP_RE.search(msg)
            m_e = _KV_ENDPOINT_RE.search(msg)
            m_s = _KV_STATUS_RE.search(msg)
            username = sanitize_username(m_u.group(1)) if m_u else None
            source_ip = validate_ip(m_i.group(1)) if m_i else None
            endpoint = sanitize_endpoint(m_e.group(1)) if m_e else None
            status_code = parse_status_code(m_s.group(1)) if m_s else None

        if not source_ip:
            ip_match = _IP_EXTRACT_RE.search(msg)
            source_ip = validate_ip(ip_match.group(0)) if ip_match else None
        if not source_ip:
            return None, "Syslog line does not contain a valid IP address."

        return (
            _build_normalized_record(
                event_time=event_time,
                source_ip=source_ip,
                username=username,
                endpoint=endpoint,
                http_method=None,
                status_code=status_code,
                bytes_sent=0,
                user_agent=None,
                event_type=event_type,
                source_category=category,
                raw_message=text,
                metadata={"format": "syslog", "host": host, "process": proc},
            ),
            None,
        )

    # 4. Generic unstructured line containing an IPv4 address
    ip_match = _IP_EXTRACT_RE.search(text)
    if ip_match:
        source_ip = validate_ip(ip_match.group(0))
        m_u = _KV_USER_RE.search(text)
        m_e = _KV_ENDPOINT_RE.search(text)
        m_s = _KV_STATUS_RE.search(text)
        if source_ip:
            return (
                _build_normalized_record(
                    event_time=datetime.now(timezone.utc).replace(tzinfo=None),
                    source_ip=source_ip,
                    username=sanitize_username(m_u.group(1)) if m_u else None,
                    endpoint=sanitize_endpoint(m_e.group(1)) if m_e else None,
                    http_method=None,
                    status_code=parse_status_code(m_s.group(1)) if m_s else None,
                    bytes_sent=0,
                    user_agent=None,
                    event_type=None,
                    source_category=None,
                    raw_message=text,
                    metadata={"format": "generic"},
                ),
                None,
            )

    return None, "Unrecognized log format or missing source IP."


def parse_json_payload(raw_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse a JSON array, `{logs: [...]}` envelope, single JSON object, or NDJSON."""
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    stripped = (raw_text or "").strip()
    if not stripped:
        return [], [{"index": 0, "error": "Empty JSON payload."}]

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("logs"), list):
            items = parsed["logs"]
        elif isinstance(parsed, dict):
            items = [parsed]
        else:
            return [], [{"index": 0, "error": "JSON payload must be an object or array of log objects."}]

        for idx, item in enumerate(items):
            rec, err = parse_dict_record(item)
            if rec:
                records.append(rec)
            else:
                errors.append({"index": idx, "error": err})
        return records, errors
    except json.JSONDecodeError:
        # Fallback to NDJSON line-by-line
        return parse_syslog_text(stripped)


def parse_csv_text(raw_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse CSV log text with flexible header names."""
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    if not raw_text or not raw_text.strip():
        return [], [{"index": 0, "error": "Empty CSV file."}]

    reader = csv.DictReader(io.StringIO(raw_text.lstrip("\ufeff")))
    if not reader.fieldnames:
        return [], [{"index": 0, "error": "CSV file is missing a header row."}]

    for idx, row in enumerate(reader, start=1):
        normalized_row = {
            (k.strip().lower() if isinstance(k, str) else ""): v
            for k, v in row.items()
            if k is not None
        }
        rec, err = parse_dict_record(normalized_row)
        if rec:
            records.append(rec)
        else:
            errors.append({"index": idx, "error": err})
    return records, errors


def parse_syslog_text(raw_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse newline-delimited syslog, SSH/auth, web access, or NDJSON log files."""
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for idx, line in enumerate((raw_text or "").splitlines(), start=1):
        if not line.strip():
            continue
        rec, err = parse_log_line(line)
        if rec:
            records.append(rec)
        else:
            errors.append({"index": idx, "error": err})
    return records, errors
