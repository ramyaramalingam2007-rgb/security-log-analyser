"""Parameterized MySQL data access layer for SentinelAI SOC."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db import fetch_all, fetch_one, get_db_connection


def _to_json_str(value: Any) -> str:
    return json.dumps(value if value is not None else {}, default=str)


def _decode_json_field(row: dict[str, Any] | None, field_name: str) -> None:
    if not row:
        return
    val = row.get(field_name)
    if isinstance(val, (str, bytes)):
        try:
            row[field_name] = json.loads(val)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Users & Audit
# ---------------------------------------------------------------------------
def get_user_by_username(username: str) -> dict[str, Any] | None:
    return fetch_one(
        "SELECT id, username, email, password_hash, role, is_active, last_login_at, created_at "
        "FROM users WHERE username = %s",
        (username,),
    )


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    return fetch_one(
        "SELECT id, username, email, role, is_active, last_login_at, created_at "
        "FROM users WHERE id = %s",
        (user_id,),
    )


def upsert_user(username: str, email: str, password_hash: str, role: str = "admin") -> int:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO users (username, email, password_hash, role, is_active)
                VALUES (%s, %s, %s, %s, 1)
                ON DUPLICATE KEY UPDATE
                    email = VALUES(email),
                    password_hash = VALUES(password_hash),
                    role = VALUES(role),
                    is_active = 1
                """,
                (username, email, password_hash, role),
            )
            conn.commit()
            user_id = cur.lastrowid
            if not user_id:
                cur.execute("SELECT id FROM users WHERE username = %s", (username,))
                row = cur.fetchone()
                user_id = int(row[0]) if row else 0
            return int(user_id)
        finally:
            cur.close()


def update_user_last_login(user_id: int) -> None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute("UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = %s", (user_id,))
            conn.commit()
        finally:
            cur.close()


def record_audit_log(
    actor_id: int | None,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO audit_logs (actor_id, action, target_type, target_id, ip_address, details_json)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (actor_id, action, target_type, target_id, ip_address, _to_json_str(details)),
            )
            conn.commit()
        finally:
            cur.close()


# ---------------------------------------------------------------------------
# Ingestion & Security Logs
# ---------------------------------------------------------------------------
def create_ingestion_batch(
    source_type: str,
    filename: str | None,
    total_records: int,
    accepted_count: int,
    rejected_count: int,
    uploaded_by: int | None,
    notes: str | None = None,
) -> int:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO ingestion_batches
                    (source_type, filename, total_records, accepted_count, rejected_count, uploaded_by, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (source_type, filename, total_records, accepted_count, rejected_count, uploaded_by, notes),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            cur.close()


def insert_security_logs(records: list[dict[str, Any]], batch_id: int | None = None) -> tuple[int, int]:
    """Insert normalized logs with SHA-256 deduplication. Returns (inserted, duplicates)."""
    if not records:
        return 0, 0
    sql = """
        INSERT IGNORE INTO security_logs (
            batch_id, event_time, source_category, event_type, source_ip,
            username, endpoint, http_method, status_code, bytes_sent,
            user_agent, raw_message, log_hash, is_analyzed, metadata_json
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s,
            %s, %s, %s, 0, %s
        )
    """
    params = [
        (
            batch_id,
            r["event_time"],
            r["source_category"],
            r["event_type"],
            r["source_ip"],
            r.get("username"),
            r.get("endpoint"),
            r.get("http_method"),
            r.get("status_code"),
            int(r.get("bytes_sent") or 0),
            r.get("user_agent"),
            r["raw_message"],
            r["log_hash"],
            _to_json_str(r.get("metadata_json")),
        )
        for r in records
    ]
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.executemany(sql, params)
            inserted = max(0, cur.rowcount)
            conn.commit()
            return inserted, max(0, len(records) - inserted)
        finally:
            cur.close()


def list_security_logs(filters: dict[str, Any], limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []

    if filters.get("ip"):
        clauses.append("source_ip = %s")
        params.append(filters["ip"])
    if filters.get("username"):
        clauses.append("username = %s")
        params.append(filters["username"])
    if filters.get("event_type"):
        clauses.append("event_type = %s")
        params.append(filters["event_type"])
    if filters.get("source_category"):
        clauses.append("source_category = %s")
        params.append(filters["source_category"])
    if filters.get("status_code"):
        clauses.append("status_code = %s")
        params.append(int(filters["status_code"]))
    if filters.get("start_date"):
        clauses.append("event_time >= %s")
        params.append(filters["start_date"])
    if filters.get("end_date"):
        clauses.append("event_time <= %s")
        params.append(filters["end_date"])
    if filters.get("q"):
        like_term = f"%{filters['q']}%"
        clauses.append("(raw_message LIKE %s OR endpoint LIKE %s OR source_ip LIKE %s OR COALESCE(username, '') LIKE %s)")
        params.extend([like_term, like_term, like_term, like_term])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    count_row = fetch_one(f"SELECT COUNT(*) AS total FROM security_logs {where_sql}", tuple(params))
    total = int(count_row["total"]) if count_row else 0

    rows = fetch_all(
        f"""
        SELECT id, batch_id, event_time, source_category, event_type, source_ip,
               username, endpoint, http_method, status_code, bytes_sent,
               user_agent, raw_message, is_analyzed, metadata_json, ingested_at
        FROM security_logs
        {where_sql}
        ORDER BY event_time DESC, id DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params + [limit, offset]),
    )
    for row in rows:
        _decode_json_field(row, "metadata_json")
    return rows, total


def get_security_log_by_id(log_id: int) -> dict[str, Any] | None:
    row = fetch_one(
        """
        SELECT id, batch_id, event_time, source_category, event_type, source_ip,
               username, endpoint, http_method, status_code, bytes_sent,
               user_agent, raw_message, log_hash, is_analyzed, metadata_json, ingested_at
        FROM security_logs WHERE id = %s
        """,
        (log_id,),
    )
    _decode_json_field(row, "metadata_json")
    return row


def get_logs_for_analysis(batch_id: int | None = None, limit: int = 5000) -> list[dict[str, Any]]:
    if batch_id is not None:
        return fetch_all(
            """
            SELECT id, event_time, source_category, event_type, source_ip,
                   username, endpoint, http_method, status_code, bytes_sent,
                   user_agent, raw_message
            FROM security_logs
            WHERE batch_id = %s
            ORDER BY event_time ASC
            LIMIT %s
            """,
            (batch_id, limit),
        )
    return fetch_all(
        """
        SELECT id, event_time, source_category, event_type, source_ip,
               username, endpoint, http_method, status_code, bytes_sent,
               user_agent, raw_message
        FROM security_logs
        ORDER BY event_time DESC
        LIMIT %s
        """,
        (limit,),
    )


def mark_logs_analyzed(log_ids: list[int]) -> None:
    if not log_ids:
        return
    placeholders = ",".join(["%s"] * len(log_ids))
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(f"UPDATE security_logs SET is_analyzed = 1 WHERE id IN ({placeholders})", tuple(log_ids))
            conn.commit()
        finally:
            cur.close()


# ---------------------------------------------------------------------------
# Feature Windows, Threats & Alerts
# ---------------------------------------------------------------------------
def save_feature_windows(windows: list[dict[str, Any]]) -> int:
    if not windows:
        return 0
    sql = """
        INSERT INTO feature_windows (
            window_start, window_end, source_ip, username, total_events,
            failed_logins, successful_logins, unique_endpoints, error_4xx_count,
            error_5xx_count, sensitive_hits, off_hours_ratio, request_rate_per_min,
            bytes_sent_total, ml_anomaly_score, is_anomaly
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
    params = [
        (
            fw["window_start"], fw["window_end"], fw["source_ip"], fw.get("username"),
            int(fw["total_events"]), int(fw["failed_logins"]), int(fw["successful_logins"]),
            int(fw["unique_endpoints"]), int(fw["error_4xx_count"]), int(fw["error_5xx_count"]),
            int(fw["sensitive_hits"]), float(fw["off_hours_ratio"]), float(fw["request_rate_per_min"]),
            int(fw["bytes_sent_total"]),
            float(fw["ml_anomaly_score"]) if fw.get("ml_anomaly_score") is not None else None,
            1 if fw.get("is_anomaly") else 0,
        )
        for fw in windows
    ]
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.executemany(sql, params)
            conn.commit()
            return len(params)
        finally:
            cur.close()


def persist_threats_and_alerts(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Upsert threats, link evidence logs, and ensure open alerts exist. Returns newly created alerts."""
    if not threats:
        return []
    created_alerts: list[dict[str, Any]] = []
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        try:
            for th in threats:
                cur.execute(
                    """
                    INSERT INTO threats (
                        threat_key, threat_type, detection_source, severity, confidence,
                        mitre_tactic, mitre_technique, source_ip, username,
                        first_seen, last_seen, event_count, title, explanation,
                        evidence_json, recommended_action
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s
                    )
                    ON DUPLICATE KEY UPDATE
                        detection_source = VALUES(detection_source),
                        severity = IF(FIELD(VALUES(severity),'Low','Medium','High','Critical') > FIELD(severity,'Low','Medium','High','Critical'), VALUES(severity), severity),
                        confidence = GREATEST(confidence, VALUES(confidence)),
                        last_seen = GREATEST(last_seen, VALUES(last_seen)),
                        event_count = GREATEST(event_count, VALUES(event_count)),
                        evidence_json = VALUES(evidence_json)
                    """,
                    (
                        th["threat_key"], th["threat_type"], th["detection_source"], th["severity"],
                        float(th["confidence"]), th.get("mitre_tactic"), th.get("mitre_technique"),
                        th["source_ip"], th.get("username"), th["first_seen"], th["last_seen"],
                        int(th["event_count"]), th["title"], th["explanation"],
                        _to_json_str(th.get("evidence_json")), th.get("recommended_action"),
                    ),
                )
                cur.execute("SELECT id FROM threats WHERE threat_key = %s", (th["threat_key"],))
                t_row = cur.fetchone()
                if not t_row:
                    continue
                threat_id = int(t_row["id"])

                # Link evidence log rows
                log_ids = th.get("log_ids") or []
                if log_ids:
                    cur.executemany(
                        "INSERT IGNORE INTO threat_logs (threat_id, log_id) VALUES (%s, %s)",
                        [(threat_id, int(lid)) for lid in log_ids[:200]],
                    )

                # Create alert once per threat
                cur.execute("SELECT id FROM alerts WHERE threat_id = %s", (threat_id,))
                existing_alert = cur.fetchone()
                if not existing_alert:
                    cur.execute(
                        """
                        INSERT INTO alerts (threat_id, severity, status, title, summary, source_ip)
                        VALUES (%s, %s, 'open', %s, %s, %s)
                        """,
                        (threat_id, th["severity"], th["title"], th["explanation"], th["source_ip"]),
                    )
                    created_alerts.append({
                        "id": int(cur.lastrowid),
                        "threat_id": threat_id,
                        "severity": th["severity"],
                        "title": th["title"],
                        "summary": th["explanation"],
                        "source_ip": th["source_ip"],
                        "threat_type": th["threat_type"],
                    })
            conn.commit()
            return created_alerts
        finally:
            cur.close()


def update_alert_notification(alert_id: int, sent: bool, notification_log: dict[str, Any]) -> None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                "UPDATE alerts SET notification_sent = %s, notification_log = %s WHERE id = %s",
                (1 if sent else 0, _to_json_str(notification_log), alert_id),
            )
            conn.commit()
        finally:
            cur.close()


def list_threats(filters: dict[str, Any], limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if filters.get("severity"):
        clauses.append("severity = %s")
        params.append(filters["severity"])
    if filters.get("threat_type"):
        clauses.append("threat_type = %s")
        params.append(filters["threat_type"])
    if filters.get("detection_source"):
        clauses.append("detection_source = %s")
        params.append(filters["detection_source"])
    if filters.get("ip"):
        clauses.append("source_ip = %s")
        params.append(filters["ip"])
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    cnt = fetch_one(f"SELECT COUNT(*) AS total FROM threats {where_sql}", tuple(params))
    total = int(cnt["total"]) if cnt else 0
    rows = fetch_all(
        f"""
        SELECT id, threat_type, detection_source, severity, confidence,
               mitre_tactic, mitre_technique, source_ip, username,
               first_seen, last_seen, event_count, title, explanation,
               evidence_json, recommended_action, created_at
        FROM threats
        {where_sql}
        ORDER BY FIELD(severity,'Critical','High','Medium','Low'), last_seen DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params + [limit, offset]),
    )
    for row in rows:
        _decode_json_field(row, "evidence_json")
    return rows, total


def list_alerts(filters: dict[str, Any], limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if filters.get("status"):
        clauses.append("a.status = %s")
        params.append(filters["status"])
    if filters.get("severity"):
        clauses.append("a.severity = %s")
        params.append(filters["severity"])
    if filters.get("ip"):
        clauses.append("a.source_ip = %s")
        params.append(filters["ip"])
    if filters.get("threat_type"):
        clauses.append("t.threat_type = %s")
        params.append(filters["threat_type"])
    if filters.get("q"):
        like_term = f"%{filters['q']}%"
        clauses.append("(a.title LIKE %s OR a.summary LIKE %s OR a.source_ip LIKE %s OR t.threat_type LIKE %s)")
        params.extend([like_term, like_term, like_term, like_term])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    cnt = fetch_one(
        f"SELECT COUNT(*) AS total FROM alerts a JOIN threats t ON t.id = a.threat_id {where_sql}",
        tuple(params),
    )
    total = int(cnt["total"]) if cnt else 0
    rows = fetch_all(
        f"""
        SELECT a.id, a.threat_id, a.severity, a.status, a.title, a.summary,
               a.source_ip, a.notification_sent, a.notification_log,
               a.acknowledged_at, a.resolved_at, a.resolution_note, a.created_at,
               u1.username AS acknowledged_by_name,
               u2.username AS resolved_by_name,
               t.threat_type, t.detection_source, t.confidence,
               t.mitre_tactic, t.mitre_technique, t.username AS target_user,
               t.event_count, t.evidence_json, t.recommended_action,
               t.first_seen, t.last_seen,
               EXISTS(
                   SELECT 1 FROM blocked_ips b
                   WHERE b.ip_address = a.source_ip
                     AND b.status = 'active'
                     AND (b.expires_at IS NULL OR b.expires_at > UTC_TIMESTAMP())
               ) AS ip_is_blocked
        FROM alerts a
        JOIN threats t ON t.id = a.threat_id
        LEFT JOIN users u1 ON u1.id = a.acknowledged_by
        LEFT JOIN users u2 ON u2.id = a.resolved_by
        {where_sql}
        ORDER BY FIELD(a.status,'open','acknowledged','resolved'),
                 FIELD(a.severity,'Critical','High','Medium','Low'),
                 a.created_at DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params + [limit, offset]),
    )
    for row in rows:
        _decode_json_field(row, "evidence_json")
        _decode_json_field(row, "notification_log")
    return rows, total


def acknowledge_alert(alert_id: int, actor_id: int) -> dict[str, Any] | None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE alerts
                SET status = 'acknowledged', acknowledged_by = %s, acknowledged_at = UTC_TIMESTAMP()
                WHERE id = %s AND status = 'open'
                """,
                (actor_id, alert_id),
            )
            conn.commit()
        finally:
            cur.close()
    return fetch_one("SELECT id, status, acknowledged_at, resolved_at FROM alerts WHERE id = %s", (alert_id,))


def resolve_alert(alert_id: int, actor_id: int, note: str | None = None) -> dict[str, Any] | None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE alerts
                SET status = 'resolved',
                    acknowledged_by = COALESCE(acknowledged_by, %s),
                    acknowledged_at = COALESCE(acknowledged_at, UTC_TIMESTAMP()),
                    resolved_by = %s,
                    resolved_at = UTC_TIMESTAMP(),
                    resolution_note = %s
                WHERE id = %s
                """,
                (actor_id, actor_id, note, alert_id),
            )
            conn.commit()
        finally:
            cur.close()
    return fetch_one("SELECT id, status, acknowledged_at, resolved_at, resolution_note FROM alerts WHERE id = %s", (alert_id,))


def list_recent_critical_alerts(limit: int = 8) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT a.id, a.severity, a.status, a.title, a.source_ip, a.created_at,
               t.threat_type, t.mitre_technique, t.confidence
        FROM alerts a
        JOIN threats t ON t.id = a.threat_id
        WHERE a.status <> 'resolved'
        ORDER BY FIELD(a.severity,'Critical','High','Medium','Low'), a.created_at DESC
        LIMIT %s
        """,
        (limit,),
    )


def list_feature_windows(limit: int = 100, anomalies_only: bool = False) -> list[dict[str, Any]]:
    where = "WHERE is_anomaly = 1" if anomalies_only else ""
    return fetch_all(
        f"""
        SELECT id, window_start, window_end, source_ip, username, total_events,
               failed_logins, successful_logins, unique_endpoints, error_4xx_count,
               error_5xx_count, sensitive_hits, off_hours_ratio, request_rate_per_min,
               bytes_sent_total, ml_anomaly_score, is_anomaly, created_at
        FROM feature_windows
        {where}
        ORDER BY COALESCE(ml_anomaly_score, 0) DESC, window_start DESC
        LIMIT %s
        """,
        (limit,),
    )


# ---------------------------------------------------------------------------
# Blocked IPs (Policy State)
# ---------------------------------------------------------------------------
def list_blocked_ips(status_filter: str | None = None) -> list[dict[str, Any]]:
    if status_filter in {"active", "released"}:
        return fetch_all(
            """
            SELECT b.id, b.ip_address, b.status, b.reason, b.severity, b.threat_id,
                   b.blocked_at, b.expires_at, b.unblocked_at, b.unblock_note,
                   u1.username AS blocked_by_name, u2.username AS unblocked_by_name
            FROM blocked_ips b
            LEFT JOIN users u1 ON u1.id = b.blocked_by
            LEFT JOIN users u2 ON u2.id = b.unblocked_by
            WHERE b.status = %s
            ORDER BY b.blocked_at DESC
            """,
            (status_filter,),
        )
    return fetch_all(
        """
        SELECT b.id, b.ip_address, b.status, b.reason, b.severity, b.threat_id,
               b.blocked_at, b.expires_at, b.unblocked_at, b.unblock_note,
               u1.username AS blocked_by_name, u2.username AS unblocked_by_name
        FROM blocked_ips b
        LEFT JOIN users u1 ON u1.id = b.blocked_by
        LEFT JOIN users u2 ON u2.id = b.unblocked_by
        ORDER BY FIELD(b.status,'active','released'), b.blocked_at DESC
        """
    )


def block_ip(
    ip_address: str,
    reason: str,
    severity: str,
    actor_id: int | None,
    expires_hours: int | None = None,
    threat_id: int | None = None,
) -> dict[str, Any] | None:
    expires_at = None
    if expires_hours and expires_hours > 0:
        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=expires_hours)
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO blocked_ips (ip_address, status, reason, severity, threat_id, blocked_by, blocked_at, expires_at, unblocked_by, unblocked_at, unblock_note)
                VALUES (%s, 'active', %s, %s, %s, %s, UTC_TIMESTAMP(), %s, NULL, NULL, NULL)
                ON DUPLICATE KEY UPDATE
                    status = 'active',
                    reason = VALUES(reason),
                    severity = VALUES(severity),
                    threat_id = COALESCE(VALUES(threat_id), threat_id),
                    blocked_by = VALUES(blocked_by),
                    blocked_at = UTC_TIMESTAMP(),
                    expires_at = VALUES(expires_at),
                    unblocked_by = NULL,
                    unblocked_at = NULL,
                    unblock_note = NULL
                """,
                (ip_address, reason, severity, threat_id, actor_id, expires_at),
            )
            conn.commit()
        finally:
            cur.close()
    return fetch_one("SELECT * FROM blocked_ips WHERE ip_address = %s", (ip_address,))


def unblock_ip(ip_address: str, actor_id: int | None, note: str | None = None) -> dict[str, Any] | None:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                UPDATE blocked_ips
                SET status = 'released', unblocked_by = %s, unblocked_at = UTC_TIMESTAMP(), unblock_note = %s
                WHERE ip_address = %s
                """,
                (actor_id, note, ip_address),
            )
            conn.commit()
        finally:
            cur.close()
    return fetch_one("SELECT * FROM blocked_ips WHERE ip_address = %s", (ip_address,))


def get_ip_reputation(ip_address: str) -> dict[str, Any]:
    log_stats = fetch_one(
        """
        SELECT COUNT(*) AS total_logs,
               SUM(CASE WHEN event_type IN ('login_failed','invalid_user','unauthorized_login') THEN 1 ELSE 0 END) AS failed_logins,
               SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS error_responses,
               COALESCE(SUM(bytes_sent), 0) AS bytes_sent_total,
               MIN(event_time) AS first_seen,
               MAX(event_time) AS last_seen
        FROM security_logs
        WHERE source_ip = %s
        """,
        (ip_address,),
    ) or {}
    threat_stats = fetch_one(
        "SELECT COUNT(*) AS threat_count, MAX(severity) AS peak_severity FROM threats WHERE source_ip = %s",
        (ip_address,),
    ) or {}
    block_row = fetch_one(
        "SELECT status, reason, blocked_at, expires_at FROM blocked_ips WHERE ip_address = %s",
        (ip_address,),
    )
    return {
        "ip_address": ip_address,
        "logs": log_stats,
        "threats": threat_stats,
        "block_policy": block_row,
    }


# ---------------------------------------------------------------------------
# Dashboard KPIs, Charts & Notification Settings
# ---------------------------------------------------------------------------
def get_dashboard_summary() -> dict[str, Any]:
    kpi = fetch_one("SELECT * FROM v_soc_kpi_summary") or {
        "total_logs": 0,
        "threats_detected": 0,
        "blocked_ips": 0,
        "critical_alerts": 0,
        "open_alerts": 0,
    }
    severity_rows = fetch_all("SELECT severity, COUNT(*) AS count FROM threats GROUP BY severity")
    severity_map = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for r in severity_rows:
        severity_map[r["severity"]] = int(r["count"])
    kpi["severity_breakdown"] = severity_map
    return kpi


def get_dashboard_charts() -> dict[str, Any]:
    # Threats over time (hourly buckets)
    timeline = fetch_all(
        """
        SELECT DATE_FORMAT(first_seen, '%Y-%m-%d %H:00') AS bucket,
               SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_count,
               SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_count,
               SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium_count,
               SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low_count,
               COUNT(*) AS total
        FROM threats
        GROUP BY bucket
        ORDER BY bucket ASC
        LIMIT 48
        """
    )

    top_ips = fetch_all(
        """
        SELECT source_ip, threat_count, total_events, peak_severity, last_seen
        FROM v_top_attacker_ips
        LIMIT 8
        """
    )

    attack_types = fetch_all(
        """
        SELECT threat_type, COUNT(*) AS count
        FROM threats
        GROUP BY threat_type
        ORDER BY count DESC
        LIMIT 10
        """
    )

    sources = fetch_all(
        """
        SELECT detection_source, COUNT(*) AS count
        FROM threats
        GROUP BY detection_source
        """
    )

    return {
        "threats_over_time": timeline,
        "top_attacker_ips": top_ips,
        "attack_types": attack_types,
        "detection_sources": sources,
    }


def get_notification_settings() -> dict[str, Any]:
    row = fetch_one("SELECT * FROM notification_settings WHERE id = 1")
    if row:
        return row
    return {
        "id": 1,
        "mode": "mock",
        "min_severity": "High",
        "webhook_enabled": 0,
        "webhook_url": "",
        "email_enabled": 0,
        "email_to": "",
    }


def update_notification_settings(data: dict[str, Any], actor_id: int | None) -> dict[str, Any]:
    with get_db_connection() as conn:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO notification_settings
                    (id, mode, min_severity, webhook_enabled, webhook_url, email_enabled, email_to, updated_by)
                VALUES (1, %s, %s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    mode = VALUES(mode),
                    min_severity = VALUES(min_severity),
                    webhook_enabled = VALUES(webhook_enabled),
                    webhook_url = VALUES(webhook_url),
                    email_enabled = VALUES(email_enabled),
                    email_to = VALUES(email_to),
                    updated_by = VALUES(updated_by)
                """,
                (
                    data["mode"],
                    data["min_severity"],
                    1 if data.get("webhook_enabled") else 0,
                    data.get("webhook_url") or None,
                    1 if data.get("email_enabled") else 0,
                    data.get("email_to") or None,
                    actor_id,
                ),
            )
            conn.commit()
        finally:
            cur.close()
    return get_notification_settings()
