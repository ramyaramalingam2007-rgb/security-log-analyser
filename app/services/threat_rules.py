"""Rule-based Threat Detection Engine with MITRE ATT&CK tags and confidence scoring."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.services.feature_extractor import extract_user_activity_profiles

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


@dataclass
class ThreatDetectionConfig:
    failed_login_threshold: int = 4
    brute_force_threshold: int = 8
    request_rate_threshold: float = 60.0
    data_exfil_bytes_threshold: int = 5_000_000  # 5 MB in a single window
    sensitive_hits_threshold: int = 3
    error_spike_threshold: int = 10
    suspicious_ips: set[str] = field(default_factory=set)
    business_hours_start: int = 7
    business_hours_end: int = 20


def build_threat_key(threat_type: str, source_ip: str, window_start: datetime, username: str | None = None) -> str:
    """Stable key to keep re-running detection idempotent."""
    raw = f"{threat_type}|{source_ip}|{username or ''}|{window_start.strftime('%Y-%m-%dT%H:%M')}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _make_threat(
    *,
    threat_type: str,
    severity: str,
    confidence: float,
    mitre_tactic: str,
    mitre_technique: str,
    source_ip: str,
    username: str | None,
    window_start: datetime,
    first_seen: datetime,
    last_seen: datetime,
    event_count: int,
    title: str,
    explanation: str,
    evidence: dict[str, Any],
    recommended_action: str,
    log_ids: list[int],
    detection_source: str = "rule",
) -> dict[str, Any]:
    return {
        "threat_key": build_threat_key(threat_type, source_ip, window_start, username),
        "threat_type": threat_type,
        "detection_source": detection_source,
        "severity": severity,
        "confidence": round(min(99.9, max(5.0, confidence)), 2),
        "mitre_tactic": mitre_tactic,
        "mitre_technique": mitre_technique,
        "source_ip": source_ip,
        "username": username,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "event_count": max(1, int(event_count)),
        "title": title[:200],
        "explanation": explanation,
        "evidence_json": evidence,
        "recommended_action": recommended_action[:255],
        "log_ids": sorted(set(log_ids)),
    }


def evaluate_rules(
    feature_windows: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    config: ThreatDetectionConfig | None = None,
) -> list[dict[str, Any]]:
    """Run deterministic security rules over extracted feature windows and raw logs."""
    cfg = config or ThreatDetectionConfig()
    threats: list[dict[str, Any]] = []

    for fw in feature_windows:
        ip = fw["source_ip"]
        user = fw.get("username")
        win_start = fw["window_start"]
        first_seen = fw["first_seen"]
        last_seen = fw["last_seen"]
        log_ids = fw.get("log_ids", [])

        failed = fw["failed_logins"]
        success = fw["successful_logins"]
        unauth = fw["unauthorized_hits"]
        total = fw["total_events"]
        rate = fw["request_rate_per_min"]
        bytes_total = fw["bytes_sent_total"]
        sensitive_hits = fw["sensitive_hits"]
        data_events = fw["data_events"]
        priv_events = fw["privilege_events"]
        off_ratio = fw["off_hours_ratio"]
        err_4xx = fw["error_4xx_count"]
        err_5xx = fw["error_5xx_count"]

        # 1. Brute Force Attack (higher tier) vs Repeated Failed Login Attempts
        if failed >= cfg.brute_force_threshold:
            confidence = min(98.5, 78.0 + (failed - cfg.brute_force_threshold) * 1.8 + (10.0 if fw["unique_users"] >= 3 else 0.0))
            severity = "Critical" if (success > 0 or failed >= cfg.brute_force_threshold * 2) else "High"
            attack_detail = "password spraying" if fw["unique_users"] >= 3 else "credential brute forcing"
            threats.append(
                _make_threat(
                    threat_type="Brute Force Attack",
                    severity=severity,
                    confidence=confidence,
                    mitre_tactic="Credential Access",
                    mitre_technique="T1110.001" if fw["unique_users"] < 3 else "T1110.003",
                    source_ip=ip,
                    username=user if fw["unique_users"] == 1 else f"multiple({fw['unique_users']})",
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=failed,
                    title=f"Brute force attack from {ip} ({failed} failures)",
                    explanation=(
                        f"Detected {attack_detail} originating from {ip} with {failed} failed login "
                        f"attempts across {fw['unique_users']} account(s) within one analysis window"
                        + (f", followed by {success} successful login(s) (possible compromise)." if success > 0 else ".")
                    ),
                    evidence={
                        "failed_logins": failed,
                        "successful_logins": success,
                        "targeted_users": fw["users"][:10],
                        "window_rate_per_min": fw["window_rate_per_min"],
                    },
                    recommended_action="Block source IP, force password reset on targeted accounts, and enforce MFA.",
                    log_ids=log_ids,
                )
            )
        elif failed >= cfg.failed_login_threshold:
            confidence = min(90.0, 62.0 + (failed - cfg.failed_login_threshold) * 4.5)
            threats.append(
                _make_threat(
                    threat_type="Repeated Failed Login Attempts",
                    severity="Medium",
                    confidence=confidence,
                    mitre_tactic="Credential Access",
                    mitre_technique="T1110",
                    source_ip=ip,
                    username=user,
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=failed,
                    title=f"Repeated failed logins from {ip} ({failed} attempts)",
                    explanation=(
                        f"IP {ip} recorded {failed} failed authentication attempts in the window "
                        f"(threshold: {cfg.failed_login_threshold})."
                    ),
                    evidence={
                        "failed_logins": failed,
                        "targeted_users": fw["users"][:10],
                    },
                    recommended_action="Monitor source IP, apply rate limiting, and verify user activity.",
                    log_ids=log_ids,
                )
            )

        # 2. Unauthorized Login (explicit unauthorized event or login success right after failures)
        explicit_unauth_login = sum(
            1 for item in fw.get("logs", [])
            if (item.get("event_type") or "").lower() in {"unauthorized_login", "invalid_user"}
        )
        if explicit_unauth_login >= 2 or (failed >= 3 and success >= 1):
            severity = "Critical" if (failed >= 3 and success >= 1) else "High"
            confidence = 92.0 if (failed >= 3 and success >= 1) else min(88.0, 68.0 + explicit_unauth_login * 3.0)
            detail = (
                f"Account login succeeded after {failed} failed attempts from {ip}, indicating a likely compromised credential."
                if (failed >= 3 and success >= 1)
                else f"Detected {explicit_unauth_login} unauthorized/invalid-user login attempts from {ip}."
            )
            threats.append(
                _make_threat(
                    threat_type="Unauthorized Login",
                    severity=severity,
                    confidence=confidence,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1078",
                    source_ip=ip,
                    username=user,
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=explicit_unauth_login + (success if failed >= 3 else 0),
                    title=f"Unauthorized login activity from {ip}",
                    explanation=detail,
                    evidence={
                        "failed_logins": failed,
                        "successful_logins": success,
                        "unauthorized_login_events": explicit_unauth_login,
                        "targeted_users": fw["users"][:10],
                    },
                    recommended_action="Revoke active sessions, rotate credentials, and investigate IAM logs.",
                    log_ids=log_ids,
                )
            )

        # 3. Suspicious IP Address (watchlist match OR extreme scanning / error burst)
        is_watchlisted = ip in cfg.suspicious_ips
        is_scanner = (
            (rate >= cfg.request_rate_threshold and fw["unique_endpoints"] >= 8)
            or (err_4xx >= cfg.error_spike_threshold)
        )
        if is_watchlisted or is_scanner:
            severity = "High" if is_watchlisted else "Medium"
            if is_watchlisted and (failed >= 3 or sensitive_hits >= 2 or data_events >= 1):
                severity = "Critical"
            confidence = 91.0 if is_watchlisted else min(85.0, 60.0 + err_4xx * 1.2)
            reasons = []
            if is_watchlisted:
                reasons.append("matched configured suspicious IP threat-intel watchlist")
            if err_4xx >= cfg.error_spike_threshold:
                reasons.append(f"generated {err_4xx} HTTP 4xx errors (enumeration/scanning indicator)")
            if rate >= cfg.request_rate_threshold and fw["unique_endpoints"] >= 8:
                reasons.append(f"reached {rate:.1f} req/min across {fw['unique_endpoints']} unique endpoints")
            threats.append(
                _make_threat(
                    threat_type="Suspicious IP Address",
                    severity=severity,
                    confidence=confidence,
                    mitre_tactic="Reconnaissance",
                    mitre_technique="T1595",
                    source_ip=ip,
                    username=user,
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=total,
                    title=f"Suspicious IP {ip} flagged",
                    explanation=f"IP {ip} " + " and ".join(reasons) + ".",
                    evidence={
                        "watchlisted": is_watchlisted,
                        "total_events": total,
                        "unique_endpoints": fw["unique_endpoints"],
                        "error_4xx_count": err_4xx,
                        "error_5xx_count": err_5xx,
                        "request_rate_per_min": rate,
                    },
                    recommended_action="Block IP in policy console if unverified and review correlated web logs.",
                    log_ids=log_ids,
                )
            )

        # 4. Possible Data Access / Exfiltration Attack
        has_sql_injection = any(
            any(sig in (item.get("raw_message") or "").lower() or sig in (item.get("endpoint") or "").lower()
                for sig in ("union select", "or 1=1", "information_schema", "../..", "/etc/passwd", "drop table", "xp_cmdshell"))
            for item in fw.get("logs", [])
        )
        if (
            data_events >= 1
            or bytes_total >= cfg.data_exfil_bytes_threshold
            or sensitive_hits >= cfg.sensitive_hits_threshold
            or has_sql_injection
        ):
            score_factors = []
            if data_events >= 1:
                score_factors.append(f"{data_events} explicit data export/dump event(s)")
            if bytes_total >= cfg.data_exfil_bytes_threshold:
                score_factors.append(f"{bytes_total / (1024 * 1024):.2f} MB outbound payload")
            if sensitive_hits >= cfg.sensitive_hits_threshold:
                score_factors.append(f"{sensitive_hits} sensitive endpoint hit(s)")
            if has_sql_injection:
                score_factors.append("SQLi/path-traversal signatures in request payload")

            is_critical = (
                bytes_total >= cfg.data_exfil_bytes_threshold * 2
                or (data_events >= 1 and off_ratio >= 0.5)
                or has_sql_injection
            )
            severity = "Critical" if is_critical else "High"
            confidence = min(97.5, 72.0 + len(score_factors) * 7.5 + (6.0 if off_ratio >= 0.5 else 0.0))
            threats.append(
                _make_threat(
                    threat_type="Possible Data Access Attack",
                    severity=severity,
                    confidence=confidence,
                    mitre_tactic="Exfiltration" if bytes_total >= cfg.data_exfil_bytes_threshold or data_events >= 1 else "Collection",
                    mitre_technique="T1041" if bytes_total >= cfg.data_exfil_bytes_threshold else ("T1190" if has_sql_injection else "T1213"),
                    source_ip=ip,
                    username=user,
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=max(data_events, sensitive_hits, 1),
                    title=f"Possible data access attack from {ip}",
                    explanation=f"Detected potential data exfiltration or unauthorized collection from {ip}: " + "; ".join(score_factors) + ".",
                    evidence={
                        "data_events": data_events,
                        "sensitive_hits": sensitive_hits,
                        "sensitive_endpoints": fw["sensitive_endpoints"][:10],
                        "bytes_sent_mb": round(bytes_total / (1024 * 1024), 2),
                        "off_hours_ratio": off_ratio,
                        "sqli_or_traversal_detected": has_sql_injection,
                    },
                    recommended_action="Isolate endpoint/account, audit database export logs, and block offending IP.",
                    log_ids=log_ids,
                )
            )

        # 5. Privilege Escalation indicator folded under Unusual User Activity if present
        if priv_events >= 1:
            threats.append(
                _make_threat(
                    threat_type="Unusual User Activity",
                    severity="High" if off_ratio >= 0.5 or unauth > 0 else "Medium",
                    confidence=min(92.0, 74.0 + priv_events * 4.0),
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1548",
                    source_ip=ip,
                    username=user,
                    window_start=win_start,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=priv_events,
                    title=f"Privileged activity anomaly for {user or ip}",
                    explanation=(
                        f"Detected {priv_events} privilege escalation/sudo event(s) from {ip}"
                        + (f" under account '{user}'." if user else ".")
                    ),
                    evidence={
                        "privilege_events": priv_events,
                        "off_hours_ratio": off_ratio,
                        "unauthorized_hits": unauth,
                    },
                    recommended_action="Verify change-management approval and review sudo/IAM elevation records.",
                    log_ids=log_ids,
                )
            )

    # 6. Cross-IP Unusual User Activity (off-hours bulk access or multi-IP impossible-style shift)
    profiles = extract_user_activity_profiles(logs, cfg.business_hours_start, cfg.business_hours_end)
    for username, profile in profiles.items():
        unique_ips = profile["unique_ips"]
        off_hours = profile["off_hours_events"]
        sensitive = profile["sensitive_hits"]
        if len(unique_ips) >= 3 or (off_hours >= 4 and sensitive >= 2):
            primary_ip = unique_ips[0] if unique_ips else "0.0.0.0"
            first_seen = profile["first_seen"] or datetime.utcnow()
            last_seen = profile["last_seen"] or first_seen
            win_bucket = first_seen.replace(minute=0, second=0, microsecond=0)
            reasons = []
            if len(unique_ips) >= 3:
                reasons.append(f"accessed system from {len(unique_ips)} distinct IP addresses")
            if off_hours >= 4 and sensitive >= 2:
                reasons.append(f"performed {off_hours} off-hours actions including {sensitive} sensitive endpoint hits")
            threats.append(
                _make_threat(
                    threat_type="Unusual User Activity",
                    severity="High" if len(unique_ips) >= 3 and sensitive >= 1 else "Medium",
                    confidence=min(91.0, 65.0 + len(unique_ips) * 6.0 + off_hours * 1.5),
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1078.002",
                    source_ip=primary_ip,
                    username=username,
                    window_start=win_bucket,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    event_count=profile["total_events"],
                    title=f"Unusual activity detected for user '{username}'",
                    explanation=f"Account '{username}' " + " and ".join(reasons) + ".",
                    evidence={
                        "username": username,
                        "unique_ips": unique_ips[:10],
                        "off_hours_events": off_hours,
                        "sensitive_hits": sensitive,
                        "bytes_sent_mb": round(profile["bytes_sent_total"] / (1024 * 1024), 2),
                    },
                    recommended_action="Confirm activity with account owner and consider temporary MFA step-up.",
                    log_ids=profile["log_ids"],
                )
            )

    return threats
