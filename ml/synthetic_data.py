"""Synthetic security log generator simulating baseline traffic and realistic attack scenarios.

Run directly to regenerate sample datasets in `data/`:
    python -m ml.synthetic_data
"""

from __future__ import annotations

import csv
import json
import os
import random
from datetime import datetime, timedelta, timezone
from typing import Any


NORMAL_IPS = [
    "10.0.1.14", "10.0.1.22", "10.0.1.35", "10.0.1.48",
    "10.0.2.11", "10.0.2.19", "10.0.2.27", "10.0.2.44",
    "192.168.10.15", "192.168.10.28", "192.168.10.63", "192.168.10.71",
]
NORMAL_USERS = ["alice", "bob", "charlie", "diana", "elena", "farah", "george", "hannah"]
NORMAL_ENDPOINTS = [
    "/dashboard", "/api/health", "/api/projects", "/api/tickets",
    "/profile", "/reports/daily", "/api/metrics", "/static/app.js",
    "/api/notifications", "/search?q=status",
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Safari/17.6",
    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
]


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_synthetic_logs(
    normal_count: int = 90,
    include_attacks: bool = True,
    base_time: datetime | None = None,
    seed: int = 2026,
) -> list[dict[str, Any]]:
    """Generate a realistic timeline of normal + attack security logs."""
    rng = random.Random(seed)
    now = (base_time or datetime.now(timezone.utc)).replace(tzinfo=None, microsecond=0)
    # Anchor normal traffic within the past 24 hours across daytime business hours
    anchor = now.replace(minute=0, second=0) - timedelta(hours=12)

    logs: list[dict[str, Any]] = []

    # 1. Baseline normal traffic
    for i in range(max(10, normal_count)):
        offset_min = rng.randint(0, 11 * 60)
        ts = anchor + timedelta(minutes=offset_min, seconds=rng.randint(0, 59))
        # Keep most baseline events during business hours 08:00-18:00 UTC
        if ts.hour < 8 or ts.hour >= 19:
            ts = ts.replace(hour=rng.randint(9, 17))
        ip = rng.choice(NORMAL_IPS)
        user = rng.choice(NORMAL_USERS)
        is_login = rng.random() < 0.22
        if is_login:
            logs.append({
                "timestamp": _iso(ts),
                "source_category": "auth",
                "event_type": "login_success",
                "source_ip": ip,
                "username": user,
                "endpoint": "/api/auth/login",
                "http_method": "POST",
                "status_code": 200,
                "bytes_sent": rng.randint(600, 1800),
                "user_agent": rng.choice(USER_AGENTS),
                "raw_message": f"Accepted password for {user} from {ip} port {rng.randint(40000, 62000)} ssh2",
            })
        else:
            ep = rng.choice(NORMAL_ENDPOINTS)
            status = 200 if rng.random() < 0.94 else 304
            logs.append({
                "timestamp": _iso(ts),
                "source_category": "web",
                "event_type": "http_request",
                "source_ip": ip,
                "username": user,
                "endpoint": ep,
                "http_method": "GET",
                "status_code": status,
                "bytes_sent": rng.randint(1200, 28000),
                "user_agent": rng.choice(USER_AGENTS),
                "raw_message": f'{ip} - {user} [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {ep} HTTP/1.1" {status} {rng.randint(1200, 28000)}',
            })

    if not include_attacks:
        logs.sort(key=lambda r: r["timestamp"])
        return logs

    # 2. Scenario A: SSH/Web Brute Force Attack followed by compromise (watchlisted IP)
    bf_start = anchor + timedelta(hours=3, minutes=5)
    bf_ip = "185.220.101.42"
    for i in range(14):
        ts = bf_start + timedelta(seconds=i * 22)
        target_user = "admin" if i < 10 else rng.choice(["root", "svc_deploy", "admin"])
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "auth",
            "event_type": "login_failed",
            "source_ip": bf_ip,
            "username": target_user,
            "endpoint": "/api/auth/login",
            "http_method": "POST",
            "status_code": 401,
            "bytes_sent": 412,
            "user_agent": "python-requests/2.31.0",
            "raw_message": f"Failed password for {target_user} from {bf_ip} port 512{i:02d} ssh2",
        })
    # Successful login right after brute force (Unauthorized Login indicator)
    logs.append({
        "timestamp": _iso(bf_start + timedelta(seconds=14 * 22 + 10)),
        "source_category": "auth",
        "event_type": "login_success",
        "source_ip": bf_ip,
        "username": "admin",
        "endpoint": "/api/auth/login",
        "http_method": "POST",
        "status_code": 200,
        "bytes_sent": 1950,
        "user_agent": "python-requests/2.31.0",
        "raw_message": f"Accepted password for admin from {bf_ip} port 51310 ssh2",
    })

    # 3. Scenario B: Off-hours Data Exfiltration & SQLi probing
    exfil_start = (anchor + timedelta(hours=6)).replace(hour=2, minute=10)
    exfil_ip = "198.51.100.77"
    exfil_endpoints = [
        ("/api/users/all", 200, 4_200_000, "sensitive_data_access"),
        ("/api/customers/export?format=csv", 200, 8_950_000, "data_export"),
        ("/admin/dump?table=payroll", 200, 6_400_000, "data_export"),
        ("/api/reports?id=1 UNION SELECT password_hash FROM users--", 500, 920, "suspicious_query"),
    ]
    for idx, (ep, code, bsent, evt) in enumerate(exfil_endpoints):
        ts = exfil_start + timedelta(minutes=idx * 2)
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "database",
            "event_type": evt,
            "source_ip": exfil_ip,
            "username": "svc_backup",
            "endpoint": ep,
            "http_method": "GET",
            "status_code": code,
            "bytes_sent": bsent,
            "user_agent": "curl/8.5.0",
            "raw_message": f"Database/API access {ep} by svc_backup from {exfil_ip} status={code} bytes={bsent}",
        })

    # 4. Scenario C: Vulnerability Scanner & Directory Enumeration (Suspicious IP)
    scan_start = anchor + timedelta(hours=8, minutes=30)
    scan_ip = "203.0.113.195"
    probe_paths = [
        "/.env", "/wp-admin", "/admin/config", "/etc/passwd", "/backup.sql",
        "/api/keys", "/actuator/env", "/server-status", "/.git/config",
        "/api/internal/debug", "/phpmyadmin", "/db/export.php",
    ]
    for idx, ep in enumerate(probe_paths):
        ts = scan_start + timedelta(seconds=idx * 4)
        code = 403 if idx % 3 == 0 else 404
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "web",
            "event_type": "unauthorized_access" if code == 403 else "client_error",
            "source_ip": scan_ip,
            "username": None,
            "endpoint": ep,
            "http_method": "GET",
            "status_code": code,
            "bytes_sent": 320,
            "user_agent": "Nikto/2.5.0",
            "raw_message": f'{scan_ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {ep} HTTP/1.1" {code} 320',
        })

    # 5. Scenario D: Repeated Failed Logins (medium tier) from internal host
    rep_start = anchor + timedelta(hours=5, minutes=45)
    for i in range(5):
        ts = rep_start + timedelta(seconds=i * 35)
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "auth",
            "event_type": "login_failed",
            "source_ip": "10.0.4.88",
            "username": "bob",
            "endpoint": "/api/auth/login",
            "http_method": "POST",
            "status_code": 401,
            "bytes_sent": 398,
            "user_agent": USER_AGENTS[0],
            "raw_message": f"Authentication failure for user bob from 10.0.4.88",
        })

    # 6. Scenario E: Unusual User Activity (multi-IP + privilege escalation off-hours)
    priv_start = (anchor + timedelta(hours=9)).replace(hour=23, minute=15)
    odd_ips = ["172.16.40.12", "192.0.2.55", "198.51.100.14"]
    for idx, ip in enumerate(odd_ips):
        ts = priv_start + timedelta(minutes=idx * 6)
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "system",
            "event_type": "privilege_escalation" if idx == 2 else "sensitive_data_access",
            "source_ip": ip,
            "username": "diana",
            "endpoint": "/admin/roles" if idx == 2 else "/api/secrets",
            "http_method": "POST" if idx == 2 else "GET",
            "status_code": 200,
            "bytes_sent": 14500,
            "user_agent": USER_AGENTS[2],
            "raw_message": (
                f"sudo: diana : command=/usr/sbin/usermod -aG wheel diana from {ip}"
                if idx == 2
                else f"Off-hours sensitive read /api/secrets by diana from {ip}"
            ),
        })
    # Add two more off-hours events for diana
    for idx in range(2):
        ts = priv_start + timedelta(minutes=22 + idx * 4)
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "web",
            "event_type": "http_request",
            "source_ip": odd_ips[0],
            "username": "diana",
            "endpoint": "/api/audit-logs",
            "http_method": "GET",
            "status_code": 200,
            "bytes_sent": 32000,
            "user_agent": USER_AGENTS[2],
            "raw_message": f"Off-hours audit read by diana from {odd_ips[0]}",
        })

    # 7. Scenario F: Invalid user unauthorized login probes
    inv_start = anchor + timedelta(hours=7, minutes=10)
    for idx, fake_user in enumerate(["oracle", "postgres", "guest"]):
        ts = inv_start + timedelta(seconds=idx * 18)
        logs.append({
            "timestamp": _iso(ts),
            "source_category": "auth",
            "event_type": "invalid_user",
            "source_ip": "192.0.2.104",
            "username": fake_user,
            "endpoint": "/ssh",
            "http_method": None,
            "status_code": 401,
            "bytes_sent": 0,
            "user_agent": None,
            "raw_message": f"Invalid user {fake_user} from 192.0.2.104 port 4410{idx}",
        })

    logs.sort(key=lambda r: r["timestamp"])
    return logs


def write_sample_files(output_dir: str = "data") -> dict[str, str]:
    """Write sample_logs.json, sample_logs.csv, and sample_syslog.log to disk."""
    os.makedirs(output_dir, exist_ok=True)
    # Use a deterministic recent UTC reference date for reproducible artifacts
    ref_time = datetime(2026, 12, 28, 12, 0, 0)
    logs = generate_synthetic_logs(normal_count=85, include_attacks=True, base_time=ref_time, seed=2026)

    json_path = os.path.join(output_dir, "sample_logs.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(logs, fh, indent=2)

    csv_path = os.path.join(output_dir, "sample_logs.csv")
    fieldnames = [
        "timestamp", "source_category", "event_type", "source_ip", "username",
        "endpoint", "http_method", "status_code", "bytes_sent", "user_agent", "raw_message",
    ]
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in logs:
            writer.writerow({k: row.get(k, "") for k in fieldnames})

    syslog_path = os.path.join(output_dir, "sample_syslog.log")
    with open(syslog_path, "w", encoding="utf-8") as fh:
        for row in logs[:40] + [r for r in logs if r["source_category"] in {"auth", "system"}][:35]:
            dt = datetime.strptime(row["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
            proc = "sshd[2142]" if row["source_category"] == "auth" else ("sudo[918]" if row["event_type"] == "privilege_escalation" else "nginx[1024]")
            fh.write(f'{dt.strftime("%b %d %H:%M:%S")} prod-soc-01 {proc}: {row["raw_message"]}\n')

    return {"json": json_path, "csv": csv_path, "syslog": syslog_path}


if __name__ == "__main__":
    paths = write_sample_files("data")
    print(json.dumps(paths, indent=2))
