"""JSON stdin/stdout bridge exposing SentinelAI SOC's Python engines to server.js."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from typing import Any

# Ensure project root is importable when executed directly
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.services.log_parser import (
    parse_csv_text,
    parse_json_payload,
    parse_syslog_text,
)
from app.services.report_exporter import export_records_as_csv
from app.services.sanitizer import parse_timestamp
from app.services.threat_engine import run_hybrid_detection
from app.services.threat_rules import ThreatDetectionConfig
from ml.anomaly_detector import AnomalyDetector
from ml.synthetic_data import generate_synthetic_logs


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat() + ("Z" if obj.tzinfo is None else "")
    return str(obj)


def _hydrate_log_dates(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hydrated: list[dict[str, Any]] = []
    for item in logs:
        copy = dict(item)
        dt = parse_timestamp(copy.get("event_time") or copy.get("timestamp"), default_now=True)
        copy["event_time"] = dt
        hydrated.append(copy)
    return hydrated


def main() -> None:
    raw = sys.stdin.read()
    req = json.loads(raw) if raw.strip() else {}
    action = req.get("action", "")

    if action == "parse":
        fmt = (req.get("format") or "json").lower()
        text = str(req.get("text") or "")
        if fmt == "csv":
            recs, errs = parse_csv_text(text)
        elif fmt == "syslog":
            recs, errs = parse_syslog_text(text)
        else:
            recs, errs = parse_json_payload(text)
        out = {"records": recs, "errors": errs}

    elif action == "analyze":
        logs = _hydrate_log_dates(req.get("logs") or [])
        cfg_in = req.get("config") or {}
        config = ThreatDetectionConfig(
            failed_login_threshold=int(cfg_in.get("failed_login_threshold", 4)),
            brute_force_threshold=int(cfg_in.get("brute_force_threshold", 8)),
            request_rate_threshold=float(cfg_in.get("request_rate_threshold", 60.0)),
            suspicious_ips=set(
                cfg_in.get("suspicious_ips")
                or ["185.220.101.42", "198.51.100.77", "203.0.113.195"]
            ),
            business_hours_start=int(cfg_in.get("business_hours_start", 7)),
            business_hours_end=int(cfg_in.get("business_hours_end", 20)),
        )
        detector = AnomalyDetector(
            model_path="ml/models/isolation_forest.joblib",
            threshold=float(cfg_in.get("ml_threshold", 0.58)),
        )
        result = run_hybrid_detection(
            logs,
            config=config,
            detector=detector,
            window_minutes=int(cfg_in.get("window_minutes", 15)),
        )
        # Drop nested raw logs from feature windows to keep response compact
        slim_windows = []
        for fw in result["feature_windows"]:
            copy = {k: v for k, v in fw.items() if k != "logs"}
            slim_windows.append(copy)
        out = {
            "feature_windows": slim_windows,
            "threats": result["threats"],
            "stats": result["stats"],
            "model_status": detector.status(),
        }

    elif action == "generate":
        normal_count = max(20, min(300, int(req.get("normal_count", 80))))
        raw_logs = generate_synthetic_logs(normal_count=normal_count, include_attacks=True)
        recs, errs = parse_json_payload(json.dumps(raw_logs))
        out = {"records": recs, "errors": errs, "generated": len(raw_logs)}

    elif action == "export_csv":
        out = {
            "csv": export_records_as_csv(
                req.get("records") or [],
                req.get("columns") or [],
            )
        }

    else:
        raise ValueError(f"Unknown bridge action: {action}")

    sys.stdout.write(json.dumps(out, default=_json_default))


if __name__ == "__main__":
    main()
