"""Hybrid Rule + ML Threat Detection Orchestrator."""

from __future__ import annotations

from typing import Any

from app.services.feature_extractor import extract_ip_window_features
from app.services.threat_rules import (
    SEVERITY_RANK,
    ThreatDetectionConfig,
    _make_threat,
    evaluate_rules,
)
from ml.anomaly_detector import AnomalyDetector


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def run_hybrid_detection(
    logs: list[dict[str, Any]],
    *,
    config: ThreatDetectionConfig,
    detector: AnomalyDetector,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Extract features, run deterministic rules + ML anomaly scoring, and fuse results."""
    feature_windows = extract_ip_window_features(
        logs,
        window_minutes=window_minutes,
        business_start=config.business_hours_start,
        business_end=config.business_hours_end,
    )

    scored_windows = detector.score_windows(feature_windows)
    rule_threats = evaluate_rules(scored_windows, logs, config=config)

    # Index rule threats by (source_ip, window_start_minute) so ML can boost/annotate them
    threats_by_window: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for th in rule_threats:
        key = (th["source_ip"], th["first_seen"].strftime("%Y-%m-%dT%H"))
        threats_by_window.setdefault(key, []).append(th)

    fused_threats = list(rule_threats)
    ml_only_count = 0
    hybrid_boost_count = 0

    for fw in scored_windows:
        if not fw.get("is_anomaly"):
            continue
        score = float(fw.get("ml_anomaly_score") or 0.0)
        drivers = fw.get("anomaly_drivers") or []
        ip = fw["source_ip"]
        win_key = (ip, fw["first_seen"].strftime("%Y-%m-%dT%H"))
        existing = threats_by_window.get(win_key, [])

        if existing:
            # Fuse ML anomaly signal into highest-severity rule threat in this window
            hybrid_boost_count += 1
            for th in existing:
                th["detection_source"] = "hybrid"
                th["confidence"] = round(min(99.5, max(float(th["confidence"]), score * 100.0) + 4.0), 2)
                evidence = dict(th.get("evidence_json") or {})
                evidence["ml_anomaly_score"] = score
                evidence["ml_backend"] = fw.get("ml_backend")
                evidence["ml_drivers"] = drivers
                th["evidence_json"] = evidence
                if score >= 0.85:
                    th["severity"] = _max_severity(th["severity"], "High")
        else:
            # Standalone ML-discovered anomaly
            ml_only_count += 1
            severity = "Critical" if score >= 0.9 else ("High" if score >= 0.78 else "Medium")
            driver_summary = ", ".join(
                f"{d['feature']}={d['value']} (z={d['z_score']})" for d in drivers
            ) or "unusual multi-feature traffic pattern"
            fused_threats.append(
                _make_threat(
                    threat_type="Unusual User Activity",
                    severity=severity,
                    confidence=round(min(96.0, 55.0 + score * 40.0), 2),
                    mitre_tactic="Discovery",
                    mitre_technique="T1087",
                    source_ip=ip,
                    username=fw.get("username"),
                    window_start=fw["window_start"],
                    first_seen=fw["first_seen"],
                    last_seen=fw["last_seen"],
                    event_count=fw["total_events"],
                    title=f"ML anomaly detected for {ip} (score {score:.2f})",
                    explanation=(
                        f"Anomaly detector ({fw.get('ml_backend')}) flagged behavioral window for {ip} "
                        f"with anomaly score {score:.2f}. Primary drivers: {driver_summary}."
                    ),
                    evidence={
                        "ml_anomaly_score": score,
                        "ml_backend": fw.get("ml_backend"),
                        "ml_drivers": drivers,
                        "total_events": fw["total_events"],
                        "failed_logins": fw["failed_logins"],
                        "sensitive_hits": fw["sensitive_hits"],
                        "bytes_sent_total": fw["bytes_sent_total"],
                    },
                    recommended_action="Investigate anomalous host behavior and inspect associated raw logs.",
                    log_ids=fw.get("log_ids", []),
                    detection_source="ml",
                )
            )

    # Sort threats by severity descending, then confidence descending
    fused_threats.sort(
        key=lambda t: (SEVERITY_RANK.get(t["severity"], 0), float(t["confidence"])),
        reverse=True,
    )

    return {
        "feature_windows": scored_windows,
        "threats": fused_threats,
        "stats": {
            "logs_analyzed": len(logs),
            "windows_evaluated": len(scored_windows),
            "anomalous_windows": sum(1 for fw in scored_windows if fw.get("is_anomaly")),
            "rule_threats": len(rule_threats),
            "ml_only_threats": ml_only_count,
            "hybrid_boosted_windows": hybrid_boost_count,
            "total_threats": len(fused_threats),
            "ml_backend": detector.backend,
        },
    }
