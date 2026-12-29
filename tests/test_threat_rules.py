"""Integration-style unit tests for feature extraction, threat rules, ML fallback, and report export."""

import json
import unittest
from datetime import datetime, timedelta

from app.services.feature_extractor import extract_ip_window_features
from app.services.log_parser import parse_dict_record
from app.services.report_exporter import export_records_as_csv, export_records_as_json
from app.services.threat_engine import run_hybrid_detection
from app.services.threat_rules import ThreatDetectionConfig, evaluate_rules
from ml.anomaly_detector import AnomalyDetector
from ml.synthetic_data import generate_synthetic_logs


class TestThreatDetection(unittest.TestCase):
    def setUp(self):
        self.base_time = datetime(2026, 12, 28, 12, 0, 0)
        self.config = ThreatDetectionConfig(
            failed_login_threshold=4,
            brute_force_threshold=8,
            request_rate_threshold=60.0,
            suspicious_ips={"185.220.101.42", "198.51.100.77", "203.0.113.195"},
        )

    def test_detects_brute_force_and_unauthorized_login(self):
        logs = []
        for i in range(10):
            rec, _ = parse_dict_record({
                "timestamp": (self.base_time + timedelta(seconds=i * 15)).isoformat() + "Z",
                "source_ip": "185.220.101.42",
                "username": "admin",
                "endpoint": "/api/auth/login",
                "status_code": 401,
                "event_type": "login_failed",
                "raw_message": "Failed password for admin from 185.220.101.42",
            })
            rec["id"] = i + 1
            logs.append(rec)
        succ, _ = parse_dict_record({
            "timestamp": (self.base_time + timedelta(seconds=160)).isoformat() + "Z",
            "source_ip": "185.220.101.42",
            "username": "admin",
            "endpoint": "/api/auth/login",
            "status_code": 200,
            "event_type": "login_success",
            "raw_message": "Accepted password for admin from 185.220.101.42",
        })
        succ["id"] = 99
        logs.append(succ)

        windows = extract_ip_window_features(logs, window_minutes=15)
        threats = evaluate_rules(windows, logs, config=self.config)
        types = {t["threat_type"] for t in threats}

        self.assertIn("Brute Force Attack", types)
        self.assertIn("Unauthorized Login", types)
        self.assertIn("Suspicious IP Address", types)
        bf = next(t for t in threats if t["threat_type"] == "Brute Force Attack")
        self.assertEqual(bf["severity"], "Critical")
        self.assertTrue(bf["mitre_technique"].startswith("T1110"))

    def test_detects_repeated_failed_login_medium_tier(self):
        logs = []
        for i in range(5):
            rec, _ = parse_dict_record({
                "timestamp": (self.base_time + timedelta(seconds=i * 20)).isoformat() + "Z",
                "source_ip": "10.0.5.20",
                "username": "bob",
                "endpoint": "/api/auth/login",
                "status_code": 401,
                "event_type": "login_failed",
                "raw_message": "Authentication failure for bob",
            })
            logs.append(rec)

        windows = extract_ip_window_features(logs, window_minutes=15)
        threats = evaluate_rules(windows, logs, config=self.config)
        self.assertTrue(any(t["threat_type"] == "Repeated Failed Login Attempts" and t["severity"] == "Medium" for t in threats))

    def test_detects_data_exfiltration_and_sqli(self):
        logs = []
        rec1, _ = parse_dict_record({
            "timestamp": "2026-12-28T02:10:00Z",
            "source_ip": "198.51.100.77",
            "username": "svc_backup",
            "endpoint": "/api/customers/export?format=csv",
            "status_code": 200,
            "bytes_sent": 12_500_000,
            "event_type": "data_export",
            "raw_message": "Bulk customer export",
        })
        rec2, _ = parse_dict_record({
            "timestamp": "2026-12-28T02:11:00Z",
            "source_ip": "198.51.100.77",
            "username": "svc_backup",
            "endpoint": "/api/reports?id=1 UNION SELECT password_hash FROM users",
            "status_code": 500,
            "bytes_sent": 900,
            "event_type": "suspicious_query",
            "raw_message": "SQL injection attempt detected",
        })
        logs.extend([rec1, rec2])

        windows = extract_ip_window_features(logs, window_minutes=15)
        threats = evaluate_rules(windows, logs, config=self.config)
        data_threats = [t for t in threats if t["threat_type"] == "Possible Data Access Attack"]
        self.assertEqual(len(data_threats), 1)
        self.assertEqual(data_threats[0]["severity"], "Critical")

    def test_hybrid_pipeline_on_synthetic_dataset_covers_all_required_threats(self):
        raw = generate_synthetic_logs(normal_count=80, include_attacks=True, base_time=self.base_time, seed=2026)
        normalized = []
        for idx, item in enumerate(raw):
            rec, err = parse_dict_record(item)
            self.assertIsNone(err)
            rec["id"] = idx + 1
            normalized.append(rec)

        detector = AnomalyDetector(model_path="ml/models/nonexistent_test.joblib", threshold=0.58)
        result = run_hybrid_detection(normalized, config=self.config, detector=detector, window_minutes=15)
        detected_types = {t["threat_type"] for t in result["threats"]}

        expected = {
            "Repeated Failed Login Attempts",
            "Unauthorized Login",
            "Suspicious IP Address",
            "Brute Force Attack",
            "Unusual User Activity",
            "Possible Data Access Attack",
        }
        self.assertTrue(expected.issubset(detected_types), f"Missing types: {expected - detected_types}")
        self.assertGreater(result["stats"]["anomalous_windows"], 0)

    def test_safe_report_exporters(self):
        sample = [{
            "id": 1,
            "title": "=HYPERLINK(\"http://evil.local\")",
            "source_ip": "192.0.2.10",
            "severity": "High",
            "created_at": datetime(2026, 12, 28, 12, 0, 0),
        }]
        csv_out = export_records_as_csv(sample, ["id", "title", "source_ip", "severity", "created_at"])
        self.assertIn("'=HYPERLINK", csv_out)

        json_out = export_records_as_json(sample, report_type="threats")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["total_records"], 1)
        self.assertEqual(parsed["report_type"], "threats")


if __name__ == "__main__":
    unittest.main()
