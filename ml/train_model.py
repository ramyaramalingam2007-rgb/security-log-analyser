"""CLI script to train and save the Isolation Forest anomaly detection model.

Usage:
    python -m ml.train_model --samples 400
"""

from __future__ import annotations

import argparse
import json

from app.services.feature_extractor import extract_ip_window_features
from app.services.log_parser import parse_dict_record
from ml.anomaly_detector import AnomalyDetector
from ml.synthetic_data import generate_synthetic_logs


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SentinelAI SOC Isolation Forest model.")
    parser.add_argument("--samples", type=int, default=260, help="Number of synthetic logs to generate for training.")
    parser.add_argument("--output", type=str, default="ml/models/isolation_forest.joblib", help="Output joblib path.")
    parser.add_argument("--contamination", type=float, default=0.08, help="Expected anomaly ratio.")
    args = parser.parse_args()

    raw_logs = generate_synthetic_logs(normal_count=args.samples, include_attacks=True, seed=42)
    normalized = []
    for item in raw_logs:
        rec, _ = parse_dict_record(item)
        if rec:
            normalized.append(rec)

    windows = extract_ip_window_features(normalized, window_minutes=15)
    detector = AnomalyDetector(model_path=args.output, contamination=args.contamination)
    result = detector.fit(windows, save=True)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
