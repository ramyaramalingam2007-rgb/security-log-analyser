"""Hybrid ML Anomaly Detector: scikit-learn Isolation Forest with pure-Python MAD/Z-score fallback."""

from __future__ import annotations

import math
import os
from typing import Any

from app.services.feature_extractor import FEATURE_COLUMNS, feature_row_to_vector

try:
    import joblib  # type: ignore
    import numpy as np  # type: ignore
    from sklearn.ensemble import IsolationForest  # type: ignore
    from sklearn.preprocessing import StandardScaler  # type: ignore

    SKLEARN_AVAILABLE = True
except Exception:
    joblib = None
    np = None
    IsolationForest = None
    StandardScaler = None
    SKLEARN_AVAILABLE = False


class AnomalyDetector:
    """Scores behavioral feature windows in [0.0, 1.0] where higher = more anomalous."""

    def __init__(
        self,
        model_path: str = "ml/models/isolation_forest.joblib",
        contamination: float = 0.08,
        threshold: float = 0.58,
    ) -> None:
        self.model_path = model_path
        self.contamination = min(0.45, max(0.01, float(contamination)))
        self.threshold = min(0.99, max(0.1, float(threshold)))
        self.model = None
        self.scaler = None
        self.backend = "zscore_fallback"
        self.is_trained = False
        self._load_if_exists()

    def _load_if_exists(self) -> None:
        if not SKLEARN_AVAILABLE or not self.model_path or not os.path.exists(self.model_path):
            return
        try:
            bundle = joblib.load(self.model_path)
            self.model = bundle.get("model")
            self.scaler = bundle.get("scaler")
            if self.model is not None and self.scaler is not None:
                self.backend = "isolation_forest"
                self.is_trained = True
        except Exception:
            self.model = None
            self.scaler = None
            self.is_trained = False
            self.backend = "zscore_fallback"

    def fit(self, feature_windows: list[dict[str, Any]], save: bool = False) -> dict[str, Any]:
        """Train Isolation Forest on behavioral feature windows (falls back cleanly if sklearn unavailable)."""
        vectors = [feature_row_to_vector(fw) for fw in feature_windows]
        if len(vectors) < 5:
            self.backend = "zscore_fallback"
            self.is_trained = False
            return {
                "trained": False,
                "backend": self.backend,
                "samples": len(vectors),
                "reason": "Need at least 5 feature windows to train Isolation Forest.",
            }

        if not SKLEARN_AVAILABLE:
            self.backend = "zscore_fallback"
            self.is_trained = False
            return {
                "trained": False,
                "backend": self.backend,
                "samples": len(vectors),
                "reason": "scikit-learn not installed; using statistical MAD/Z-score fallback.",
            }

        X = np.array(vectors, dtype=float)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        model = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_scaled)
        self.scaler = scaler
        self.model = model
        self.backend = "isolation_forest"
        self.is_trained = True

        saved_path = None
        if save and self.model_path:
            os.makedirs(os.path.dirname(self.model_path) or ".", exist_ok=True)
            joblib.dump(
                {
                    "model": self.model,
                    "scaler": self.scaler,
                    "features": list(FEATURE_COLUMNS),
                    "contamination": self.contamination,
                },
                self.model_path,
            )
            saved_path = self.model_path

        return {
            "trained": True,
            "backend": self.backend,
            "samples": len(vectors),
            "model_path": saved_path,
        }

    def score_windows(self, feature_windows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach `ml_anomaly_score`, `is_anomaly`, `ml_backend`, and `anomaly_drivers` to each window."""
        if not feature_windows:
            return []

        vectors = [feature_row_to_vector(fw) for fw in feature_windows]

        # If sklearn is present and we have enough data but no persisted model yet, fit on the fly.
        if SKLEARN_AVAILABLE and not self.is_trained and len(vectors) >= 12:
            self.fit(feature_windows, save=False)

        if SKLEARN_AVAILABLE and self.is_trained and self.model is not None and self.scaler is not None:
            scores = self._score_isolation_forest(vectors)
            backend = "isolation_forest"
        else:
            scores = self._score_zscore_fallback(vectors)
            backend = "zscore_fallback"

        drivers_list = self._explain_drivers(vectors)
        results: list[dict[str, Any]] = []
        for fw, score, drivers in zip(feature_windows, scores, drivers_list):
            enriched = dict(fw)
            clamped = round(max(0.0, min(1.0, float(score))), 4)
            enriched["ml_anomaly_score"] = clamped
            enriched["is_anomaly"] = clamped >= self.threshold
            enriched["ml_backend"] = backend
            enriched["anomaly_drivers"] = drivers
            results.append(enriched)
        return results

    def _score_isolation_forest(self, vectors: list[list[float]]) -> list[float]:
        X = np.array(vectors, dtype=float)
        X_scaled = self.scaler.transform(X)
        # sklearn decision_function: higher = more normal, negative = anomalous
        raw = self.model.decision_function(X_scaled)
        # Smooth logistic map centered around 0 -> anomaly probability in [0, 1]
        scores: list[float] = []
        for val in raw:
            prob = 1.0 / (1.0 + math.exp(float(val) * 10.0))
            scores.append(prob)
        return scores

    @staticmethod
    def _score_zscore_fallback(vectors: list[list[float]]) -> list[float]:
        """Pure-Python robust Z-score/MAD anomaly scorer for sklearn-free environments."""
        n = len(vectors)
        dims = len(FEATURE_COLUMNS)
        if n == 0:
            return []

        medians: list[float] = []
        scales: list[float] = []
        for j in range(dims):
            col = sorted(row[j] for row in vectors)
            med = col[n // 2] if n % 2 == 1 else (col[n // 2 - 1] + col[n // 2]) / 2.0
            abs_devs = sorted(abs(v - med) for v in col)
            mad = abs_devs[n // 2] if n % 2 == 1 else (abs_devs[n // 2 - 1] + abs_devs[n // 2]) / 2.0
            mean = sum(col) / n
            var = sum((v - mean) ** 2 for v in col) / max(1, n)
            std = math.sqrt(var)
            scale = max(mad * 1.4826, std, 1e-6)
            medians.append(med)
            scales.append(scale)

        scores: list[float] = []
        for row in vectors:
            # Compute top-k positive standardized deviations so single strong spike stands out
            z_vals = [max(0.0, (row[j] - medians[j]) / scales[j]) for j in range(dims)]
            z_vals.sort(reverse=True)
            top_signal = 0.55 * z_vals[0] + 0.30 * (z_vals[1] if dims > 1 else 0.0) + 0.15 * (z_vals[2] if dims > 2 else 0.0)
            # Map signal smoothly into [0, 1]; signal ~2.4 -> ~0.60 anomaly score
            prob = 1.0 / (1.0 + math.exp(-(top_signal - 2.1) * 1.15))
            scores.append(prob)
        return scores

    @staticmethod
    def _explain_drivers(vectors: list[list[float]]) -> list[list[dict[str, Any]]]:
        """Identify the top 3 features driving each window's deviation from the median."""
        n = len(vectors)
        dims = len(FEATURE_COLUMNS)
        if n == 0:
            return []

        means = [sum(row[j] for row in vectors) / n for j in range(dims)]
        stds = [
            max(math.sqrt(sum((row[j] - means[j]) ** 2 for row in vectors) / max(1, n)), 1e-6)
            for j in range(dims)
        ]

        explanations: list[list[dict[str, Any]]] = []
        for row in vectors:
            ranked = []
            for j, name in enumerate(FEATURE_COLUMNS):
                z = (row[j] - means[j]) / stds[j]
                if z > 0.75 and row[j] > 0:
                    ranked.append({
                        "feature": name,
                        "value": round(row[j], 3),
                        "baseline_mean": round(means[j], 3),
                        "z_score": round(z, 2),
                    })
            ranked.sort(key=lambda d: d["z_score"], reverse=True)
            explanations.append(ranked[:3])
        return explanations

    def status(self) -> dict[str, Any]:
        return {
            "sklearn_available": SKLEARN_AVAILABLE,
            "backend": self.backend,
            "is_trained": self.is_trained,
            "model_path": self.model_path,
            "model_exists": bool(self.model_path and os.path.exists(self.model_path)),
            "contamination": self.contamination,
            "threshold": self.threshold,
            "features": list(FEATURE_COLUMNS),
        }
