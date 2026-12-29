"""Environment-driven application configuration for SentinelAI SOC."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None and value.strip() != "" else default
    except ValueError:
        return default


def _as_float(value: str | None, default: float) -> float:
    try:
        return float(value) if value is not None and value.strip() != "" else default
    except ValueError:
        return default


def _parse_ip_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


class Config:
    """Base configuration loaded from environment variables (never hardcoded secrets)."""

    APP_NAME = "SentinelAI SOC"
    ENV = os.getenv("FLASK_ENV", "production")
    DEBUG = _as_bool(os.getenv("FLASK_DEBUG"), False)
    TESTING = False

    # Ephemeral secret fallback strictly prevents running with a static weak secret.
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    SECRET_KEY_IS_EPHEMERAL = not bool(os.getenv("SECRET_KEY"))

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _as_bool(os.getenv("SESSION_COOKIE_SECURE"), False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    CSRF_TIME_LIMIT = _as_int(os.getenv("WTF_CSRF_TIME_LIMIT"), 3600)

    MAX_UPLOAD_MB = _as_int(os.getenv("MAX_UPLOAD_MB"), 10)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

    # MySQL connection pool
    MYSQL_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = _as_int(os.getenv("MYSQL_PORT"), 3306)
    MYSQL_USER = os.getenv("MYSQL_USER", "sentinel_app")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "sentinel_soc")
    MYSQL_POOL_NAME = os.getenv("MYSQL_POOL_NAME", "sentinel_pool")
    MYSQL_POOL_SIZE = max(1, min(32, _as_int(os.getenv("MYSQL_POOL_SIZE"), 10)))

    # Detection engine parameters
    DETECTION_WINDOW_MINUTES = max(1, _as_int(os.getenv("DETECTION_WINDOW_MINUTES"), 15))
    BRUTE_FORCE_THRESHOLD = max(2, _as_int(os.getenv("BRUTE_FORCE_THRESHOLD"), 8))
    FAILED_LOGIN_THRESHOLD = max(2, _as_int(os.getenv("FAILED_LOGIN_THRESHOLD"), 4))
    REQUEST_RATE_THRESHOLD = max(5, _as_int(os.getenv("REQUEST_RATE_THRESHOLD"), 60))
    BUSINESS_HOURS_START = max(0, min(23, _as_int(os.getenv("BUSINESS_HOURS_START"), 7)))
    BUSINESS_HOURS_END = max(1, min(24, _as_int(os.getenv("BUSINESS_HOURS_END"), 20)))

    ML_MODEL_PATH = os.getenv("ML_MODEL_PATH", os.path.join("ml", "models", "isolation_forest.joblib"))
    ML_CONTAMINATION = min(0.45, max(0.01, _as_float(os.getenv("ML_CONTAMINATION"), 0.08)))
    ML_ANOMALY_THRESHOLD = min(0.99, max(0.1, _as_float(os.getenv("ML_ANOMALY_THRESHOLD"), 0.58)))

    SUSPICIOUS_IP_LIST = _parse_ip_list(
        os.getenv("SUSPICIOUS_IP_LIST", "185.220.101.42,198.51.100.77,203.0.113.195")
    )

    # Alert hooks (safe mock mode by default)
    ALERT_MODE = os.getenv("ALERT_MODE", "mock").lower()
    ALERT_MIN_SEVERITY = os.getenv("ALERT_MIN_SEVERITY", "High")
    ALERT_WEBHOOK_ENABLED = _as_bool(os.getenv("ALERT_WEBHOOK_ENABLED"), False)
    ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
    ALERT_WEBHOOK_TIMEOUT_SECONDS = max(1, min(30, _as_int(os.getenv("ALERT_WEBHOOK_TIMEOUT_SECONDS"), 5)))
    ALERT_WEBHOOK_SECRET = os.getenv("ALERT_WEBHOOK_SECRET", "")

    ALERT_SMTP_ENABLED = _as_bool(os.getenv("ALERT_SMTP_ENABLED"), False)
    ALERT_SMTP_HOST = os.getenv("ALERT_SMTP_HOST", "localhost")
    ALERT_SMTP_PORT = _as_int(os.getenv("ALERT_SMTP_PORT"), 1025)
    ALERT_SMTP_USE_TLS = _as_bool(os.getenv("ALERT_SMTP_USE_TLS"), False)
    ALERT_SMTP_USER = os.getenv("ALERT_SMTP_USER", "")
    ALERT_SMTP_PASSWORD = os.getenv("ALERT_SMTP_PASSWORD", "")
    ALERT_SMTP_FROM = os.getenv("ALERT_SMTP_FROM", "sentinel-alerts@example.local")
    ALERT_SMTP_TO = os.getenv("ALERT_SMTP_TO", "soc-team@example.local")

    AUTO_BLOCK_CRITICAL_IPS = _as_bool(os.getenv("AUTO_BLOCK_CRITICAL_IPS"), False)
    ALLOWED_INGEST_API_KEY = os.getenv("ALLOWED_INGEST_API_KEY", "")


class DevelopmentConfig(Config):
    ENV = "development"
    DEBUG = _as_bool(os.getenv("FLASK_DEBUG"), False)


class TestingConfig(Config):
    ENV = "testing"
    TESTING = True
    DEBUG = False
    SESSION_COOKIE_SECURE = False
    ALERT_MODE = "mock"
    ALERT_WEBHOOK_ENABLED = False
    ALERT_SMTP_ENABLED = False
