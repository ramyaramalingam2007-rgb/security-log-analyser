"""MySQL connection pooling and parameterized query helpers."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any, Generator

from flask import Flask

logger = logging.getLogger(__name__)

try:
    import mysql.connector
    from mysql.connector import pooling
    MYSQL_DRIVER_AVAILABLE = True
except ImportError:
    mysql = None  # type: ignore
    pooling = None  # type: ignore
    MYSQL_DRIVER_AVAILABLE = False

_pool: Any = None


class DatabaseUnavailableError(RuntimeError):
    """Raised when MySQL driver or connection pool cannot be reached."""


def init_db_pool(app: Flask) -> None:
    """Initialize a MySQL connection pool from Flask config."""
    global _pool
    if not MYSQL_DRIVER_AVAILABLE:
        logger.warning("mysql-connector-python is not installed; database calls will fail until installed.")
        _pool = None
        return

    try:
        _pool = pooling.MySQLConnectionPool(
            pool_name=app.config["MYSQL_POOL_NAME"],
            pool_size=app.config["MYSQL_POOL_SIZE"],
            pool_reset_session=True,
            host=app.config["MYSQL_HOST"],
            port=app.config["MYSQL_PORT"],
            user=app.config["MYSQL_USER"],
            password=app.config["MYSQL_PASSWORD"],
            database=app.config["MYSQL_DATABASE"],
            charset="utf8mb4",
            collation="utf8mb4_unicode_ci",
            autocommit=False,
            connection_timeout=5,
        )
        logger.info(
            "MySQL connection pool '%s' (size=%s) initialized for %s:%s/%s",
            app.config["MYSQL_POOL_NAME"],
            app.config["MYSQL_POOL_SIZE"],
            app.config["MYSQL_HOST"],
            app.config["MYSQL_PORT"],
            app.config["MYSQL_DATABASE"],
        )
    except Exception as exc:
        logger.warning("Failed to initialize MySQL pool at startup: %s", exc)
        _pool = None


@contextmanager
def get_db_connection() -> Generator[Any, None, None]:
    """Borrow a pooled MySQL connection and always return it cleanly."""
    if not MYSQL_DRIVER_AVAILABLE:
        raise DatabaseUnavailableError(
            "mysql-connector-python is not installed. Run `pip install -r requirements.txt`."
        )
    if _pool is None:
        raise DatabaseUnavailableError(
            "MySQL connection pool is not initialized. Check MYSQL_* settings in .env and ensure MySQL is running."
        )
    conn = _pool.get_connection()
    try:
        yield conn
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            conn.close()
        except Exception:
            pass


def fetch_one(query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute(query, params)
            return cur.fetchone()
        finally:
            cur.close()


def fetch_all(query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute(query, params)
            return cur.fetchall()
        finally:
            cur.close()


def check_db_health() -> dict[str, Any]:
    if not MYSQL_DRIVER_AVAILABLE:
        return {"status": "unavailable", "reason": "mysql-connector-python not installed"}
    if _pool is None:
        return {"status": "disconnected", "reason": "pool not initialized"}
    try:
        row = fetch_one("SELECT 1 AS ok")
        return {"status": "ok" if row and row.get("ok") == 1 else "error"}
    except Exception as exc:
        return {"status": "error", "reason": str(exc)}
