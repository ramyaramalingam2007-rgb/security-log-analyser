"""Flask application factory for SentinelAI SOC."""

from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Any


def create_app(config_name: str | None = None) -> Any:
    from dotenv import load_dotenv
    from flask import Flask, jsonify, render_template, request
    from flask.json.provider import DefaultJSONProvider

    from app.auth import current_user, get_csrf_token
    from app.config import DevelopmentConfig, TestingConfig
    from app.db import DatabaseUnavailableError, check_db_health, init_db_pool
    from ml.anomaly_detector import AnomalyDetector

    class IsoJSONProvider(DefaultJSONProvider):
        """Serialize datetime objects cleanly as ISO-8601 UTC strings."""

        def default(self, obj: Any) -> Any:
            if isinstance(obj, datetime):
                return obj.isoformat() + ("Z" if obj.tzinfo is None else "")
            return super().default(obj)

    load_dotenv()

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    app = Flask(
        __name__,
        template_folder=os.path.join(root_dir, "templates"),
        static_folder=os.path.join(root_dir, "static"),
    )
    app.json = IsoJSONProvider(app)

    env_mode = (config_name or os.getenv("FLASK_ENV") or "development").lower()
    if env_mode == "testing":
        app.config.from_object(TestingConfig)
    else:
        app.config.from_object(DevelopmentConfig)

    logging.basicConfig(
        level=logging.INFO if not app.config["DEBUG"] else logging.DEBUG,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if app.config.get("SECRET_KEY_IS_EPHEMERAL"):
        logging.getLogger(__name__).warning(
            "SECRET_KEY is not set in environment; generated ephemeral key for this process."
        )

    # Initialize MySQL connection pool & ML anomaly detector
    init_db_pool(app)
    app.extensions["anomaly_detector"] = AnomalyDetector(
        model_path=app.config["ML_MODEL_PATH"],
        contamination=app.config["ML_CONTAMINATION"],
        threshold=app.config["ML_ANOMALY_THRESHOLD"],
    )

    # Inject auth & CSRF helpers into Jinja templates
    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "csrf_token": get_csrf_token,
            "current_user": current_user(),
        }

    # Security response headers
    @app.after_request
    def apply_security_headers(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';",
        )
        return response

    # Register blueprints
    from app.routes.alerts_api import alerts_bp
    from app.routes.analysis_api import analysis_bp
    from app.routes.auth_api import auth_bp
    from app.routes.dashboard_api import dashboard_bp
    from app.routes.ips_api import ips_bp
    from app.routes.logs_api import logs_bp
    from app.routes.views import views_bp

    app.register_blueprint(views_bp)
    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(logs_bp, url_prefix="/api/logs")
    app.register_blueprint(analysis_bp, url_prefix="/api/analysis")
    app.register_blueprint(alerts_bp, url_prefix="/api/alerts")
    app.register_blueprint(ips_bp, url_prefix="/api/ips")
    app.register_blueprint(dashboard_bp, url_prefix="/api")

    # Health check endpoint
    @app.route("/api/health", methods=["GET"])
    def health_check() -> Any:
        db_status = check_db_health()
        detector: AnomalyDetector = app.extensions["anomaly_detector"]
        return jsonify({
            "status": "ok" if db_status["status"] == "ok" else "degraded",
            "service": app.config["APP_NAME"],
            "database": db_status,
            "ml_engine": detector.status(),
        }), 200 if db_status["status"] == "ok" else 503

    # Clear JSON / HTML error handlers
    @app.errorhandler(DatabaseUnavailableError)
    def handle_db_unavailable(exc: DatabaseUnavailableError) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Database unavailable", "detail": str(exc)}), 503
        return render_template("login.html", error=str(exc)), 503

    @app.errorhandler(404)
    def handle_404(_: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return render_template("login.html", error="Page not found."), 404

    @app.errorhandler(413)
    def handle_413(_: Any) -> Any:
        return jsonify({"error": f"Uploaded file exceeds max limit of {app.config['MAX_UPLOAD_MB']} MB."}), 413

    @app.errorhandler(500)
    def handle_500(exc: Any) -> Any:
        logging.getLogger(__name__).exception("Unhandled server error: %s", exc)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("login.html", error="An unexpected server error occurred."), 500

    return app
