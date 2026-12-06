# Yaseen Shaik
# STUDENT ID-2611794

"""
Application factory for the Student Support Case Management System (SSCMS).

We use the application factory pattern so that the same code can start with different
settings for development, testing and production. Each test can build a fresh app with its
own temporary databases, so tests never share data with each other or with the real system.
"""
import logging
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import get_config
from .extensions import (
    CONTENT_SECURITY_POLICY,
    PERMISSIONS_POLICY,
    csrf,
    limiter,
    login_manager,
    talisman,
)


def create_app(config_name=None, overrides=None):
    """Build and return a configured Flask application.

    config_name: "development", "testing" or "production" (default comes from APP_CONFIG).
    overrides:   optional dict of settings, used by the tests (for example a temporary DATA_DIR).
    """
    # Read .env into the environment. Real environment variables (for example on a server)
    # are not overwritten, so production can set secrets without any file on disk.
    load_dotenv(override=False)

    config = get_config(config_name)
    app = Flask(__name__)
    app.config.from_object(config)
    if overrides:
        app.config.update(overrides)
    # Fail early (and securely) if any secret is missing, instead of running half configured.
    config.validate(app.config)

    Path(app.config["DATA_DIR"]).mkdir(parents=True, exist_ok=True)

    if app.config["TRUST_PROXY"]:
        # Behind Nginx the real client IP comes in X-Forwarded-For. We trust exactly one proxy
        # hop, otherwise an attacker could fake their IP and get around the rate limits.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    _configure_logging(app)
    _init_extensions(app)

    # Open/close the three databases per request and create the tables if they are missing.
    from . import db

    db.init_app(app)
    # Build the field cipher now, so a wrong encryption key stops the app at start-up.
    from .services import crypto

    crypto.init_app(app)
    # Importing this module registers the Flask-Login user loader. init_app adds the session
    # timeout check and the no-store cache header that run on every request.
    from . import security

    security.init_app(app)

    _register_blueprints(app)
    _register_template_helpers(app)

    from .errors import register_error_handlers

    register_error_handlers(app)

    app.logger.info("SSCMS started with '%s' configuration", app.config["ENV_NAME"])
    return app


def _init_extensions(app):
    """Connect the shared extension objects to this app."""
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    talisman.init_app(
        app,
        content_security_policy=CONTENT_SECURITY_POLICY,
        permissions_policy=PERMISSIONS_POLICY,
        frame_options="DENY",
        referrer_policy="strict-origin-when-cross-origin",
        # HTTPS redirect and HSTS only make sense when the site is served over HTTPS.
        force_https=app.config["FORCE_HTTPS"],
        strict_transport_security=app.config["FORCE_HTTPS"],
        strict_transport_security_max_age=31536000,
        # Talisman would otherwise force Secure cookies even on local http, which breaks login
        # during development. The real value comes from our own config (True in production).
        session_cookie_secure=app.config["SESSION_COOKIE_SECURE"],
        session_cookie_http_only=True,
    )


def _register_blueprints(app):
    """Each role has its own blueprint, so that one guard can protect a whole area.
    Blueprints are added here as each feature is built."""
    from .blueprints.auth import bp as auth_bp
    from .blueprints.main import bp as main_bp
    from .blueprints.admin import bp as admin_bp
    from .blueprints.staff import bp as staff_bp
    from .blueprints.student import bp as student_bp
    from .cli import register_cli

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(student_bp)
    app.register_blueprint(staff_bp)
    app.register_blueprint(admin_bp)
    register_cli(app)


def _register_template_helpers(app):
    """Small helpers that templates can use."""

    @app.template_filter("datetime")
    def format_datetime(value):
        # Dates are stored as ISO 8601 text in UTC. We show them in a short readable form.
        if not value:
            return "-"
        try:
            parsed = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return "-"
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC")

    @app.template_filter("date")
    def format_date(value):
        if not value:
            return "-"
        try:
            return datetime.fromisoformat(value).strftime("%d %b %Y")
        except (TypeError, ValueError):
            return "-"

    @app.context_processor
    def inject_globals():
        return {"current_year": datetime.now(timezone.utc).year}


class SingleLineFormatter(logging.Formatter):
    """Escape line breaks inside log messages (log injection, CWE-117).

    Some messages include text from the request, such as the URL path. A path like
    "/student/cases/X%0A2026-... CRITICAL ..." would otherwise start a fake log line that looks
    real. We turn CR and LF into the visible text \\r and \\n. Tracebacks are added after this
    step by logging itself, so they still appear on several lines for the operator.
    """

    def formatMessage(self, record):
        return super().formatMessage(record).replace("\r", "\\r").replace("\n", "\\n")


def _configure_logging(app):
    """Write application logs to a rotating file.

    The log is for operators. It must never contain passwords, keys or the text of support
    cases, only technical events. Security events for accountability go to the audit database.
    """
    log_dir = Path(app.config["LOG_DIR"])
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(log_dir / "app.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(SingleLineFormatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    handler.setLevel(logging.INFO)
    # Avoid adding a second handler when tests create many apps in one process.
    if not any(isinstance(h, RotatingFileHandler) for h in app.logger.handlers):
        app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)
