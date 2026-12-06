# Yaseen Shaik
# STUDENT ID-2611794

"""
Configuration for the Student Support Case Management System.

All secrets (session key, encryption keys, audit key) are read from environment variables.
In development they come from the .env file, which is never committed to Git. Because of this,
nothing secret is written in this file and it is safe to keep it in the repository.

There are three configurations:
    development  - for running on a laptop over plain http://127.0.0.1
    testing      - for pytest, with fast hashing and temporary databases
    production   - for a real server behind HTTPS, with stricter settings
"""
import os
from datetime import timedelta
from pathlib import Path

# Project root folder (one level above the "app" package)
BASE_DIR = Path(__file__).resolve().parent.parent

# Values from .env.example. If any of these reach production, the app must refuse to start.
_PLACEHOLDER_VALUES = {"", "change-me", "changeme", "secret", "dev"}


def _split_keys(raw):
    """Turn "key1,key2" into ["key1", "key2"] and drop empty parts."""
    return [part.strip() for part in (raw or "").split(",") if part.strip()]


class BaseConfig:
    """Settings shared by every environment. Values are read when the object is created,
    so that the .env file is already loaded by then."""

    def __init__(self):
        # ---- Secrets (never hard coded) ----
        self.SECRET_KEY = os.environ.get("SECRET_KEY", "")
        self.FIELD_ENCRYPTION_KEYS = _split_keys(os.environ.get("FIELD_ENCRYPTION_KEYS"))
        self.AUDIT_HMAC_KEY = os.environ.get("AUDIT_HMAC_KEY", "")

        # ---- Storage ----
        data_dir = os.environ.get("DATA_DIR", "instance")
        self.DATA_DIR = str((BASE_DIR / data_dir).resolve()) if not os.path.isabs(data_dir) else data_dir
        self.LOG_DIR = str(BASE_DIR / "logs")

        # ---- Session cookie hardening (OWASP Session Management guidance) ----
        # HttpOnly stops JavaScript from reading the cookie, so XSS cannot steal it.
        # SameSite=Lax stops the cookie being sent with cross-site POST requests (extra CSRF layer).
        self.SESSION_COOKIE_HTTPONLY = True
        self.SESSION_COOKIE_SAMESITE = "Lax"
        self.SESSION_COOKIE_SECURE = False
        self.SESSION_COOKIE_NAME = "sscms_session"
        # The cookie itself expires after 8 hours. The idle timeout below is checked on the server.
        self.PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
        self.SESSION_REFRESH_EACH_REQUEST = True
        self.IDLE_TIMEOUT_MINUTES = 15
        self.ABSOLUTE_TIMEOUT_HOURS = 8
        # We do not offer "remember me", but these flags make sure the cookie is safe if ever used.
        self.REMEMBER_COOKIE_HTTPONLY = True
        self.REMEMBER_COOKIE_SAMESITE = "Lax"

        # ---- Request limits (availability) ----
        # 64 KB is far more than any form here needs and stops very large bodies.
        self.MAX_CONTENT_LENGTH = 64 * 1024
        self.MAX_FORM_MEMORY_SIZE = 64 * 1024

        # ---- CSRF ----
        self.WTF_CSRF_ENABLED = True
        self.WTF_CSRF_TIME_LIMIT = 3600

        # ---- Passwords and lockout ----
        self.BCRYPT_ROUNDS = 12
        self.PASSWORD_MIN_LENGTH = 15
        self.PASSWORD_MAX_LENGTH = 64
        self.MAX_FAILED_LOGINS = 5
        self.LOCKOUT_MINUTES = 15

        # ---- Rate limiting (Flask-Limiter reads the RATELIMIT_* keys) ----
        self.RATELIMIT_ENABLED = True
        self.RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
        self.RATELIMIT_HEADERS_ENABLED = True
        self.LOGIN_RATE_LIMIT = "10 per minute"
        self.REGISTER_RATE_LIMIT = "10 per hour"
        self.MFA_RATE_LIMIT = "10 per minute"

        # ---- Transport and headers ----
        self.FORCE_HTTPS = False
        self.TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"

        # ---- Two-step verification ----
        self.MFA_ISSUER = "SSCMS Student Support"
        self.REQUIRE_ADMIN_MFA = os.environ.get("REQUIRE_ADMIN_MFA", "0") == "1"

        # ---- Data retention (UK GDPR storage limitation) ----
        self.RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", str(6 * 365)))

        # ---- Misc ----
        self.CASES_PER_PAGE = 15
        self.AUDIT_PER_PAGE = 25
        self.DEBUG = False
        self.TESTING = False
        self.ENV_NAME = "base"

    def validate(self, config):
        """Check that the required secrets exist. Called after the app config is built."""
        missing = []
        if not config.get("SECRET_KEY"):
            missing.append("SECRET_KEY")
        if not config.get("FIELD_ENCRYPTION_KEYS"):
            missing.append("FIELD_ENCRYPTION_KEYS")
        if not config.get("AUDIT_HMAC_KEY"):
            missing.append("AUDIT_HMAC_KEY")
        if missing:
            raise RuntimeError(
                "Missing required settings: " + ", ".join(missing)
                + ". Run 'python scripts/generate_env.py' to create a .env file with new keys."
            )


class DevelopmentConfig(BaseConfig):
    """Local development over http://127.0.0.1. Debug mode stays OFF (secure default);
    a developer can still turn it on for one run with 'flask run --debug'."""

    def __init__(self):
        super().__init__()
        self.ENV_NAME = "development"


class TestingConfig(BaseConfig):
    """Used by pytest. Hashing is made cheaper so that the test suite runs quickly.
    The tests give their own temporary DATA_DIR and fresh keys."""

    def __init__(self):
        super().__init__()
        self.ENV_NAME = "testing"
        self.TESTING = True
        self.BCRYPT_ROUNDS = 4
        # Rate limiting is switched on only inside the tests that check it.
        self.RATELIMIT_ENABLED = False
        self.RATELIMIT_STORAGE_URI = "memory://"

    def validate(self, config):
        super().validate(config)


class ProductionConfig(BaseConfig):
    """Real deployment behind an HTTPS reverse proxy."""

    def __init__(self):
        super().__init__()
        self.ENV_NAME = "production"
        # Cookie is sent only over HTTPS. The __Host- prefix also makes the browser refuse
        # the cookie unless it is Secure, has Path=/ and no Domain, which stops sub-domain attacks.
        self.SESSION_COOKIE_SECURE = True
        self.SESSION_COOKIE_NAME = "__Host-sscms_session"
        self.REMEMBER_COOKIE_SECURE = True
        self.FORCE_HTTPS = True
        # Host header validation: only answer for our own domain names (comma separated in .env).
        hosts = _split_keys(os.environ.get("TRUSTED_HOSTS"))
        self.TRUSTED_HOSTS = hosts or None
        # Admin accounts must use two-step verification in production unless switched off on purpose.
        self.REQUIRE_ADMIN_MFA = os.environ.get("REQUIRE_ADMIN_MFA", "1") == "1"

    def validate(self, config):
        super().validate(config)
        # Fail securely: refuse to start with weak or example secrets.
        if config["SECRET_KEY"].lower() in _PLACEHOLDER_VALUES or len(config["SECRET_KEY"]) < 32:
            raise RuntimeError("SECRET_KEY is missing, an example value or too short for production.")
        if config["AUDIT_HMAC_KEY"].lower() in _PLACEHOLDER_VALUES or len(config["AUDIT_HMAC_KEY"]) < 32:
            raise RuntimeError("AUDIT_HMAC_KEY is missing, an example value or too short for production.")
        if any(key.lower() in _PLACEHOLDER_VALUES for key in config["FIELD_ENCRYPTION_KEYS"]):
            raise RuntimeError("FIELD_ENCRYPTION_KEYS contains an example value.")
        if config.get("DEBUG"):
            raise RuntimeError("DEBUG must be off in production.")


_CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(name=None):
    """Return a config object for the given name, or for APP_CONFIG from the environment."""
    name = (name or os.environ.get("APP_CONFIG") or "development").lower()
    if name not in _CONFIGS:
        raise RuntimeError(f"Unknown APP_CONFIG '{name}'. Use development, testing or production.")
    return _CONFIGS[name]()
