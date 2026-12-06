# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for security helpers: safe redirects, session loader, configuration (TC-38, TC-12)."""
import pytest
from cryptography.fernet import Fernet

from app import create_app
from app.repositories import users as users_repo
from app.security import load_user, safe_next_url


@pytest.mark.parametrize("target, expected", [
    ("/student/", "/student/"),
    ("/student/cases/SSC-7K2M-Q9XD?x=1", "/student/cases/SSC-7K2M-Q9XD?x=1"),
    ("https://evil.example/login", None),
    ("//evil.example", None),
    ("/\\evil.example", None),
    ("javascript:alert(1)", None),
    ("evil.example", None),
    ("", None),
    (None, None),
])
def test_safe_next_url(target, expected):
    """TC-38 / T-04: only local paths are accepted as a redirect target."""
    assert safe_next_url(target) == expected


def test_loader_rejects_stale_version_and_inactive_users(app, people):
    """TC-12: the session id carries a version; a changed version or deactivated user is logged out."""
    uid = people["ids"]["student"]
    with app.app_context():
        assert load_user(f"{uid}:1").email == people["emails"]["student"]
        users_repo.bump_session_version(uid)
        assert load_user(f"{uid}:1") is None
        assert load_user(f"{uid}:2") is not None
        users_repo.set_active(uid, False)
        assert load_user(f"{uid}:3") is None
        assert load_user("garbage") is None
        assert load_user("12") is None


def test_user_object_never_holds_password_hash(app, people):
    from app.models import User

    with app.app_context():
        user = User(users_repo.get_by_id(people["ids"]["staff"]))
    assert not hasattr(user, "password_hash")
    assert not hasattr(user, "mfa_secret_enc")


def _strong(**extra):
    settings = {"SECRET_KEY": "s" * 48, "AUDIT_HMAC_KEY": "a" * 48,
                "FIELD_ENCRYPTION_KEYS": [Fernet.generate_key().decode()]}
    settings.update(extra)
    return settings


def test_production_refuses_placeholder_or_short_secrets(tmp_path):
    """Secure defaults / fail securely: production will not start with example secrets."""
    with pytest.raises(RuntimeError):
        create_app("production", _strong(DATA_DIR=str(tmp_path), SECRET_KEY="change-me"))
    with pytest.raises(RuntimeError):
        create_app("production", _strong(DATA_DIR=str(tmp_path), AUDIT_HMAC_KEY="short"))
    with pytest.raises(RuntimeError):
        create_app("production", _strong(DATA_DIR=str(tmp_path), DEBUG=True))


def test_missing_keys_stop_any_configuration(tmp_path):
    with pytest.raises(RuntimeError, match="Missing required settings"):
        create_app("testing", {"DATA_DIR": str(tmp_path), "SECRET_KEY": "", "FIELD_ENCRYPTION_KEYS": [],
                               "AUDIT_HMAC_KEY": ""})


def test_production_settings_are_hardened(tmp_path):
    app = create_app("production", _strong(DATA_DIR=str(tmp_path)))
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_NAME"].startswith("__Host-")
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["DEBUG"] is False
    assert app.config["REQUIRE_ADMIN_MFA"] is True
    assert app.config["BCRYPT_ROUNDS"] == 12


def test_production_host_allow_list_comes_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUSTED_HOSTS", "support.university.example, www.support.university.example")
    app = create_app("production", _strong(DATA_DIR=str(tmp_path)))
    assert app.config["TRUSTED_HOSTS"] == ["support.university.example", "www.support.university.example"]
    client = app.test_client()
    assert client.get("/", base_url="https://evil.example").status_code == 400
    assert client.get("/", base_url="https://support.university.example").status_code == 200
