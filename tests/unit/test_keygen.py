# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for the .env key generator (python -m app.keygen)."""
from cryptography.fernet import Fernet

from app import keygen


def _values(text):
    return dict(line.split("=", 1) for line in text.splitlines() if line)


def test_generated_keys_are_valid_and_random():
    first, second = _values(keygen.build_env_text()), _values(keygen.build_env_text())
    # The Fernet key must be accepted by the cryptography library.
    Fernet(first["FIELD_ENCRYPTION_KEYS"].encode())
    assert len(first["SECRET_KEY"]) >= 48 and len(first["AUDIT_HMAC_KEY"]) >= 48
    assert first["APP_CONFIG"] == "development"
    # Every run must give new secrets.
    for name in ("SECRET_KEY", "FIELD_ENCRYPTION_KEYS", "AUDIT_HMAC_KEY"):
        assert first[name] != second[name]


def test_existing_env_is_not_overwritten_without_force(tmp_path):
    env_file = tmp_path / ".env"
    assert keygen.main([], env_file=env_file) == 0
    original = env_file.read_text(encoding="utf-8")
    # A second run must refuse, because new keys would make old encrypted data unreadable.
    assert keygen.main([], env_file=env_file) == 1
    assert env_file.read_text(encoding="utf-8") == original
    assert keygen.main(["--force"], env_file=env_file) == 0
    assert env_file.read_text(encoding="utf-8") != original
