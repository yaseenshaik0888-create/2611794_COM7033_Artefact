# Yaseen Shaik
# STUDENT ID-2611794

"""
Create a .env file with fresh random secrets for local development.

Usage (from the project folder):
    python -m app.keygen            create .env
    python -m app.keygen --force    replace an existing .env

Each run creates new keys. If the keys of an existing installation are replaced, data that was
encrypted with the old Fernet key can no longer be read, so an existing .env is never overwritten
unless --force is given.

This module does not create the Flask app, because the app itself refuses to start until these
secrets exist.
"""
import secrets
import sys
from pathlib import Path

from cryptography.fernet import Fernet

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"


def build_env_text():
    """Return the text of a new .env file with random keys."""
    # secrets.token_urlsafe and Fernet.generate_key both use the operating system's secure random
    # generator, which is suitable for keys.
    return "\n".join([
        "APP_CONFIG=development",
        f"SECRET_KEY={secrets.token_urlsafe(48)}",
        f"FIELD_ENCRYPTION_KEYS={Fernet.generate_key().decode()}",
        f"AUDIT_HMAC_KEY={secrets.token_urlsafe(48)}",
        "DATA_DIR=instance",
        "TRUST_PROXY=0",
        "RATELIMIT_STORAGE_URI=memory://",
        "",
    ])


def write_env(env_file=ENV_FILE, force=False):
    """Write a new .env file. Returns True if written, False if one exists and force is not set."""
    env_file = Path(env_file)
    if env_file.exists() and not force:
        return False
    env_file.write_text(build_env_text(), encoding="utf-8")
    return True


def main(argv=None, env_file=ENV_FILE):
    argv = sys.argv[1:] if argv is None else argv
    if write_env(env_file, force="--force" in argv):
        print(f"Created {env_file} with new random keys. Keep this file private and back it up safely.")
        return 0
    print(".env already exists. Use --force only if you understand that old data will become unreadable.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
