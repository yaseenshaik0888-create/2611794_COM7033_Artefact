# Yaseen Shaik
# STUDENT ID-2611794

"""
Field-level encryption for sensitive case data (threats T-07 and T-12).

We use Fernet from the "cryptography" library, which is the encryption method shown in the
module. Fernet is *authenticated* encryption: AES-128 in CBC mode for secrecy plus an
HMAC-SHA256 tag for integrity. So if someone edits the ciphertext inside the database file,
decryption fails instead of returning changed text.

MultiFernet takes a list of keys. The first key encrypts all new data, and every key in the
list can decrypt. This lets us rotate keys: add a new key at the front, run the
"flask rotate-keys" command to re-encrypt old values, then remove the old key.

Keys come only from the FIELD_ENCRYPTION_KEYS environment variable, never from the code or the
database, so a stolen database file on its own cannot be read.
"""
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import current_app

UNREADABLE_TEXT = "[This text could not be decrypted. The problem has been logged for the administrator.]"


class DecryptionError(Exception):
    """Raised when a value cannot be decrypted (wrong key or the ciphertext was changed)."""


class FieldCipher:
    def __init__(self, keys):
        if not keys:
            raise ValueError("At least one Fernet key is required")
        # Fernet() checks that each key is 32 url-safe base64 bytes and raises if not,
        # so a broken key is caught when the app starts, not later on a user's request.
        self._multi = MultiFernet([Fernet(key.encode() if isinstance(key, str) else key) for key in keys])

    def encrypt(self, plaintext):
        if plaintext is None:
            return None
        return self._multi.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token):
        if token is None:
            return None
        try:
            return self._multi.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeError) as exc:
            raise DecryptionError("Value could not be decrypted") from exc

    def rotate(self, token):
        """Re-encrypt an existing token with the current primary key (keeps the same plaintext)."""
        return self._multi.rotate(token.encode("ascii")).decode("ascii")


def init_app(app):
    # Build the cipher once at start-up. Invalid keys stop the app here (fail securely).
    app.extensions["field_cipher"] = FieldCipher(app.config["FIELD_ENCRYPTION_KEYS"])


def _cipher():
    return current_app.extensions["field_cipher"]


def encrypt(plaintext):
    return _cipher().encrypt(plaintext)


def decrypt(token):
    return _cipher().decrypt(token)


def decrypt_for_display(token):
    """Decrypt for showing on a page. If it fails we do not crash the page or show the
    ciphertext; we show a neutral message and log the event for the operator."""
    if token is None:
        return None
    try:
        return _cipher().decrypt(token)
    except DecryptionError:
        current_app.logger.error("Field decryption failed (wrong key or modified data)")
        return UNREADABLE_TEXT


def rotate(token):
    return _cipher().rotate(token)
