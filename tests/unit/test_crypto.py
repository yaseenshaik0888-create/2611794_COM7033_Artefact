# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for field-level encryption (TC-25)."""
import pytest
from cryptography.fernet import Fernet

from app.services.crypto import UNREADABLE_TEXT, DecryptionError, FieldCipher, decrypt_for_display, encrypt


def test_round_trip_returns_original_text():
    """TC-25: encrypt then decrypt gives back the same text, including non-ASCII characters."""
    cipher = FieldCipher([Fernet.generate_key().decode()])
    text = "I feel anxious before exams. Café, naïve, 日本語"
    assert cipher.decrypt(cipher.encrypt(text)) == text


def test_ciphertext_does_not_contain_plaintext_and_is_randomised():
    """TC-25: the same text encrypts differently each time (random IV), so equal values cannot be spotted."""
    cipher = FieldCipher([Fernet.generate_key().decode()])
    first, second = cipher.encrypt("disability support"), cipher.encrypt("disability support")
    assert "disability" not in first
    assert first != second
    assert first.startswith("gAAAAA")  # Fernet version byte, base64 encoded


def test_modified_ciphertext_is_rejected():
    """TC-25 / T-07: Fernet is authenticated, so a changed byte makes decryption fail."""
    cipher = FieldCipher([Fernet.generate_key().decode()])
    token = cipher.encrypt("confidential")
    tampered = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
    with pytest.raises(DecryptionError):
        cipher.decrypt(tampered)


def test_wrong_key_cannot_decrypt():
    """TC-25 / T-12: a stolen database is useless without the key."""
    token = FieldCipher([Fernet.generate_key().decode()]).encrypt("secret")
    with pytest.raises(DecryptionError):
        FieldCipher([Fernet.generate_key().decode()]).decrypt(token)


def test_invalid_key_is_refused_at_start():
    """Fail securely: a malformed key stops the app instead of weakening encryption."""
    with pytest.raises(ValueError):
        FieldCipher(["not-a-valid-fernet-key"])
    with pytest.raises(ValueError):
        FieldCipher([])


def test_key_rotation_keeps_old_data_readable_and_moves_it_to_new_key():
    """TC-42: MultiFernet decrypts with any key and rotate() re-encrypts with the first key."""
    old_key, new_key = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    old_token = FieldCipher([old_key]).encrypt("note text")
    during_rotation = FieldCipher([new_key, old_key])
    assert during_rotation.decrypt(old_token) == "note text"
    rotated = during_rotation.rotate(old_token)
    assert FieldCipher([new_key]).decrypt(rotated) == "note text"


def test_display_helper_hides_failures(app):
    """Fail securely: a broken value shows a neutral message, never the ciphertext or an error page."""
    with app.app_context():
        assert decrypt_for_display("gAAAAAbroken") == UNREADABLE_TEXT
        assert decrypt_for_display(encrypt("ok")) == "ok"
        assert decrypt_for_display(None) is None
