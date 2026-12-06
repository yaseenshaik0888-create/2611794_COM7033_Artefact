# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for TOTP two-step verification (TC-40)."""
import pyotp

from app.services import mfa

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
NOW = 1_800_000_000  # a fixed moment, so the tests do not depend on the clock


def _code_at(offset_steps=0):
    return pyotp.TOTP(SECRET).at(NOW + offset_steps * 30)


def test_current_code_is_accepted_and_returns_counter():
    counter = mfa.verify(SECRET, _code_at(0), now=NOW)
    assert counter == NOW // 30


def test_one_step_of_clock_drift_is_allowed_but_not_more():
    assert mfa.verify(SECRET, _code_at(-1), now=NOW) is not None
    assert mfa.verify(SECRET, _code_at(1), now=NOW) is not None
    assert mfa.verify(SECRET, _code_at(3), now=NOW) is None


def test_used_code_cannot_be_replayed():
    """TC-40: a code whose counter is not newer than the last accepted one is refused."""
    counter = mfa.verify(SECRET, _code_at(0), now=NOW)
    assert mfa.verify(SECRET, _code_at(0), last_counter=counter, now=NOW) is None
    assert mfa.verify(SECRET, _code_at(-1), last_counter=counter, now=NOW) is None
    assert mfa.verify(SECRET, _code_at(1), last_counter=counter, now=NOW) is not None


def test_malformed_codes_are_refused():
    for bad in ("", "12345", "1234567", "abcdef", "12 34 5", None):
        assert mfa.verify(SECRET, bad, now=NOW) is None
    assert mfa.verify("", _code_at(0), now=NOW) is None


def test_new_secret_is_random_and_long():
    first, second = mfa.new_secret(), mfa.new_secret()
    assert first != second and len(first) == 32  # 32 base32 characters = 160 bits


def test_provisioning_uri_and_qr(app):
    with app.app_context():
        uri = mfa.provisioning_uri(SECRET, "user@staff.sscms.example")
        assert uri.startswith("otpauth://totp/") and "issuer=" in uri
        assert mfa.qr_data_uri(uri).startswith("data:image/svg+xml")
