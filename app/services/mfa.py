# Yaseen Shaik
# STUDENT ID-2611794

"""
Two-step verification with time-based one-time passwords (TOTP, RFC 6238), threat T-22.

The user scans a QR code with an authenticator app (for example Microsoft Authenticator or
Google Authenticator). After that, logging in needs the password AND the 6-digit code that the
app shows, which changes every 30 seconds. A stolen password alone is then not enough.

Security details:
    - The shared secret is random (160 bits) and stored encrypted with Fernet, like case data.
    - We accept the current code and one 30-second step before or after it, to allow for small
      clock differences between the phone and the server.
    - Replay protection: we store the counter of the last accepted code. A code with the same or
      an older counter is refused, so a code seen over someone's shoulder cannot be used again.
"""
import hmac
import re
import time
from datetime import datetime, timezone

import pyotp
import segno
from flask import current_app

_CODE_PATTERN = re.compile(r"^\d{6}$")


def new_secret():
    return pyotp.random_base32(length=32)


def provisioning_uri(secret, email):
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=current_app.config["MFA_ISSUER"])


def qr_data_uri(uri):
    """QR code as a data: URI image. Our CSP allows img-src data:, and this way we do not have to
    put raw SVG markup into the page (no need for the "safe" filter)."""
    return segno.make(uri, error="m").svg_data_uri(scale=5, dark="#0a4045")


def verify(secret, code, last_counter=None, now=None):
    """Return the time counter of the code if it is valid and not used before, otherwise None."""
    code = (code or "").replace(" ", "").strip()
    if not secret or not _CODE_PATTERN.match(code):
        return None
    totp = pyotp.TOTP(secret)
    now = now if now is not None else time.time()
    for drift in (-1, 0, 1):
        moment = datetime.fromtimestamp(now + drift * totp.interval, tz=timezone.utc)
        counter = totp.timecode(moment)
        if last_counter is not None and counter <= last_counter:
            continue  # already used (or older than the last used code): replay
        # compare_digest takes the same time whether the first or last digit is wrong.
        if hmac.compare_digest(totp.generate_otp(counter), code):
            return counter
    return None
