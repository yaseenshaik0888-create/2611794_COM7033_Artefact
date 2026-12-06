# Yaseen Shaik
# STUDENT ID-2611794

"""
Password hashing and password policy (threat T-01).

Hashing: bcrypt, the method taught in the module (bcrypt.hashpw with bcrypt.gensalt).
bcrypt adds a random salt to every hash and is deliberately slow. The cost factor (12 in
production) makes each guess expensive for an attacker who steals the hashes.

Policy: follows NIST SP 800-63B and NCSC advice. We check LENGTH (15 to 64 characters) and
reject common or context-specific passwords. We do NOT force rules like "one symbol and one
capital letter", because those rules push people to predictable patterns such as "Password1!".
"""
import re

import bcrypt
from flask import current_app

# bcrypt only uses the first 72 bytes of a password. Longer input would be silently cut (or
# rejected by newer bcrypt versions), so we reject passwords over 72 bytes with a clear message.
BCRYPT_MAX_BYTES = 72

# Common and predictable long passwords. Short common passwords are already blocked by the
# 15 character minimum. In production this list could be replaced by a check against a breached
# password service; see the Evaluation Report.
_COMMON_PASSWORDS = frozenset({
    "passwordpassword", "password1234567", "password12345678", "123456789012345", "1234567890123456",
    "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "1q2w3e4r5t6y7u8i", "iloveyouiloveyou", "letmeinletmein1",
    "welcomewelcome1", "abcdefghijklmnop", "abcdefghijklmno", "aaaaaaaaaaaaaaa", "000000000000000",
    "111111111111111", "passw0rdpassw0rd", "changemechangeme", "administrator123", "studentpassword",
    "studentsupport1", "universitypassword", "correcthorsebatterystaple", "trustno1trustno1",
    "football12345678", "monkeymonkeymonkey", "sunshinesunshine", "princessprincess", "dragondragondragon",
    "superman12345678", "qwerty1234567890", "zaq12wsxcde34rfv", "1qaz2wsx3edc4rfv", "mypasswordis1234",
    "thisismypassword", "passwordispassword", "letmeinplease123", "welcometothejungle", "iloveyou12345678",
})

# Words linked to this service. NIST asks to reject passwords that contain such context words.
_CONTEXT_WORDS = ("sscms", "studentsupport", "student support", "casemanagement")


def hash_password(password, rounds=None):
    rounds = rounds or current_app.config["BCRYPT_ROUNDS"]
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password, password_hash):
    """Constant-time comparison is done inside bcrypt.checkpw."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        # Malformed hash or a password over the bcrypt limit. Treat as a failed check.
        return False


_dummy_hash_cache = {}


def dummy_verify(password):
    """Run a bcrypt check against a fixed hash when the account does not exist.

    Without this, a login for an unknown email would answer much faster than a login for a
    real account with a wrong password, and an attacker could use the timing difference to
    find out which emails are registered (threat T-15).
    """
    rounds = current_app.config["BCRYPT_ROUNDS"]
    if rounds not in _dummy_hash_cache:
        _dummy_hash_cache[rounds] = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(rounds=rounds))
    try:
        bcrypt.checkpw((password or "x").encode("utf-8")[:BCRYPT_MAX_BYTES], _dummy_hash_cache[rounds])
    except ValueError:
        pass
    return False


def needs_rehash(password_hash):
    """True if the stored hash uses a lower cost than the current setting.

    After a successful login we can then upgrade the hash, so raising BCRYPT_ROUNDS in future
    slowly strengthens all stored hashes without forcing password resets.
    """
    match = re.match(r"^\$2[aby]\$(\d{2})\$", password_hash or "")
    if not match:
        return True
    return int(match.group(1)) < current_app.config["BCRYPT_ROUNDS"]


def password_problems(password, email=None, full_name=None):
    """Return a list of human readable problems. An empty list means the password is acceptable."""
    problems = []
    min_len = current_app.config["PASSWORD_MIN_LENGTH"]
    max_len = current_app.config["PASSWORD_MAX_LENGTH"]
    password = password or ""

    if len(password) < min_len:
        problems.append(f"Use at least {min_len} characters. A phrase of three or four random words works well.")
    if len(password) > max_len:
        problems.append(f"Use no more than {max_len} characters.")
    if len(password.encode("utf-8")) > BCRYPT_MAX_BYTES:
        problems.append("This password is too long once encoded. Please use fewer special characters.")

    lowered = password.lower()
    squashed = re.sub(r"[\s\-_.]", "", lowered)
    if lowered in _COMMON_PASSWORDS or squashed in _COMMON_PASSWORDS:
        problems.append("This password is too common. Please choose something less predictable.")
    elif len(set(password)) <= 3:
        problems.append("This password repeats the same few characters. Please choose something less predictable.")

    if any(word in lowered or word.replace(" ", "") in squashed for word in _CONTEXT_WORDS):
        problems.append("Do not use the name of this service in your password.")

    if email:
        local_part = email.split("@", 1)[0].lower()
        if len(local_part) >= 4 and local_part in lowered:
            problems.append("Do not use your email address in your password.")
    if full_name:
        for part in re.split(r"\s+", full_name.lower()):
            if len(part) >= 4 and part in lowered:
                problems.append("Do not use your name in your password.")
                break
    return problems
