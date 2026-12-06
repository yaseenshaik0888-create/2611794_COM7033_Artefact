# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for password hashing and the password policy (TC-26, TC-02)."""
import pytest

from app.services import passwords


@pytest.fixture
def ctx(app):
    with app.app_context():
        yield


def test_hash_is_bcrypt_with_salt_and_verifies(ctx):
    """TC-26: hashes use bcrypt, are salted (two hashes differ) and verify correctly."""
    first = passwords.hash_password("purple river lamp morning")
    second = passwords.hash_password("purple river lamp morning")
    assert first.startswith("$2b$")
    assert first != second
    assert passwords.verify_password("purple river lamp morning", first)
    assert not passwords.verify_password("purple river lamp mornin", first)


def test_production_cost_factor_is_12(app):
    """TC-26: the production cost is 12 (tests use 4 only to run fast)."""
    from app.config import ProductionConfig

    assert ProductionConfig().BCRYPT_ROUNDS == 12
    with app.app_context():
        assert passwords.hash_password("purple river lamp morning", rounds=12).startswith("$2b$12$")


def test_verify_handles_bad_input_safely(ctx):
    assert not passwords.verify_password("", "$2b$04$abc")
    assert not passwords.verify_password("x", "not-a-hash")
    assert not passwords.verify_password("x" * 100, passwords.hash_password("purple river lamp morning"))


def test_needs_rehash_detects_lower_cost(app):
    with app.app_context():
        low = passwords.hash_password("purple river lamp morning", rounds=4)
        app.config["BCRYPT_ROUNDS"] = 5
        assert passwords.needs_rehash(low)
        app.config["BCRYPT_ROUNDS"] = 4
        assert not passwords.needs_rehash(low)


@pytest.mark.parametrize("candidate, expected_fragment", [
    ("short pass", "at least 15"),
    ("x" * 65, "no more than 64"),
    ("passwordpassword", "too common"),
    ("password-password", "too common"),
    ("aaaaaaaaaaaaaaaaaaa", "repeats"),
    ("my sscms login phrase", "name of this service"),
    ("riya.student loves tea", "email address"),
    ("riya likes long walks", "your name"),
    ("ééééééééééééééééééééééééééééééééééééé", "too long once encoded"),
])
def test_policy_rejects_weak_passwords(ctx, candidate, expected_fragment):
    """TC-02: length, blocklist, repetition and context checks (NIST SP 800-63B-4 style)."""
    problems = " ".join(passwords.password_problems(candidate, email="riya.student@x.example", full_name="Riya Student"))
    assert expected_fragment in problems


@pytest.mark.parametrize("candidate", [
    "purple river lamp morning",
    "Correct-Battery-Kettle-9",
    "tea cups on a rainy tuesday",
])
def test_policy_accepts_long_passphrases(ctx, candidate):
    """TC-02: no composition rules, so a long memorable passphrase is accepted."""
    assert passwords.password_problems(candidate, email="riya@x.example", full_name="Riya Student") == []


def test_dummy_verify_always_false(ctx):
    """T-15: the timing helper never authenticates anyone."""
    assert passwords.dummy_verify("anything") is False
