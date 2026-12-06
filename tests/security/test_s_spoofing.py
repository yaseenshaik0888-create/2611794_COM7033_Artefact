# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Spoofing: pretending to be another user (threats T-01, T-02, T-04, T-15, T-22)."""
import re
import time

import pyotp
from cryptography.fernet import Fernet

from app import create_app
from app.repositories import users as users_repo
from app.services import crypto, passwords
from tests.conftest import PASSWORD, Browser, as_user, audit_actions, make_app, raw_db


def test_lockout_after_five_failures_blocks_even_the_right_password(app, new_browser, people):
    """TC-06 / T-01: 5 wrong passwords lock the account; the right password is then refused too."""
    attacker = new_browser()
    for _ in range(5):
        attacker.login(people["emails"]["student"], "guess number one two three")
    assert "ACCOUNT_LOCKED" in audit_actions(app)
    owner = new_browser()
    response = owner.login(people["emails"]["student"])
    assert response.status_code == 200 and "not correct" in response.get_data(as_text=True)
    assert owner.get("/student/").status_code == 302


def test_lock_is_time_limited(app, new_browser, people):
    """T-18: the lock expires by itself, so an attacker cannot lock a student out for ever."""
    for _ in range(5):
        new_browser().login(people["emails"]["student"], "guess number one two three")
    with raw_db(app, "users") as conn:
        conn.execute("UPDATE users SET locked_until = '2000-01-01T00:00:00+00:00' WHERE id = ?",
                     (people["ids"]["student"],))
    assert new_browser().login(people["emails"]["student"]).status_code == 302


def test_login_rate_limit_returns_429(tmp_path):
    """TC-07 / T-01, T-17: more than 10 login POSTs a minute from one address are refused."""
    app = make_app(tmp_path, RATELIMIT_ENABLED=True)
    b = Browser(app.test_client())
    token = b.token("/auth/login")
    codes = [b.client.post("/auth/login", data={"csrf_token": token, "email": "x@y.example",
                                                "password": "wrong password here"}).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10
    assert codes[10] == 429
    assert "Too many requests" in b.client.post("/auth/login", data={"csrf_token": token}).get_data(as_text=True)


def test_unknown_email_and_wrong_password_look_the_same(app, new_browser, people, monkeypatch):
    """TC-08 / T-15: same message for unknown accounts, and the dummy bcrypt check runs for timing."""
    calls = []
    monkeypatch.setattr(passwords, "dummy_verify", lambda pw: calls.append(pw) or False)
    unknown = new_browser().login("nobody.here@student.sscms.example", "some password value")
    wrong = new_browser().login(people["emails"]["student"], "some password value")
    assert unknown.status_code == wrong.status_code == 200
    message = "The email or password is not correct"
    assert message in unknown.get_data(as_text=True) and message in wrong.get_data(as_text=True)
    assert calls == ["some password value"]


def test_session_cookie_flags_in_development(browser, people):
    """TC-09 / T-02: HttpOnly and SameSite=Lax are always set."""
    response = browser.login(people["emails"]["student"])
    cookie = response.headers.get("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_session_cookie_flags_in_production(tmp_path):
    """TC-09: in production the cookie is Secure and uses the __Host- prefix; HSTS is sent."""
    app = create_app("production", {"DATA_DIR": str(tmp_path), "SECRET_KEY": "s" * 48, "AUDIT_HMAC_KEY": "a" * 48,
                                    "FIELD_ENCRYPTION_KEYS": [Fernet.generate_key().decode()]})
    with app.app_context():
        users_repo.create_user("p@staff.sscms.example", "Prod User", "staff", passwords.hash_password(PASSWORD))
    client = app.test_client()
    assert client.get("/auth/login").status_code == 302  # plain http is redirected to https
    page = client.get("/auth/login", base_url="https://localhost")
    assert "max-age=31536000" in page.headers.get("Strict-Transport-Security", "")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    # Over HTTPS Flask-WTF also checks that the Referer is our own site (strict CSRF mode).
    response = client.post("/auth/login", base_url="https://localhost",
                           headers={"Referer": "https://localhost/auth/login"},
                           data={"csrf_token": csrf, "email": "p@staff.sscms.example", "password": PASSWORD})
    cookie = response.headers.get("Set-Cookie")
    assert response.status_code == 302
    assert cookie.startswith("__Host-sscms_session=")
    for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
        assert flag in cookie
    assert "Domain=" not in cookie
    # Without a same-site Referer the same POST is refused (extra CSRF layer in production).
    refused = client.post("/auth/login", base_url="https://localhost", headers={"Referer": "https://evil.example/"},
                          data={"csrf_token": csrf, "email": "p@staff.sscms.example", "password": PASSWORD})
    assert refused.status_code == 400


def test_session_is_renewed_at_login(browser, people):
    """TC-10 / T-02: values planted in the session before login do not survive login (fixation)."""
    browser.get("/auth/login")
    with browser.client.session_transaction() as sess:
        sess["planted_by_attacker"] = "yes"
    browser.login(people["emails"]["student"])
    with browser.client.session_transaction() as sess:
        assert "planted_by_attacker" not in sess
        assert "_user_id" in sess and "login_at" in sess


def test_idle_timeout_logs_out(app, new_browser, people):
    """TC-11 / T-02: after 15 minutes without activity the session ends and is audited."""
    b = as_user(new_browser, people, "student")
    with b.client.session_transaction() as sess:
        sess["last_active"] = time.time() - 16 * 60
    response = b.get("/student/")
    assert response.status_code == 302 and "/auth/login" in response.headers["Location"]
    assert b.get("/student/").status_code == 302
    assert "SESSION_EXPIRED" in audit_actions(app)


def test_absolute_timeout_logs_out(new_browser, people):
    b = as_user(new_browser, people, "staff")
    with b.client.session_transaction() as sess:
        sess["login_at"] = time.time() - 9 * 3600
    assert b.get("/staff/").status_code == 302


def test_stolen_cookie_stops_working_after_logout(new_browser, people):
    """TC-12 / T-02: logout increases the session version, so a copied cookie is useless."""
    victim = as_user(new_browser, people, "student")
    stolen = victim.client.get_cookie("sscms_session").value
    attacker = new_browser()
    attacker.client.set_cookie("sscms_session", stolen)
    assert attacker.get("/student/").status_code == 200   # replay works while the victim is logged in
    victim.logout()
    assert attacker.get("/student/").status_code == 302   # ...and stops once the victim logs out


def test_open_redirect_is_blocked(browser, people):
    """TC-38 / T-04: an external next= URL is ignored after login."""
    token = browser.token("/auth/login?next=https://evil.example/phish")
    response = browser.client.post("/auth/login?next=https://evil.example/phish",
                                   data={"csrf_token": token, "email": people["emails"]["student"], "password": PASSWORD})
    assert response.headers["Location"] == "/dashboard"


def test_local_next_is_followed(browser, people):
    token = browser.token("/auth/login?next=/student/cases/new")
    response = browser.client.post("/auth/login?next=/student/cases/new",
                                   data={"csrf_token": token, "email": people["emails"]["student"], "password": PASSWORD})
    assert response.headers["Location"] == "/student/cases/new"


def _stay_in_one_totp_window(seconds_needed=12):
    """TOTP codes change every 30 seconds. The replay test needs the set-up code and the 'reused'
    code to come from the same window, so wait for a fresh window if too little time is left.
    Without this the test failed now and then when the window rolled over mid-test."""
    remaining = 30 - (time.time() % 30)
    if remaining < seconds_needed:
        time.sleep(remaining + 0.5)


def _enable_mfa(app, b, user_id):
    _stay_in_one_totp_window()
    b.get("/auth/mfa/setup")
    with app.app_context():
        secret = crypto.decrypt(users_repo.get_by_id(user_id)["mfa_secret_enc"])
    b.post("/auth/mfa/setup", {"code": pyotp.TOTP(secret).now()})
    return secret


def test_mfa_login_needs_a_valid_fresh_code(app, new_browser, people):
    """TC-40 / T-22: with two-step on, the password alone does not log in; codes cannot be replayed."""
    b = as_user(new_browser, people, "admin")
    secret = _enable_mfa(app, b, people["ids"]["admin"])
    assert "MFA_ENABLED" in audit_actions(app)

    c = new_browser()
    assert c.login(people["emails"]["admin"]).headers["Location"] == "/auth/mfa"
    assert c.get("/admin/").status_code == 302                         # not logged in yet
    wrong = c.post("/auth/mfa", {"code": "000000"})
    assert "not correct" in wrong.get_data(as_text=True)
    used = pyotp.TOTP(secret).now()                                     # already used at set-up
    assert "already been used" in c.post("/auth/mfa", {"code": used}).get_data(as_text=True)
    fresh = pyotp.TOTP(secret).at(time.time() + 30)
    assert c.post("/auth/mfa", {"code": fresh}).status_code == 302
    assert c.get("/admin/").status_code == 200
    assert "MFA_FAILED" in audit_actions(app)


def test_mfa_pending_step_expires(app, new_browser, people):
    b = as_user(new_browser, people, "staff")
    _enable_mfa(app, b, people["ids"]["staff"])
    c = new_browser()
    c.login(people["emails"]["staff"])
    with c.client.session_transaction() as sess:
        sess["mfa_started"] = time.time() - 600
    assert c.get("/auth/mfa").headers["Location"].endswith("/auth/login")


def test_admins_can_be_forced_to_use_mfa(tmp_path):
    """SR-18: with REQUIRE_ADMIN_MFA on, an admin without two-step can only reach the set-up page."""
    app = make_app(tmp_path, REQUIRE_ADMIN_MFA=True)
    with app.app_context():
        users_repo.create_user("a@staff.sscms.example", "Admin Person", "admin", passwords.hash_password(PASSWORD))
    b = Browser(app.test_client())
    b.login("a@staff.sscms.example")
    assert b.get("/admin/").headers["Location"].endswith("/auth/mfa/setup")
    assert b.get("/auth/mfa/setup").status_code == 200


def test_disabling_mfa_needs_password_and_code(app, new_browser, people):
    b = as_user(new_browser, people, "staff")
    secret = _enable_mfa(app, b, people["ids"]["staff"])
    failed = b.post("/auth/mfa/disable", {"password": "wrong password value", "code": "123456"},
                    form_page="/auth/account", follow_redirects=True)
    assert "was not turned off" in failed.get_data(as_text=True)
    ok = b.post("/auth/mfa/disable", {"password": PASSWORD, "code": pyotp.TOTP(secret).at(time.time() + 30)},
                form_page="/auth/account", follow_redirects=True)
    assert "turned off" in ok.get_data(as_text=True)
    with app.app_context():
        assert users_repo.get_by_id(people["ids"]["staff"])["mfa_enabled"] == 0
