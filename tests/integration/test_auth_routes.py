# Yaseen Shaik
# STUDENT ID-2611794

"""Integration tests for registration, login, logout and account pages (TC-01, TC-03, TC-04, TC-05, TC-13)."""
from app.repositories import users as users_repo
from tests.conftest import PASSWORD, as_user, audit_actions, raw_db


def test_public_pages_load(browser):
    for path, text in [("/", "privately and securely"), ("/privacy", "special category"),
                       ("/auth/login", "Log in"), ("/auth/register", "Create a student account")]:
        response = browser.get(path)
        assert response.status_code == 200
        assert text in response.get_data(as_text=True)


def test_register_creates_student_and_audits(app, browser):
    """TC-01: valid registration creates a student account with privacy acceptance recorded."""
    response = browser.register()
    assert response.status_code == 302 and response.headers["Location"].endswith("/auth/login")
    with app.app_context():
        row = users_repo.get_by_email("new.student@student.sscms.example")
    assert row["role"] == "student" and row["student_number"] == "S2400100"
    assert row["privacy_accepted_at"] is not None
    assert row["password_hash"].startswith("$2b$")
    assert "REGISTER" in audit_actions(app)


def test_register_ignores_injected_role(app, browser):
    """TC-03 / T-19: an extra role=admin field in the POST is ignored."""
    browser.register(role="admin", is_admin="1")
    with app.app_context():
        assert users_repo.get_by_email("new.student@student.sscms.example")["role"] == "student"


def test_duplicate_registration_is_refused_without_detail(app, browser, people):
    response = browser.register(email=people["emails"]["student"], student_number="S2400999")
    text = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "could not create an account" in text
    # The message must not reveal WHICH detail is already in use (account enumeration, T-15).
    assert "email already" not in text.lower() and "student id already" not in text.lower()
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT COUNT(*) FROM users WHERE email = ?", (people["emails"]["student"],)).fetchone()[0] == 1


def test_login_redirects_each_role_to_its_dashboard(new_browser, people):
    """TC-04: after login each role lands on its own area."""
    for role, path in [("student", "/student/"), ("staff", "/staff/"), ("admin", "/admin/")]:
        b = as_user(new_browser, people, role)
        assert b.get("/dashboard").headers["Location"].endswith(path)
        assert b.get(path).status_code == 200


def test_successful_login_is_audited_and_recorded(app, browser, people):
    browser.login(people["emails"]["staff"])
    with app.app_context():
        assert users_repo.get_by_id(people["ids"]["staff"])["last_login_at"] is not None
    assert "LOGIN_SUCCESS" in audit_actions(app)


def test_wrong_password_gives_generic_error_and_is_audited(app, browser, people):
    """TC-05: the message does not say which part was wrong."""
    response = browser.login(people["emails"]["student"], "wrong password entirely")
    text = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "The email or password is not correct" in text
    assert "LOGIN_FAILED" in audit_actions(app)
    assert browser.get("/student/").status_code == 302  # still not logged in


def test_logout_must_be_post(browser, people):
    browser.login(people["emails"]["student"])
    assert browser.get("/auth/logout").status_code == 405
    response = browser.logout()
    assert response.status_code == 302
    assert browser.get("/student/").status_code == 302


def test_change_password_flow(app, new_browser, people):
    """TC-13: current password is required; other sessions are signed out; new password works."""
    first = as_user(new_browser, people, "student")
    second = as_user(new_browser, people, "student")
    wrong = first.post("/auth/account", {"current_password": "not my password at all", "new_password": "green tree blue sky",
                                         "confirm_password": "green tree blue sky"})
    assert "current password is not correct" in wrong.get_data(as_text=True)

    ok = first.post("/auth/account", {"current_password": PASSWORD, "new_password": "green tree blue sky",
                                      "confirm_password": "green tree blue sky"})
    assert ok.status_code == 302
    assert first.get("/student/").status_code == 200        # this browser stays logged in
    assert second.get("/student/").status_code == 302       # the other session was revoked
    fresh = new_browser()
    assert fresh.login(people["emails"]["student"], PASSWORD).status_code == 200      # old password fails
    assert fresh.login(people["emails"]["student"], "green tree blue sky").status_code == 302
    assert "PASSWORD_CHANGED" in audit_actions(app)


def test_change_password_rejects_weak_or_same_password(new_browser, people):
    b = as_user(new_browser, people, "staff")
    weak = b.post("/auth/account", {"current_password": PASSWORD, "new_password": "short",
                                     "confirm_password": "short"})
    assert "at least 15" in weak.get_data(as_text=True)
    same = b.post("/auth/account", {"current_password": PASSWORD, "new_password": PASSWORD,
                                     "confirm_password": PASSWORD})
    assert "must be different" in same.get_data(as_text=True)


def test_account_page_shows_details(new_browser, people):
    text = as_user(new_browser, people, "student").get("/auth/account").get_data(as_text=True)
    assert "S2400001" in text and "Two-step verification" in text
