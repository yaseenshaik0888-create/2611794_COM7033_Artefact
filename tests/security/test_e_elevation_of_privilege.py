# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Elevation of privilege (threats T-19, T-20, T-21, T-22)."""
import pytest

from tests.conftest import as_user, audit_actions, raw_db

PUBLIC_ENDPOINTS = {"static", "main.index", "main.privacy", "auth.login", "auth.register", "auth.mfa_verify"}
SAMPLE_VALUES = {"reference": "SSC-2222-3333", "user_id": 1}


def _routes(app):
    for rule in app.url_map.iter_rules():
        if rule.endpoint in PUBLIC_ENDPOINTS:
            continue
        url = rule.build(SAMPLE_VALUES, append_unknown=False)[1] if rule.arguments else rule.rule
        yield rule, url


def test_every_protected_route_needs_login(app, browser):
    """TC-14 / T-20 (complete mediation): walk the whole URL map as an anonymous user.

    New routes are checked automatically, so a developer cannot forget the login check.
    """
    token = browser.token("/auth/login")
    checked = 0
    for rule, url in _routes(app):
        if "GET" in rule.methods:
            response = browser.client.get(url)
        else:
            response = browser.client.post(url, data={"csrf_token": token})
        assert response.status_code == 302, f"{rule.endpoint} answered {response.status_code}"
        assert "/auth/login" in response.headers["Location"], rule.endpoint
        checked += 1
    assert checked >= 20


@pytest.mark.parametrize("role, forbidden_prefixes", [
    ("student", ("/staff", "/admin")),
    ("staff", ("/student", "/admin")),
    ("admin", ("/student", "/staff")),
])
def test_role_areas_are_closed_to_other_roles(app, new_browser, people, role, forbidden_prefixes):
    """TC-15 / T-20: every route of another role's area returns 403 and is audited."""
    b = as_user(new_browser, people, role)
    token = b.token("/auth/account")
    tried = 0
    for rule, url in _routes(app):
        if not url.startswith(forbidden_prefixes):
            continue
        response = b.client.get(url) if "GET" in rule.methods else b.client.post(url, data={"csrf_token": token})
        assert response.status_code == 403, f"{role} reached {rule.endpoint}"
        tried += 1
    assert tried > 0
    assert "ACCESS_DENIED" in audit_actions(app)


def test_registration_cannot_create_privileged_account(app, browser):
    """TC-03 / T-19: hidden role fields in the registration POST are ignored."""
    browser.register(role="admin", is_staff="1", session_version="99")
    with raw_db(app, "users") as conn:
        role, version = conn.execute("SELECT role, session_version FROM users").fetchone()
    assert role == "student" and version == 1


def test_staff_cannot_use_admin_actions(app, new_browser, people, assigned_case):
    """T-20: a staff member posting to admin endpoints (assign, archive, role change) is refused."""
    staff = as_user(new_browser, people, "staff")
    token = staff.token("/staff/")
    for path, data in ((f"/admin/cases/{assigned_case}/assign", {"staff_id": people["ids"]["staff2"]}),
                       (f"/admin/cases/{assigned_case}/archive", {"confirm": "y"}),
                       (f"/admin/users/{people['ids']['staff']}/role", {"role": "admin", "confirm": "y"})):
        assert staff.client.post(path, data={"csrf_token": token, **data}).status_code == 403
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT role FROM users WHERE id = ?", (people["ids"]["staff"],)).fetchone()[0] == "staff"


def test_admin_cannot_raise_or_change_own_privileges(new_browser, people):
    """SR-18: separation of duties, another admin must make the change."""
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['admin']}"
    response = admin.post(page + "/role", {"role": "staff", "confirm": "y"}, form_page=page, follow_redirects=True)
    assert "cannot change their own role" in response.get_data(as_text=True)


def test_promoting_a_student_is_refused(app, new_browser, people):
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['student']}"
    response = admin.post(page + "/role", {"role": "admin", "confirm": "y"}, form_page=page, follow_redirects=True)
    assert "Student accounts cannot be given" in response.get_data(as_text=True)
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT role FROM users WHERE id = ?", (people["ids"]["student"],)).fetchone()[0] == "student"


def test_role_change_takes_effect_immediately(new_browser, people):
    """T-20: when an admin is demoted, their open admin session stops working at once."""
    demoted = as_user(new_browser, people, "admin2")
    assert demoted.get("/admin/").status_code == 200
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['admin2']}"
    admin.post(page + "/role", {"role": "staff", "confirm": "y"}, form_page=page)
    assert demoted.get("/admin/").status_code == 302   # session revoked, must log in again
    again = as_user(new_browser, people, "admin2")
    assert again.get("/admin/").status_code == 403    # and now only has staff rights
