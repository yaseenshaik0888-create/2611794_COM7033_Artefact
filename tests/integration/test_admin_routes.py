# Yaseen Shaik
# STUDENT ID-2611794

"""Integration tests for the admin console (TC-33, TC-34, TC-35, TC-36, TC-37)."""
from tests.conftest import PASSWORD, as_user, audit_actions, raw_db


def test_dashboard_shows_service_figures(new_browser, people, assigned_case):
    admin = as_user(new_browser, people, "admin")
    text = admin.get("/admin/").get_data(as_text=True)
    assert "Service overview" in text and "Active cases by category" in text and "Recent audit events" in text


def test_assign_and_reassign(app, new_browser, people):
    """TC-33: assignment to active staff works and is recorded; reassignment keeps history."""
    student = as_user(new_browser, people, "student")
    reference = student.new_case()
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/cases/{reference}"
    first = admin.post(page + "/assign", {"staff_id": people["ids"]["staff"]}, form_page=page, follow_redirects=True)
    assert "Case assigned to Sam Staff" in first.get_data(as_text=True)
    second = admin.post(page + "/assign", {"staff_id": people["ids"]["staff2"]}, form_page=page, follow_redirects=True)
    assert "reassigned from Sam Staff to" in second.get_data(as_text=True)
    assert audit_actions(app).count("CASE_ASSIGNED") == 2
    # The student sees who is supporting them.
    assert "Kim Staff" in student.get(f"/student/cases/{reference}").get_data(as_text=True)


def test_assign_to_non_staff_is_refused(new_browser, people):
    reference = as_user(new_browser, people, "student").new_case()
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/cases/{reference}"
    for target in (people["ids"]["student2"], people["ids"]["admin2"], 99999):
        response = admin.post(page + "/assign", {"staff_id": target}, form_page=page, follow_redirects=True)
        assert "Please choose an active staff member" in response.get_data(as_text=True)


def test_archive_only_closed_cases_and_then_read_only(app, new_browser, people, assigned_case):
    """TC-34: archive needs Closed + confirmation; archived cases leave staff lists and accept no replies."""
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/cases/{assigned_case}"
    refused = admin.post(page + "/archive", {"confirm": "y"}, form_page=page, follow_redirects=True)
    assert "Only Closed cases can be archived" in refused.get_data(as_text=True)

    staff = as_user(new_browser, people, "staff")
    staff_page = f"/staff/cases/{assigned_case}"
    staff.post(staff_page + "/status", {"new_status": "Closed"}, form_page=staff_page)
    unconfirmed = admin.post(page + "/archive", {}, form_page=page, follow_redirects=True)
    assert "tick the box" in unconfirmed.get_data(as_text=True)
    done = admin.post(page + "/archive", {"confirm": "y"}, form_page=page, follow_redirects=True)
    assert "Case archived" in done.get_data(as_text=True)

    assert staff.get(staff_page).status_code == 404
    student = as_user(new_browser, people, "student")
    student_page = f"/student/cases/{assigned_case}"
    assert "Archived" in student.get(student_page).get_data(as_text=True)
    reply = student.post(student_page + "/reply", {"message": "Hello?"}, form_page=student_page, follow_redirects=True)
    assert "cannot be added" in reply.get_data(as_text=True)
    assert assigned_case in admin.get("/admin/cases?archived=archived").get_data(as_text=True)
    assert assigned_case not in admin.get("/admin/cases").get_data(as_text=True)
    assert "CASE_ARCHIVED" in audit_actions(app)


def test_create_user_then_change_role(app, new_browser, people):
    """TC-35: admin creates a staff account, then promotes it with confirmation."""
    admin = as_user(new_browser, people, "admin")
    response = admin.post("/admin/users/new", {"full_name": "New Worker", "email": "new.worker@staff.sscms.example",
                                               "role": "staff", "password": PASSWORD, "confirm_password": PASSWORD})
    assert response.status_code == 302
    user_id = int(response.headers["Location"].rsplit("/", 1)[1])
    page = f"/admin/users/{user_id}"
    no_confirm = admin.post(page + "/role", {"role": "admin"}, form_page=page, follow_redirects=True)
    assert "tick the box" in no_confirm.get_data(as_text=True)
    ok = admin.post(page + "/role", {"role": "admin", "confirm": "y"}, form_page=page, follow_redirects=True)
    assert "Role changed" in ok.get_data(as_text=True)
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()[0] == "admin"
    assert {"USER_CREATED", "ROLE_CHANGED"} <= set(audit_actions(app))


def test_deactivate_ends_sessions_and_blocks_login(app, new_browser, people):
    """TC-36: a deactivated user is logged out at once and cannot log in; reactivation restores access."""
    staff2 = as_user(new_browser, people, "staff2")
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['staff2']}"
    admin.post(page + "/status", {"active": "0", "confirm": "y"}, form_page=page)
    assert staff2.get("/staff/").status_code == 302
    assert new_browser().login(people["emails"]["staff2"]).status_code == 200
    admin.post(page + "/status", {"active": "1", "confirm": "y"}, form_page=page)
    assert new_browser().login(people["emails"]["staff2"]).status_code == 302
    assert {"ACCOUNT_DEACTIVATED", "ACCOUNT_ACTIVATED"} <= set(audit_actions(app))


def test_staff_with_open_cases_cannot_be_deactivated(new_browser, people, assigned_case):
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['staff']}"
    response = admin.post(page + "/status", {"active": "0", "confirm": "y"}, form_page=page, follow_redirects=True)
    assert "still has open cases" in response.get_data(as_text=True)


def test_unlock_locked_account(app, new_browser, people):
    for _ in range(5):
        new_browser().login(people["emails"]["student2"], "wrong password entirely")
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/users/{people['ids']['student2']}"
    assert "Locked" in admin.get(page).get_data(as_text=True)
    admin.post(page + "/unlock", {"confirm": "y"}, form_page=page)
    assert new_browser().login(people["emails"]["student2"]).status_code == 302
    assert "ACCOUNT_UNLOCKED" in audit_actions(app)


def test_user_search_and_role_filter(new_browser, people):
    admin = as_user(new_browser, people, "admin")
    text = admin.get("/admin/users?role=staff").get_data(as_text=True)
    assert "Sam Staff" in text and "Stu One" not in text
    assert "Stu Two" in admin.get("/admin/users?q=S2400002").get_data(as_text=True)


def test_audit_page_filters_and_verification(app, new_browser, people):
    """TC-37: filters work and the integrity check reports success."""
    new_browser().login(people["emails"]["student"], "wrong password entirely")
    admin = as_user(new_browser, people, "admin")
    filtered = admin.get("/admin/audit?action=LOGIN_FAILED").get_data(as_text=True)
    assert "LOGIN_FAILED" in filtered and "LOGIN_SUCCESS</td>" not in filtered
    by_user = admin.get(f"/admin/audit?user={people['ids']['admin']}&outcome=SUCCESS&from=2000-01-01&to=2999-12-31")
    assert by_user.status_code == 200
    verified = admin.post("/admin/audit/verify", form_page="/admin/audit", follow_redirects=True)
    assert "Audit log integrity verified" in verified.get_data(as_text=True)
    assert "AUDIT_VERIFIED" in audit_actions(app)


def test_audit_verification_reports_tampering(app, new_browser, people):
    admin = as_user(new_browser, people, "admin")
    with raw_db(app, "audit") as conn:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("UPDATE audit_log SET details = 'edited' WHERE id = 1")
    response = admin.post("/admin/audit/verify", form_page="/admin/audit", follow_redirects=True)
    assert "integrity check FAILED at entry 1" in response.get_data(as_text=True)
