# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Repudiation: denying an action (threats T-08, T-09)."""
from app.services import audit
from tests.conftest import as_user, raw_db

REQUIRED_ACTIONS = {
    "REGISTER", "LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT", "CASE_CREATED", "CASE_VIEWED",
    "CASE_ASSIGNED", "CASE_STATUS_CHANGED", "CASE_NOTE_ADDED", "CASE_MESSAGE_ADDED", "CASE_ARCHIVED",
    "ROLE_CHANGED", "ACCESS_DENIED", "USER_CREATED",
}


def _full_scenario(new_browser, people):
    b = new_browser()
    b.register(student_number="S2400777", email="audit.trail@student.sscms.example")
    for _ in range(5):
        new_browser().login(people["emails"]["student2"], "not the right password")
    student = as_user(new_browser, people, "student")
    reference = student.new_case(summary="Audit trail case", description="SECRET-CASE-TEXT for audit checks")
    student.get(f"/student/cases/{reference}")
    student.get("/admin/")
    student.logout()
    admin = as_user(new_browser, people, "admin")
    admin_page = f"/admin/cases/{reference}"
    admin.post(admin_page + "/assign", {"staff_id": people["ids"]["staff"]}, form_page=admin_page)
    admin.post("/admin/users/new", {"full_name": "Audit Staff", "email": "audit.staff@staff.sscms.example",
                                    "role": "staff", "password": "purple river lamp morning",
                                    "confirm_password": "purple river lamp morning"})
    page = f"/admin/users/{people['ids']['staff2']}"
    admin.post(page + "/role", {"role": "admin", "confirm": "y"}, form_page=page)
    staff = as_user(new_browser, people, "staff")
    staff_page = f"/staff/cases/{reference}"
    staff.post(staff_page + "/note", {"note": "SECRET-NOTE-TEXT"}, form_page=staff_page)
    staff.post(staff_page + "/message", {"message": "SECRET-MESSAGE-TEXT"}, form_page=staff_page)
    staff.post(staff_page + "/status", {"new_status": "Closed"}, form_page=staff_page)
    admin.post(admin_page + "/archive", {"confirm": "y"}, form_page=admin_page)
    return reference


def test_every_important_action_is_audited_with_actor_time_ip_and_outcome(app, new_browser, people):
    """TC-27 / T-08: who did what, when, from where and with what result."""
    reference = _full_scenario(new_browser, people)
    with raw_db(app, "audit") as conn:
        rows = conn.execute("SELECT action, actor_user_id, actor_role, occurred_at, ip_address, outcome, target_ref "
                            "FROM audit_log").fetchall()
    actions = {row[0] for row in rows}
    assert REQUIRED_ACTIONS <= actions, REQUIRED_ACTIONS - actions
    for action, actor, role, when, ip, outcome, _target in rows:
        assert when and ip == "127.0.0.1" and outcome in ("SUCCESS", "FAILURE", "DENIED")
        if action.startswith("CASE_"):
            assert actor is not None and role in ("student", "staff", "admin")
    case_rows = [r for r in rows if r[6] == reference]
    assert {"CASE_CREATED", "CASE_ASSIGNED", "CASE_NOTE_ADDED", "CASE_ARCHIVED"} <= {r[0] for r in case_rows}


def test_audit_log_never_contains_case_content(app, new_browser, people):
    """Data minimisation: the log proves what happened without copying special category data."""
    _full_scenario(new_browser, people)
    with raw_db(app, "audit") as conn:
        dump = " ".join(str(v) for row in conn.execute("SELECT * FROM audit_log") for v in row)
    for secret in ("SECRET-CASE-TEXT", "SECRET-NOTE-TEXT", "SECRET-MESSAGE-TEXT", "purple river"):
        assert secret not in dump


def test_case_history_records_the_actor_of_every_event(app, new_browser, people):
    _full_scenario(new_browser, people)
    with raw_db(app, "cases") as conn:
        events = conn.execute("SELECT event_type, actor_user_id, created_at FROM case_events").fetchall()
    assert events and all(actor and created for _, actor, created in events)


def test_chain_is_valid_after_a_busy_scenario(app, new_browser, people):
    _full_scenario(new_browser, people)
    with app.app_context():
        valid, checked, bad = audit.verify_chain()
    assert valid and checked > 20 and bad is None


def test_failed_login_for_unknown_email_is_masked(app, new_browser):
    new_browser().login("someone.unknown@student.sscms.example", "anything at all here")
    with raw_db(app, "audit") as conn:
        target = conn.execute("SELECT target_ref FROM audit_log WHERE action = 'LOGIN_FAILED'").fetchone()[0]
    assert target == "s***@student.sscms.example"
