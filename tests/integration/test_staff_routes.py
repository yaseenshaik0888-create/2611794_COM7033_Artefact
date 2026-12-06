# Yaseen Shaik
# STUDENT ID-2611794

"""Integration tests for the staff workspace (TC-31)."""
from tests.conftest import as_user, audit_actions, raw_db


def test_staff_dashboard_lists_only_assigned_cases(new_browser, people, assigned_case):
    staff = as_user(new_browser, people, "staff")
    other = as_user(new_browser, people, "staff2")
    assert assigned_case in staff.get("/staff/").get_data(as_text=True)
    assert assigned_case not in other.get("/staff/").get_data(as_text=True)


def test_status_filter_uses_allow_list(new_browser, people, assigned_case):
    staff = as_user(new_browser, people, "staff")
    assert assigned_case in staff.get("/staff/?status=New").get_data(as_text=True)
    assert assigned_case not in staff.get("/staff/?status=Closed").get_data(as_text=True)
    # An unknown filter value is ignored instead of being passed on.
    assert assigned_case in staff.get("/staff/?status=New' OR '1'='1").get_data(as_text=True)


def test_full_staff_workflow(app, new_browser, people, assigned_case):
    """TC-31: status change, internal note, message and priority are saved, shown and audited."""
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    assert "Status changed to In Progress" in staff.post(page + "/status", {"new_status": "In Progress"},
                                                         form_page=page, follow_redirects=True).get_data(as_text=True)
    staff.post(page + "/note", {"note": "Spoke to the exams office."}, form_page=page)
    staff.post(page + "/message", {"message": "We have contacted the exams office for you."}, form_page=page)
    staff.post(page + "/priority", {"priority": "Urgent"}, form_page=page)

    text = staff.get(page).get_data(as_text=True)
    assert "Spoke to the exams office." in text
    assert "We have contacted the exams office for you." in text
    assert "Priority changed from Normal to" in text
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status, priority FROM support_cases").fetchone() == ("In Progress", "Urgent")
        events = [r[0] for r in conn.execute("SELECT event_type FROM case_events ORDER BY id")]
    assert events == ["CREATED", "ASSIGNED", "STATUS_CHANGED", "MESSAGE", "PRIORITY_CHANGED"]
    for action in ("CASE_STATUS_CHANGED", "CASE_NOTE_ADDED", "CASE_MESSAGE_ADDED", "CASE_PRIORITY_CHANGED"):
        assert action in audit_actions(app)


def test_status_not_offered_is_refused_and_unchanged(app, new_browser, people, assigned_case):
    """T-06: posting a status that the workflow does not allow changes nothing."""
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    response = staff.post(page + "/status", {"new_status": "New"}, form_page=page, follow_redirects=True)
    assert "Status not changed" in response.get_data(as_text=True)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status FROM support_cases").fetchone()[0] == "New"


def test_priority_same_value_and_invalid_value(new_browser, people, assigned_case):
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    same = staff.post(page + "/priority", {"priority": "Normal"}, form_page=page, follow_redirects=True)
    assert "already set" in same.get_data(as_text=True)
    bad = staff.post(page + "/priority", {"priority": "Critical"}, form_page=page, follow_redirects=True)
    assert "Priority not changed" in bad.get_data(as_text=True)


def test_reopen_closed_case(app, new_browser, people, assigned_case):
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    staff.post(page + "/status", {"new_status": "Closed"}, form_page=page)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT closed_at FROM support_cases").fetchone()[0] is not None
    staff.post(page + "/status", {"new_status": "In Progress"}, form_page=page)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status, closed_at FROM support_cases").fetchone() == ("In Progress", None)
