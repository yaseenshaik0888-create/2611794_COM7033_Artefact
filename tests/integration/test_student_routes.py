# Yaseen Shaik
# STUDENT ID-2611794

"""Integration tests for the student portal (TC-29, TC-30, TC-32)."""
from tests.conftest import as_user, audit_actions, raw_db


def test_submit_case_creates_new_case_with_history(app, new_browser, people):
    """TC-29: a submitted case is New, unassigned, listed on the dashboard and audited."""
    student = as_user(new_browser, people, "student")
    reference = student.new_case(summary="Library fine query", description="I was charged a fine for a book I returned.")
    page = student.get(f"/student/cases/{reference}").get_data(as_text=True)
    assert "Library fine query" in page and "Not yet assigned" in page and "Request submitted" in page
    dashboard = student.get("/student/").get_data(as_text=True)
    assert reference in dashboard and "New" in dashboard
    with raw_db(app, "cases") as conn:
        status, staff = conn.execute("SELECT status, assigned_staff_id FROM support_cases").fetchone()
    assert status == "New" and staff is None
    assert "CASE_CREATED" in audit_actions(app)


def test_special_category_needs_consent_through_the_route(app, new_browser, people):
    """TC-30: without consent nothing is stored; with consent the time is recorded."""
    student = as_user(new_browser, people, "student")
    response = student.post("/student/cases/new", {"category": "Disability", "summary": "Adjustments",
                                                   "description": "I need adjustments for my exams please."})
    assert response.status_code == 200 and "Consent is needed" in response.get_data(as_text=True)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT COUNT(*) FROM support_cases").fetchone()[0] == 0
    reference = student.new_case(category="Disability", consent=True)
    assert "Consent given" in student.get(f"/student/cases/{reference}").get_data(as_text=True)


def test_validation_errors_are_shown_and_values_kept(new_browser, people):
    student = as_user(new_browser, people, "student")
    response = student.post("/student/cases/new", {"category": "Academic", "summary": "Kept summary",
                                                   "description": "too short"})
    text = response.get_data(as_text=True)
    assert "Field must be between 20 and 4000 characters long." in text
    assert 'value="Kept summary"' in text


def test_student_reply_moves_awaiting_case_back_to_in_progress(app, new_browser, people, assigned_case):
    """TC-32: a reply while Awaiting Student moves the case to In Progress."""
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    staff.post(page + "/status", {"new_status": "Awaiting Student"}, form_page=page)
    student = as_user(new_browser, people, "student")
    student_page = f"/student/cases/{assigned_case}"
    response = student.post(student_page + "/reply", {"message": "Here is the extra information."},
                            form_page=student_page, follow_redirects=True)
    assert "back In Progress" in response.get_data(as_text=True)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status FROM support_cases").fetchone()[0] == "In Progress"


def test_reply_refused_on_closed_case(new_browser, people, assigned_case):
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    staff.post(page + "/status", {"new_status": "Closed"}, form_page=page)
    student = as_user(new_browser, people, "student")
    student_page = f"/student/cases/{assigned_case}"
    text = student.get(student_page).get_data(as_text=True)
    assert "This case is closed" in text
    response = student.post(student_page + "/reply", {"message": "One more thing"}, form_page=student_page,
                            follow_redirects=True)
    assert "cannot be added" in response.get_data(as_text=True)


def test_empty_reply_is_rejected(new_browser, people, assigned_case):
    student = as_user(new_browser, people, "student")
    page = f"/student/cases/{assigned_case}"
    response = student.post(page + "/reply", {"message": ""}, form_page=page, follow_redirects=True)
    assert "Message not sent" in response.get_data(as_text=True)


def test_dashboard_paginates(new_browser, people):
    student = as_user(new_browser, people, "student")
    for i in range(16):
        student.new_case(summary=f"Request number {i:02d}")
    first = student.get("/student/").get_data(as_text=True)
    second = student.get("/student/?page=2").get_data(as_text=True)
    assert "Page 1 of 2" in first and "Next" in first
    assert "Page 2 of 2" in second and "Request number 00" in second
