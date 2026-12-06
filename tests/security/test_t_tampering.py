# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Tampering: changing data or requests (threats T-03, T-05, T-06, T-07)."""
import pytest

from tests.conftest import PASSWORD, as_user, raw_db


@pytest.mark.parametrize("path, data", [
    ("/auth/login", {"email": "x@y.example", "password": "whatever value"}),
    ("/auth/register", {"student_number": "S2400555"}),
    ("/student/cases/new", {"category": "Academic", "summary": "x", "description": "y"}),
])
def test_post_without_csrf_token_is_rejected(new_browser, people, path, data):
    """TC-19 / T-03: a form posted without the token (as a forged cross-site request would be) gets 400."""
    b = as_user(new_browser, people, "student") if path.startswith("/student") else new_browser()
    response = b.client.post(path, data=data)
    assert response.status_code == 400
    assert "Form expired or invalid" in response.get_data(as_text=True)


def test_csrf_protects_privileged_admin_action(app, new_browser, people):
    """TC-19: a forged 'make this user admin' request with a wrong token changes nothing."""
    admin = as_user(new_browser, people, "admin")
    target = people["ids"]["staff2"]
    response = admin.client.post(f"/admin/users/{target}/role",
                                 data={"role": "admin", "confirm": "y", "csrf_token": "forged-token"})
    assert response.status_code == 400
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT role FROM users WHERE id = ?", (target,)).fetchone()[0] == "staff"


def test_token_from_another_session_is_rejected(new_browser, people):
    """TC-19: tokens are bound to the session, so an attacker's own token is not accepted."""
    attacker = as_user(new_browser, people, "student2")
    attacker_token = attacker.token("/student/cases/new")
    victim = as_user(new_browser, people, "student")
    response = victim.client.post("/student/cases/new", data={"csrf_token": attacker_token, "category": "Other",
                                                              "summary": "Forged", "description": "Forged request text"})
    assert response.status_code == 400


@pytest.mark.parametrize("payload", ["' OR '1'='1' --", "admin'--", "\" OR \"\"=\"", "x' UNION SELECT password_hash FROM users --"])
def test_sql_injection_in_login_does_not_bypass(new_browser, people, payload):
    """TC-20 / T-05: injection strings in the login form never authenticate."""
    b = new_browser()
    response = b.login(payload, payload)
    assert response.status_code == 200
    assert b.get("/student/").status_code == 302


def test_sql_injection_in_urls_and_filters(new_browser, people, assigned_case):
    """TC-20: injection in path parameters and query filters is harmless."""
    admin = as_user(new_browser, people, "admin")
    assert admin.get("/admin/cases/SSC-AAAA-BBBB' OR '1'='1").status_code == 404
    assert admin.get("/admin/users?q=' OR 1=1 --").status_code == 200
    assert "No accounts match" in admin.get("/admin/users?q=' OR 1=1 --").get_data(as_text=True)
    assert admin.get("/admin/cases?status=New' OR '1'='1&category=x' --&assigned=1 OR 1=1").status_code == 200
    assert admin.get("/admin/audit?action=LOGIN_SUCCESS' OR '1'='1&user=1 OR 1=1&from=2020-01-01'--").status_code == 200
    student = as_user(new_browser, people, "student2")
    assert student.get(f"/student/cases/{assigned_case}' OR '1'='1").status_code == 404


def test_extra_fields_cannot_set_protected_case_values(app, new_browser, people):
    """T-06 (mass assignment): status, owner or assignment cannot be chosen by the student."""
    student = as_user(new_browser, people, "student")
    student.post("/student/cases/new", {"category": "Academic", "summary": "Normal request",
                                        "description": "A perfectly normal request text.", "status": "Closed",
                                        "assigned_staff_id": people["ids"]["staff"], "student_user_id": 999,
                                        "is_archived": "1", "priority": "Urgent"})
    with raw_db(app, "cases") as conn:
        row = conn.execute("SELECT status, assigned_staff_id, student_user_id, is_archived, priority "
                           "FROM support_cases").fetchone()
    assert row == ("New", None, people["ids"]["student"], 0, "Normal")


def test_student_cannot_post_to_staff_endpoints(app, new_browser, people, assigned_case):
    """T-06 / T-20: a student sending the staff status form directly is refused and nothing changes."""
    student = as_user(new_browser, people, "student")
    token = student.token("/student/")
    response = student.client.post(f"/staff/cases/{assigned_case}/status",
                                   data={"csrf_token": token, "new_status": "Closed"})
    assert response.status_code == 403
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status FROM support_cases").fetchone()[0] == "New"


def test_sensitive_fields_are_encrypted_at_rest(app, new_browser, people, assigned_case):
    """TC-24 / T-07, T-12: reading the database files directly shows only ciphertext."""
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    staff.post(page + "/note", {"note": "PLAINTEXT-NOTE-MARKER"}, form_page=page)
    staff.post(page + "/message", {"message": "PLAINTEXT-MESSAGE-MARKER"}, form_page=page)

    data_dir = app.config["DATA_DIR"]
    from pathlib import Path

    raw_cases = (Path(data_dir) / "cases.db").read_bytes() + \
        ((Path(data_dir) / "cases.db-wal").read_bytes() if (Path(data_dir) / "cases.db-wal").exists() else b"")
    for marker in (b"Exam stress", b"very stressed", b"PLAINTEXT-NOTE-MARKER", b"PLAINTEXT-MESSAGE-MARKER"):
        assert marker not in raw_cases
    with raw_db(app, "cases") as conn:
        values = conn.execute("SELECT summary_enc, description_enc FROM support_cases").fetchone()
        values += conn.execute("SELECT body_enc FROM case_notes").fetchone()
        values += conn.execute("SELECT message_enc FROM case_events WHERE message_enc IS NOT NULL").fetchone()
    assert all(v.startswith("gAAAAA") for v in values)
    with raw_db(app, "users") as conn:
        hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users")]
    assert all(h.startswith("$2b$") for h in hashes)
    raw_users = (Path(data_dir) / "users.db").read_bytes()
    assert PASSWORD.encode() not in raw_users


def test_case_database_alone_does_not_identify_students(app, new_browser, people, assigned_case):
    """SR-12: cases.db holds no names, emails or student numbers (pseudonymisation by separation)."""
    from pathlib import Path

    raw = (Path(app.config["DATA_DIR"]) / "cases.db").read_bytes()
    for identifier in (b"Stu One", b"stu.one@", b"S2400001"):
        assert identifier not in raw
