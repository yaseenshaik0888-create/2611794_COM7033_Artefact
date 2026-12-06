# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for the data access layer: parameterised SQL, scoping and efficiency (TC-20, TC-16, NFR-03)."""
import re

import pytest

from app.db import get_db, transaction
from app.repositories import cases as cases_repo
from app.repositories import clamp_page, like_pattern, placeholders
from app.repositories import users as users_repo
from app.services import crypto, workflow


@pytest.fixture
def ctx(app):
    with app.test_request_context("/"):
        yield


def _case(student_id, category="Academic"):
    with transaction("cases") as conn:
        case_id, reference = cases_repo.create_case(student_id, category, crypto.encrypt("summary"),
                                                    crypto.encrypt("description"), None)
        cases_repo.add_event(conn, case_id, student_id, "CREATED", new_value="New")
    return reference


def test_helpers_escape_and_clamp():
    assert like_pattern("50%_off\\") == "%50\\%\\_off\\\\%"
    assert clamp_page("3") == 3 and clamp_page("-5") == 1 and clamp_page("abc") == 1 and clamp_page("999999") == 10_000
    assert placeholders(3) == "?, ?, ?"


def test_references_are_random_and_well_formed():
    refs = {cases_repo.generate_reference() for _ in range(2000)}
    assert len(refs) == 2000
    assert all(re.fullmatch(r"SSC-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}", r) for r in refs)


@pytest.mark.parametrize("payload", [
    "' OR '1'='1",
    "' OR 1=1 --",
    "admin'--",
    "x'; DROP TABLE users; --",
    '" OR ""="',
])
def test_injection_strings_are_treated_as_data(ctx, people, payload):
    """TC-20 / T-05: classic SQL injection strings match nothing and do not break the query."""
    assert users_repo.get_by_email(payload) is None
    assert cases_repo.get_for_student(payload, people["ids"]["student"]) is None
    page = users_repo.list_users(search=payload)
    assert page.total == 0
    # The table is still there and intact.
    assert users_repo.get_by_id(people["ids"]["student"]) is not None


def test_search_wildcards_are_literal(ctx, people):
    """A search for '%' must not list every user."""
    assert users_repo.list_users(search="%").total == 0
    assert users_repo.list_users(search="Stu").total == 2


def test_student_scope_is_inside_the_query(ctx, people):
    """TC-16: the repository only returns a case to its owner."""
    ref = _case(people["ids"]["student"])
    assert cases_repo.get_for_student(ref, people["ids"]["student"]) is not None
    assert cases_repo.get_for_student(ref, people["ids"]["student2"]) is None


def test_staff_scope_needs_assignment_and_not_archived(ctx, people):
    """TC-17: staff only see cases assigned to them, and never archived ones."""
    ref = _case(people["ids"]["student"])
    row = cases_repo.get_by_reference(ref)
    assert cases_repo.get_for_staff(ref, people["ids"]["staff"]) is None
    with transaction("cases") as conn:
        cases_repo.set_assigned_staff(conn, row["id"], people["ids"]["staff"], "2026-12-06T10:00:00+00:00")
    assert cases_repo.get_for_staff(ref, people["ids"]["staff"]) is not None
    assert cases_repo.get_for_staff(ref, people["ids"]["staff2"]) is None
    with transaction("cases") as conn:
        cases_repo.set_status(conn, row["id"], "Closed", "2026-12-06T10:00:00+00:00")
        cases_repo.set_archived(conn, row["id"], people["ids"]["admin"], "2026-12-06T10:00:00+00:00")
    assert cases_repo.get_for_staff(ref, people["ids"]["staff"]) is None


def test_admin_list_filters(ctx, people):
    _case(people["ids"]["student"], "Academic")
    _case(people["ids"]["student2"], "Financial")
    assert cases_repo.list_all().total == 2
    assert cases_repo.list_all(category="Financial").total == 1
    assert cases_repo.list_all(assignment="unassigned").total == 2
    assert cases_repo.list_all(archived="archived").total == 0
    assert cases_repo.list_all(status="Closed").total == 0


def test_case_list_loads_names_in_one_query(ctx, people):
    """NFR-03: summarising a page of cases runs ONE users query, not one per row (no N+1)."""
    for _ in range(6):
        _case(people["ids"]["student"])
    rows = cases_repo.list_all().items
    statements = []
    get_db("users").set_trace_callback(statements.append)
    workflow.summarise_cases(rows)
    get_db("users").set_trace_callback(None)
    user_queries = [s for s in statements if "FROM users" in s]
    assert len(user_queries) == 1


def test_database_check_constraints_back_up_validation(ctx, people):
    """Defence in depth: the database itself refuses invalid values even if code were bypassed."""
    import sqlite3

    conn = get_db("cases")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO support_cases (reference, student_user_id, category, summary_enc, description_enc, "
                     "created_at, updated_at) VALUES ('SSC-TEST-TEST', 1, 'Medical', 'x', 'x', 'now', 'now')")
    ref = _case(people["ids"]["student"])
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE support_cases SET status = 'Deleted' WHERE reference = ?", (ref,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE support_cases SET is_archived = 1 WHERE reference = ?", (ref,))  # not Closed
    with pytest.raises(sqlite3.IntegrityError):
        get_db("users").execute("UPDATE users SET role = 'superuser' WHERE id = ?", (people["ids"]["student"],))
