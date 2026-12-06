# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for the case workflow rules (TC-28)."""
import pytest

from app.models import STATUSES
from app.services import workflow


@pytest.mark.parametrize("old, new, allowed", [
    ("New", "In Progress", True),
    ("New", "Awaiting Student", True),
    ("New", "Closed", True),
    ("In Progress", "Awaiting Student", True),
    ("In Progress", "Closed", True),
    ("Awaiting Student", "In Progress", True),
    ("Awaiting Student", "Closed", True),
    ("Closed", "In Progress", True),
    ("In Progress", "New", False),
    ("Closed", "New", False),
    ("Closed", "Awaiting Student", False),
    ("New", "New", False),
    ("New", "Archived", False),
    ("New", "Deleted", False),
])
def test_transition_table(old, new, allowed):
    """TC-28: only the documented transitions are allowed (Design Document, section 4)."""
    assert workflow.can_transition(old, new) is allowed


def test_every_status_has_a_next_step_and_order_follows_scenario():
    for status in STATUSES:
        options = workflow.allowed_next_statuses(status)
        assert options, f"{status} would be a dead end"
        assert options == [s for s in STATUSES if s in options]


@pytest.mark.parametrize("reference, valid", [
    ("SSC-7K2M-Q9XD", True),
    ("SSC-2222-ZZZZ", True),
    ("ssc-7k2m-q9xd", False),  # callers upper-case before checking
    ("SSC-7K2M-Q9X", False),
    ("SSC-0000-1111", False),  # 0 and 1 are not in the alphabet
    ("SSC-7K2M-Q9XD' OR '1'='1", False),
    ("../../etc/passwd", False),
    ("", False),
    (None, False),
])
def test_reference_format(reference, valid):
    assert workflow.is_valid_reference(reference) is valid


def test_get_case_for_user_rejects_malformed_reference_without_query(app, people):
    """Bad references are refused before any SQL runs."""
    from app.models import User
    from app.repositories import users as users_repo

    with app.app_context():
        student = User(users_repo.get_by_id(people["ids"]["student"]))
        assert workflow.get_case_for_user(student, "'; DROP TABLE support_cases; --") is None
