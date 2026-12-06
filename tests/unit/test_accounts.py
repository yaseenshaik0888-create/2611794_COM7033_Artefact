# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for account management rules and admin workflow rules (TC-33, TC-34, TC-35, TC-36)."""
import pytest

from app.models import User
from app.repositories import users as users_repo
from app.services import accounts, workflow


@pytest.fixture
def ctx(app, people):
    with app.test_request_context("/"):
        load = lambda role: User(users_repo.get_by_id(people["ids"][role]))  # noqa: E731
        yield load, people["ids"]


def test_admin_cannot_change_own_role_or_status(ctx):
    load, ids = ctx
    admin = load("admin")
    with pytest.raises(accounts.AccountError):
        accounts.change_role(admin, ids["admin"], "staff")
    with pytest.raises(accounts.AccountError):
        accounts.set_active(admin, ids["admin"], False)


def test_students_cannot_be_promoted(ctx):
    """TC-35 / T-19: a student account never gains staff or admin rights."""
    load, ids = ctx
    with pytest.raises(accounts.AccountError, match="Student accounts"):
        accounts.change_role(load("admin"), ids["student"], "admin")


def test_role_change_between_staff_and_admin_bumps_session(ctx):
    load, ids = ctx
    before = users_repo.get_by_id(ids["staff2"])["session_version"]
    accounts.change_role(load("admin"), ids["staff2"], "admin")
    after = users_repo.get_by_id(ids["staff2"])
    assert after["role"] == "admin" and after["session_version"] == before + 1
    with pytest.raises(accounts.AccountError):
        accounts.change_role(load("admin"), ids["staff2"], "student")


def test_only_admins_can_create_accounts_and_only_staff_or_admin(ctx):
    load, _ = ctx
    with pytest.raises(accounts.AccountError):
        accounts.create_account(load("staff"), "x@staff.sscms.example", "X Person", "staff", "purple river lamp morning")
    with pytest.raises(accounts.AccountError):
        accounts.create_account(load("admin"), "y@staff.sscms.example", "Y Person", "student", "purple river lamp morning")
    with pytest.raises(accounts.AccountError, match="already exists"):
        accounts.create_account(load("admin"), "sam.staff@staff.sscms.example", "Dup", "staff", "purple river lamp morning")
    new_id = accounts.create_account(load("admin"), "z@staff.sscms.example", "Z Person", "staff", "purple river lamp morning")
    assert users_repo.get_by_id(new_id)["role"] == "staff"


def test_unlock_requires_a_locked_account(ctx):
    load, ids = ctx
    with pytest.raises(accounts.AccountError):
        accounts.unlock(load("admin"), ids["student"])
    users_repo.record_failed_login(ids["student"], max_failed=1, lock_minutes=15)
    assert users_repo.is_locked(users_repo.get_by_id(ids["student"]))
    accounts.unlock(load("admin"), ids["student"])
    assert not users_repo.is_locked(users_repo.get_by_id(ids["student"]))


def test_workflow_rejects_wrong_roles(ctx):
    """Business rules check the role again inside the service (defence in depth)."""
    load, ids = ctx
    with pytest.raises(workflow.WorkflowError):
        workflow.create_case(load("staff"), "Academic", "Summary", "Long enough description here", False)
    reference = workflow.create_case(load("student"), "Academic", "Summary", "Long enough description here", False)
    case_row = workflow.get_case_for_user(load("admin"), reference)
    with pytest.raises(workflow.WorkflowError):
        workflow.assign_case(load("staff"), case_row, ids["staff"])
    with pytest.raises(workflow.WorkflowError, match="active support staff"):
        workflow.assign_case(load("admin"), case_row, ids["student2"])
    with pytest.raises(workflow.WorkflowError, match="Only Closed"):
        workflow.archive_case(load("admin"), case_row)
    with pytest.raises(workflow.WorkflowError, match="assigned caseworker"):
        workflow.change_status(load("staff"), case_row, "In Progress")
    with pytest.raises(workflow.WorkflowError, match="consent"):
        workflow.create_case(load("student"), "Disability", "Summary", "Long enough description here", False)
