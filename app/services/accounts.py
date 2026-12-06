# Yaseen Shaik
# STUDENT ID-2611794

"""
Account management rules for administrators (threats T-19 and T-22, requirement SR-18).

    - Only staff and admin accounts can be created here. Students register themselves.
    - Role changes are only allowed between staff and admin. A student is never promoted,
      because staff accounts must be created deliberately by an administrator.
    - An administrator cannot change their own role or deactivate themselves. This keeps a
      second person in the loop for privilege changes (separation of duties) and stops an
      admin locking everyone out by mistake.
    - A staff member with open cases cannot be deactivated or made admin until the cases are
      reassigned, so no case is left without an owner.
Every change is written to the audit log, and changes that affect access also increase the
session version, so the user's open sessions end immediately.
"""
import sqlite3

from ..models import ROLE_ADMIN, ROLE_STAFF, ROLE_STUDENT
from ..repositories import cases as cases_repo
from ..repositories import users as users_repo
from . import audit, passwords

MANAGEABLE_ROLES = (ROLE_STAFF, ROLE_ADMIN)


class AccountError(Exception):
    """A rule was broken. The message is safe to show to the administrator."""


def create_account(admin, email, full_name, role, password):
    if admin.role != ROLE_ADMIN:
        raise AccountError("Only administrators can create accounts.")
    if role not in MANAGEABLE_ROLES:
        raise AccountError("Administrators can create support staff or administrator accounts only.")
    if users_repo.email_exists(email):
        raise AccountError("An account with this email address already exists.")
    try:
        user_id = users_repo.create_user(email=email, full_name=full_name, role=role,
                                         password_hash=passwords.hash_password(password))
    except sqlite3.IntegrityError as exc:
        raise AccountError("The account could not be created.") from exc
    audit.record("USER_CREATED", target_type="account", target_ref=user_id, details=f"role {role}")
    return user_id


def _target(admin, user_id):
    target = users_repo.get_by_id(user_id)
    if target is None:
        raise AccountError("Account not found.")
    if target["id"] == admin.id:
        raise AccountError("For safety, administrators cannot change their own role or status.")
    return target


def change_role(admin, user_id, new_role):
    target = _target(admin, user_id)
    if target["role"] == ROLE_STUDENT:
        raise AccountError("Student accounts cannot be given staff or administrator rights.")
    if new_role not in MANAGEABLE_ROLES:
        raise AccountError("Role must be support staff or administrator.")
    if new_role == target["role"]:
        raise AccountError("The account already has this role.")
    if target["role"] == ROLE_STAFF and cases_repo.count_open_for_staff(target["id"]):
        raise AccountError("This staff member still has open cases. Reassign them before changing the role.")
    users_repo.set_role(target["id"], new_role)
    audit.record("ROLE_CHANGED", target_type="account", target_ref=target["id"],
                 details=f"{target['role']} -> {new_role}")


def set_active(admin, user_id, active):
    target = _target(admin, user_id)
    if bool(target["is_active"]) == active:
        raise AccountError("The account is already " + ("active." if active else "deactivated."))
    if not active and target["role"] == ROLE_STAFF and cases_repo.count_open_for_staff(target["id"]):
        raise AccountError("This staff member still has open cases. Reassign them before deactivating the account.")
    users_repo.set_active(target["id"], active)
    audit.record("ACCOUNT_ACTIVATED" if active else "ACCOUNT_DEACTIVATED", target_type="account",
                 target_ref=target["id"])


def unlock(admin, user_id):
    target = _target(admin, user_id)
    if not users_repo.is_locked(target) and not target["failed_login_count"]:
        raise AccountError("The account is not locked.")
    users_repo.unlock(target["id"])
    audit.record("ACCOUNT_UNLOCKED", target_type="account", target_ref=target["id"])
