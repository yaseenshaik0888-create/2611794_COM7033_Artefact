# Yaseen Shaik
# STUDENT ID-2611794

"""
Case business logic: the rules of the support workflow.

The blueprints call these functions instead of changing the database directly. Keeping the rules
in one place means they are enforced the same way for every role and every route, and they
can be unit tested on their own (threat T-06, requirement SR-19).

This module is also the only place that decides when sensitive fields are decrypted. Internal
staff notes are decrypted only when include_internal=True, which the student blueprint never
passes (threat T-11).
"""
import re

from ..db import transaction
from ..models import (
    CATEGORIES,
    PRIORITIES,
    ROLE_ADMIN,
    ROLE_LABELS,
    ROLE_STAFF,
    ROLE_STUDENT,
    SPECIAL_CATEGORIES,
    STATUS_AWAITING,
    STATUS_CLOSED,
    STATUS_IN_PROGRESS,
    STATUS_NEW,
    STATUSES,
    utc_now_iso,
)
from ..repositories import cases as cases_repo
from ..repositories import users as users_repo
from . import audit, crypto

# Allowed status changes. Anything not listed here is refused on the server.
ALLOWED_TRANSITIONS = {
    STATUS_NEW: {STATUS_IN_PROGRESS, STATUS_AWAITING, STATUS_CLOSED},
    STATUS_IN_PROGRESS: {STATUS_AWAITING, STATUS_CLOSED},
    STATUS_AWAITING: {STATUS_IN_PROGRESS, STATUS_CLOSED},
    STATUS_CLOSED: {STATUS_IN_PROGRESS},  # re-open
}

REFERENCE_PATTERN = re.compile(r"^SSC-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$")


class WorkflowError(Exception):
    """A business rule was broken. The message is safe to show to the user."""


# ---------------------------------------------------------------- rules

def can_transition(old_status, new_status):
    return new_status in ALLOWED_TRANSITIONS.get(old_status, set())


def allowed_next_statuses(current_status):
    """Next statuses in the scenario's order, for building the status drop-down."""
    allowed = ALLOWED_TRANSITIONS.get(current_status, set())
    return [status for status in STATUSES if status in allowed]


def is_valid_reference(reference):
    return bool(reference) and bool(REFERENCE_PATTERN.match(reference))


def is_open_for_messages(case_row):
    return not case_row["is_archived"] and case_row["status"] != STATUS_CLOSED


# ---------------------------------------------------------------- scoped access

def get_case_for_user(user, reference):
    """Return the case row only if this user is allowed to see it, otherwise None.

    The rule lives in the SQL of each repository function, so the database never even returns
    a case outside the user's scope (threats T-10 and T-21).
    """
    reference = (reference or "").strip().upper()
    if not is_valid_reference(reference):
        return None
    if user.role == ROLE_STUDENT:
        return cases_repo.get_for_student(reference, user.id)
    if user.role == ROLE_STAFF:
        return cases_repo.get_for_staff(reference, user.id)
    if user.role == ROLE_ADMIN:
        return cases_repo.get_by_reference(reference)
    return None


def deny_case_access(reference):
    """Record a refused case access (for example a changed reference in the URL)."""
    audit.record("ACCESS_DENIED", outcome="DENIED", target_type="case",
                 target_ref=(reference or "")[:40], details="case not in user's scope or not found")


# ---------------------------------------------------------------- views

def _person(user_rows, user_id):
    row = user_rows.get(user_id)
    if row is None:
        return {"name": "Unknown user", "role": None, "role_label": ""}
    return {"name": row["full_name"], "role": row["role"], "role_label": ROLE_LABELS.get(row["role"], "")}


def summarise_cases(rows):
    """Turn a page of case rows into display dicts. Names are loaded in one query for all rows."""
    user_rows = users_repo.get_users_by_ids(
        [row["student_user_id"] for row in rows] + [row["assigned_staff_id"] for row in rows]
    )
    result = []
    for row in rows:
        student = user_rows.get(row["student_user_id"])
        result.append({
            "reference": row["reference"],
            "category": row["category"],
            "summary": crypto.decrypt_for_display(row["summary_enc"]),
            "status": row["status"],
            "priority": row["priority"],
            "is_archived": bool(row["is_archived"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "assigned_staff": _person(user_rows, row["assigned_staff_id"])["name"] if row["assigned_staff_id"] else None,
            "student_name": student["full_name"] if student else "Unknown",
            "student_number": student["student_number"] if student else "",
        })
    return result


def build_case_view(case_row, include_internal):
    """Everything a case page needs, decrypted.

    include_internal=False (student view): only student-visible history is loaded and the
    internal notes table is NOT queried at all.
    """
    events = cases_repo.list_events(case_row["id"], student_view=not include_internal)
    notes = cases_repo.list_notes(case_row["id"]) if include_internal else []

    ids = [case_row["student_user_id"], case_row["assigned_staff_id"], case_row["archived_by"]]
    ids += [event["actor_user_id"] for event in events] + [note["author_user_id"] for note in notes]
    for event in events:
        if event["event_type"] == "ASSIGNED":
            ids += [int(v) for v in (event["old_value"], event["new_value"]) if v and v.isdigit()]
    user_rows = users_repo.get_users_by_ids(ids)

    history = []
    for event in events:
        item = {
            "type": event["event_type"],
            "created_at": event["created_at"],
            "actor": _person(user_rows, event["actor_user_id"]),
            "old_value": event["old_value"],
            "new_value": event["new_value"],
            "message": crypto.decrypt_for_display(event["message_enc"]) if event["message_enc"] else None,
            "visible_to_student": bool(event["visible_to_student"]),
        }
        if event["event_type"] == "ASSIGNED":
            item["old_value"] = _person(user_rows, int(event["old_value"]))["name"] if event["old_value"] else None
            item["new_value"] = _person(user_rows, int(event["new_value"]))["name"] if event["new_value"] else None
        history.append(item)

    student = user_rows.get(case_row["student_user_id"])
    return {
        "id": case_row["id"],
        "reference": case_row["reference"],
        "category": case_row["category"],
        "summary": crypto.decrypt_for_display(case_row["summary_enc"]),
        "description": crypto.decrypt_for_display(case_row["description_enc"]),
        "status": case_row["status"],
        "priority": case_row["priority"],
        "is_archived": bool(case_row["is_archived"]),
        "archived_at": case_row["archived_at"],
        "archived_by": _person(user_rows, case_row["archived_by"])["name"] if case_row["archived_by"] else None,
        "created_at": case_row["created_at"],
        "updated_at": case_row["updated_at"],
        "closed_at": case_row["closed_at"],
        "consent_at": case_row["special_category_consent_at"],
        "assigned_staff_id": case_row["assigned_staff_id"],
        "assigned_staff": _person(user_rows, case_row["assigned_staff_id"])["name"] if case_row["assigned_staff_id"] else None,
        "student": {
            "name": student["full_name"] if student else "Unknown",
            "student_number": student["student_number"] if student else "",
            "course": student["course"] if student else "",
            "email": student["email"] if student else "",
        },
        "history": history,
        "notes": [
            {"author": _person(user_rows, note["author_user_id"]), "created_at": note["created_at"],
             "body": crypto.decrypt_for_display(note["body_enc"])}
            for note in notes
        ],
        "open_for_messages": is_open_for_messages(case_row),
        "next_statuses": allowed_next_statuses(case_row["status"]),
    }


# ---------------------------------------------------------------- student actions

def create_case(student, category, summary, description, consent_given):
    """A student submits a new support request. Returns the new case reference."""
    if student.role != ROLE_STUDENT:
        raise WorkflowError("Only students can submit support requests.")
    if category not in CATEGORIES:
        raise WorkflowError("Please choose a valid category.")
    consent_at = None
    if category in SPECIAL_CATEGORIES:
        if not consent_given:
            raise WorkflowError("Please give consent so that we can store wellbeing or disability information.")
        consent_at = utc_now_iso()

    now = utc_now_iso()
    with transaction("cases") as conn:
        case_id, reference = cases_repo.create_case(
            student.id, category, crypto.encrypt(summary), crypto.encrypt(description), consent_at)
        cases_repo.add_event(conn, case_id, student.id, "CREATED", new_value=STATUS_NEW, now=now)
    audit.record("CASE_CREATED", target_type="case", target_ref=reference, details=f"category {category}")
    return reference


def add_message(user, case_row, text):
    """Add a message that the student can see. Used by the student and by the assigned staff.

    If the student replies while the case is "Awaiting Student", the case moves back to
    "In Progress" automatically, so staff can see that the student has answered.
    """
    if not is_open_for_messages(case_row):
        raise WorkflowError("This case is closed, so new messages cannot be added.")
    now = utc_now_iso()
    auto_status = user.role == ROLE_STUDENT and case_row["status"] == STATUS_AWAITING
    with transaction("cases") as conn:
        cases_repo.add_event(conn, case_row["id"], user.id, "MESSAGE", message_enc=crypto.encrypt(text), now=now)
        if auto_status:
            cases_repo.set_status(conn, case_row["id"], STATUS_IN_PROGRESS, now)
            cases_repo.add_event(conn, case_row["id"], user.id, "STATUS_CHANGED",
                                 old_value=STATUS_AWAITING, new_value=STATUS_IN_PROGRESS, now=now)
        else:
            cases_repo.touch(conn, case_row["id"], now)
    audit.record("CASE_MESSAGE_ADDED", target_type="case", target_ref=case_row["reference"])
    if auto_status:
        audit.record("CASE_STATUS_CHANGED", target_type="case", target_ref=case_row["reference"],
                     details=f"{STATUS_AWAITING} -> {STATUS_IN_PROGRESS} (student reply)")
    return auto_status


# ---------------------------------------------------------------- staff actions

def _require_assigned_staff(user, case_row):
    """Only the staff member assigned to the case may change it (least privilege)."""
    if user.role != ROLE_STAFF or case_row["assigned_staff_id"] != user.id:
        raise WorkflowError("Only the assigned caseworker can change this case.")
    if case_row["is_archived"]:
        raise WorkflowError("Archived cases are read-only.")


def change_status(user, case_row, new_status):
    """Move a case to a new status, following ALLOWED_TRANSITIONS."""
    _require_assigned_staff(user, case_row)
    old_status = case_row["status"]
    if new_status not in STATUSES:
        raise WorkflowError("Unknown status.")
    if not can_transition(old_status, new_status):
        raise WorkflowError(f"A case cannot move from {old_status} to {new_status}.")
    now = utc_now_iso()
    with transaction("cases") as conn:
        cases_repo.set_status(conn, case_row["id"], new_status, now)
        cases_repo.add_event(conn, case_row["id"], user.id, "STATUS_CHANGED",
                             old_value=old_status, new_value=new_status, now=now)
    audit.record("CASE_STATUS_CHANGED", target_type="case", target_ref=case_row["reference"],
                 details=f"{old_status} -> {new_status}")


def change_priority(user, case_row, new_priority):
    _require_assigned_staff(user, case_row)
    if new_priority not in PRIORITIES:
        raise WorkflowError("Unknown priority.")
    old_priority = case_row["priority"]
    if new_priority == old_priority:
        return False
    now = utc_now_iso()
    with transaction("cases") as conn:
        cases_repo.set_priority(conn, case_row["id"], new_priority, now)
        # Priority is a triage detail for staff, so this event is hidden from the student.
        cases_repo.add_event(conn, case_row["id"], user.id, "PRIORITY_CHANGED",
                             old_value=old_priority, new_value=new_priority, visible_to_student=False, now=now)
    audit.record("CASE_PRIORITY_CHANGED", target_type="case", target_ref=case_row["reference"],
                 details=f"{old_priority} -> {new_priority}")
    return True


def add_note(user, case_row, text):
    """Add an Internal Staff Note (encrypted, never shown to the student)."""
    _require_assigned_staff(user, case_row)
    now = utc_now_iso()
    with transaction("cases") as conn:
        cases_repo.add_note(conn, case_row["id"], user.id, crypto.encrypt(text), now)
        cases_repo.touch(conn, case_row["id"], now)
    audit.record("CASE_NOTE_ADDED", target_type="case", target_ref=case_row["reference"])


def staff_message(user, case_row, text):
    """Message from the assigned caseworker to the student."""
    _require_assigned_staff(user, case_row)
    return add_message(user, case_row, text)


# ---------------------------------------------------------------- admin actions

def assign_case(admin, case_row, staff_user_id):
    """Assign (or reassign) a case to an active staff member.

    The users table is in a different database, so SQLite cannot enforce this link with a
    foreign key. We check it here instead: the target must exist, be active and be staff.
    """
    if admin.role != ROLE_ADMIN:
        raise WorkflowError("Only administrators can assign cases.")
    if case_row["is_archived"]:
        raise WorkflowError("Archived cases cannot be reassigned.")
    target = users_repo.get_by_id(staff_user_id)
    if target is None or target["role"] != ROLE_STAFF or not target["is_active"]:
        raise WorkflowError("Cases can only be assigned to an active support staff account.")
    if case_row["assigned_staff_id"] == staff_user_id:
        raise WorkflowError("The case is already assigned to this staff member.")
    now = utc_now_iso()
    old = case_row["assigned_staff_id"]
    with transaction("cases") as conn:
        cases_repo.set_assigned_staff(conn, case_row["id"], staff_user_id, now)
        cases_repo.add_event(conn, case_row["id"], admin.id, "ASSIGNED",
                             old_value=str(old) if old else None, new_value=str(staff_user_id), now=now)
    audit.record("CASE_ASSIGNED", target_type="case", target_ref=case_row["reference"],
                 details=f"assigned to user {staff_user_id}" + (f" (was {old})" if old else ""))
    return target["full_name"]


def archive_case(admin, case_row):
    """Archive a Closed case. After this the case is read-only and leaves the active lists."""
    if admin.role != ROLE_ADMIN:
        raise WorkflowError("Only administrators can archive cases.")
    if case_row["is_archived"]:
        raise WorkflowError("This case is already archived.")
    if case_row["status"] != STATUS_CLOSED:
        raise WorkflowError("Only Closed cases can be archived.")
    now = utc_now_iso()
    with transaction("cases") as conn:
        cases_repo.set_archived(conn, case_row["id"], admin.id, now)
        cases_repo.add_event(conn, case_row["id"], admin.id, "ARCHIVED", now=now)
    audit.record("CASE_ARCHIVED", target_type="case", target_ref=case_row["reference"])
