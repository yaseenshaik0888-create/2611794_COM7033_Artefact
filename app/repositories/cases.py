"""
All SQL for support cases, case history events and internal notes (cases.db).

Important design point (IDOR protection, threat T-10 and T-21):
the "who may see this case" rule is written INSIDE the SQL query. For example a student lookup is
    WHERE reference = ? AND student_user_id = ?
so a student can never receive another student's row, even if a check in the view were missed.

The repository never encrypts or decrypts. It stores and returns the *_enc ciphertext columns,
and the service layer decides when decryption is allowed.
"""
import secrets
import sqlite3

from ..db import get_db
from ..models import STATUS_CLOSED, utc_now_iso
from . import Page, clamp_page

# Crockford-style alphabet without 0, 1, I and O, so references are easy to read out on the phone.
_REF_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

_CASE_COLUMNS = (
    "id, reference, student_user_id, category, summary_enc, description_enc, status, priority, "
    "assigned_staff_id, special_category_consent_at, is_archived, archived_at, archived_by, "
    "created_at, updated_at, closed_at"
)


def _db():
    return get_db("cases")


def generate_reference():
    """Random public reference such as SSC-7K2M-Q9XD.

    secrets.choice uses a cryptographically secure random source. 32 possible characters in
    8 positions gives about 1.1 trillion combinations, so references cannot be guessed in order
    like 1, 2, 3 (a second layer on top of the ownership check).
    """
    chars = "".join(secrets.choice(_REF_ALPHABET) for _ in range(8))
    return f"SSC-{chars[:4]}-{chars[4:]}"


# ---------------------------------------------------------------- create

def create_case(student_user_id, category, summary_enc, description_enc, consent_at):
    """Insert a new case with status New. Returns (case_id, reference)."""
    now = utc_now_iso()
    conn = _db()
    for _attempt in range(5):
        reference = generate_reference()
        try:
            cur = conn.execute(
                "INSERT INTO support_cases (reference, student_user_id, category, summary_enc, description_enc, "
                "special_category_consent_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (reference, student_user_id, category, summary_enc, description_enc, consent_at, now, now),
            )
            return cur.lastrowid, reference
        except sqlite3.IntegrityError as exc:
            # A reference collision is extremely unlikely; try a new one. Any other
            # integrity error (for example a CHECK failure) is a real error and is raised.
            if "reference" not in str(exc):
                raise
    raise RuntimeError("Could not generate a unique case reference")


# ---------------------------------------------------------------- scoped lookups

def get_by_reference(reference):
    """Admin scope: any case."""
    return _db().execute(f"SELECT {_CASE_COLUMNS} FROM support_cases WHERE reference = ?", (reference,)).fetchone()  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters


def get_for_student(reference, student_user_id):
    """Student scope: only the student's own case, otherwise None."""
    return _db().execute(
        f"SELECT {_CASE_COLUMNS} FROM support_cases WHERE reference = ? AND student_user_id = ?",  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        (reference, student_user_id),
    ).fetchone()


def get_for_staff(reference, staff_user_id):
    """Staff scope: only cases assigned to this staff member and not archived, otherwise None."""
    return _db().execute(
        f"SELECT {_CASE_COLUMNS} FROM support_cases "  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        "WHERE reference = ? AND assigned_staff_id = ? AND is_archived = 0",
        (reference, staff_user_id),
    ).fetchone()


# ---------------------------------------------------------------- lists

# The only orderings a list may use. Callers pass a key, never SQL text.
_ORDERINGS = {
    "newest": "created_at DESC, id DESC",
    "recently_updated": "updated_at DESC, id DESC",
}


def _paged(where, params, page, per_page, ordering="newest"):
    order = _ORDERINGS[ordering]
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    page = clamp_page(page)
    total = _db().execute(f"SELECT COUNT(*) FROM support_cases{where_sql}", params).fetchone()[0]  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    rows = _db().execute(
        f"SELECT {_CASE_COLUMNS} FROM support_cases{where_sql} ORDER BY {order} LIMIT ? OFFSET ?",  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return Page(items=rows, page=page, per_page=per_page, total=total)


def list_for_student(student_user_id, page=1, per_page=15):
    return _paged(["student_user_id = ?"], [student_user_id], page, per_page)


def list_for_staff(staff_user_id, status=None, page=1, per_page=15):
    where, params = ["assigned_staff_id = ?", "is_archived = 0"], [staff_user_id]
    if status:
        where.append("status = ?")
        params.append(status)
    # Most recently updated first, so staff see active work at the top.
    return _paged(where, params, page, per_page, ordering="recently_updated")


def list_all(status=None, category=None, assignment=None, archived="active", page=1, per_page=15):
    """Admin list with optional filters. The filter values are checked against allow-lists
    in the form before they reach here, and they still go into the SQL only as parameters."""
    where, params = [], []
    if archived == "active":
        where.append("is_archived = 0")
    elif archived == "archived":
        where.append("is_archived = 1")
    if status:
        where.append("status = ?")
        params.append(status)
    if category:
        where.append("category = ?")
        params.append(category)
    if assignment == "unassigned":
        where.append("assigned_staff_id IS NULL")
    elif isinstance(assignment, int):
        where.append("assigned_staff_id = ?")
        params.append(assignment)
    return _paged(where, params, page, per_page)


# ---------------------------------------------------------------- statistics for dashboards

def count_by_status(student_user_id=None, staff_user_id=None):
    where, params = ["is_archived = 0"], []
    if student_user_id is not None:
        where = ["student_user_id = ?"]
        params.append(student_user_id)
    if staff_user_id is not None:
        where.append("assigned_staff_id = ?")
        params.append(staff_user_id)
    rows = _db().execute(
        "SELECT status, COUNT(*) AS n FROM support_cases WHERE " + " AND ".join(where) + " GROUP BY status",  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        params,
    ).fetchall()
    return {row["status"]: row["n"] for row in rows}


def count_by_category():
    rows = _db().execute(
        "SELECT category, COUNT(*) AS n FROM support_cases WHERE is_archived = 0 GROUP BY category"
    ).fetchall()
    return {row["category"]: row["n"] for row in rows}


def count_unassigned():
    return _db().execute(
        "SELECT COUNT(*) FROM support_cases WHERE assigned_staff_id IS NULL AND is_archived = 0"
    ).fetchone()[0]


def count_archived():
    return _db().execute("SELECT COUNT(*) FROM support_cases WHERE is_archived = 1").fetchone()[0]


def count_open_for_staff(staff_user_id):
    return _db().execute(
        "SELECT COUNT(*) FROM support_cases WHERE assigned_staff_id = ? AND status <> ? AND is_archived = 0",
        (staff_user_id, STATUS_CLOSED),
    ).fetchone()[0]


# ---------------------------------------------------------------- updates (callers wrap these in a transaction)

def set_status(conn, case_id, new_status, now):
    closed_at = now if new_status == STATUS_CLOSED else None
    conn.execute(
        "UPDATE support_cases SET status = ?, updated_at = ?, closed_at = ? WHERE id = ?",
        (new_status, now, closed_at, case_id),
    )


def set_priority(conn, case_id, priority, now):
    conn.execute("UPDATE support_cases SET priority = ?, updated_at = ? WHERE id = ?", (priority, now, case_id))


def set_assigned_staff(conn, case_id, staff_user_id, now):
    conn.execute(
        "UPDATE support_cases SET assigned_staff_id = ?, updated_at = ? WHERE id = ?",
        (staff_user_id, now, case_id),
    )


def touch(conn, case_id, now):
    conn.execute("UPDATE support_cases SET updated_at = ? WHERE id = ?", (now, case_id))


def set_archived(conn, case_id, admin_user_id, now):
    conn.execute(
        "UPDATE support_cases SET is_archived = 1, archived_at = ?, archived_by = ?, updated_at = ? WHERE id = ?",
        (now, admin_user_id, now, case_id),
    )


# ---------------------------------------------------------------- history events

def add_event(conn, case_id, actor_user_id, event_type, old_value=None, new_value=None,
              message_enc=None, visible_to_student=True, now=None):
    conn.execute(
        "INSERT INTO case_events (case_id, actor_user_id, event_type, old_value, new_value, message_enc, "
        "visible_to_student, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (case_id, actor_user_id, event_type, old_value, new_value, message_enc,
         1 if visible_to_student else 0, now or utc_now_iso()),
    )


def list_events(case_id, student_view):
    """History for one case. With student_view=True only student-visible events are returned."""
    sql = ("SELECT id, actor_user_id, event_type, old_value, new_value, message_enc, visible_to_student, "
           "created_at FROM case_events WHERE case_id = ?")
    if student_view:
        sql += " AND visible_to_student = 1"
    return _db().execute(sql + " ORDER BY id", (case_id,)).fetchall()


# ---------------------------------------------------------------- internal staff notes

def add_note(conn, case_id, author_user_id, body_enc, now):
    conn.execute(
        "INSERT INTO case_notes (case_id, author_user_id, body_enc, created_at) VALUES (?, ?, ?, ?)",
        (case_id, author_user_id, body_enc, now),
    )


def list_notes(case_id):
    """Internal Staff Notes. Must only ever be called from staff or admin code paths."""
    return _db().execute(
        "SELECT id, author_user_id, body_enc, created_at FROM case_notes WHERE case_id = ? ORDER BY id",
        (case_id,),
    ).fetchall()


# ---------------------------------------------------------------- data governance (CLI only)

def list_expired_archived(cutoff_iso):
    return _db().execute(
        "SELECT id, reference, archived_at FROM support_cases WHERE is_archived = 1 AND archived_at < ?",
        (cutoff_iso,),
    ).fetchall()


def delete_case(conn, case_id):
    # ON DELETE CASCADE removes the events and notes of this case as well.
    conn.execute("DELETE FROM support_cases WHERE id = ?", (case_id,))


def all_encrypted_fields():
    """Yield (table, id, column, ciphertext) for every encrypted value (used by key rotation)."""
    conn = _db()
    for row in conn.execute("SELECT id, summary_enc, description_enc FROM support_cases"):
        yield "support_cases", row["id"], "summary_enc", row["summary_enc"]
        yield "support_cases", row["id"], "description_enc", row["description_enc"]
    for row in conn.execute("SELECT id, message_enc FROM case_events WHERE message_enc IS NOT NULL"):
        yield "case_events", row["id"], "message_enc", row["message_enc"]
    for row in conn.execute("SELECT id, body_enc FROM case_notes"):
        yield "case_notes", row["id"], "body_enc", row["body_enc"]


# Fixed map of the only table/column pairs that rotation may update. The names in the SQL
# below come from this map, never from outside input.
_ROTATABLE = {
    ("support_cases", "summary_enc"): "UPDATE support_cases SET summary_enc = ? WHERE id = ?",
    ("support_cases", "description_enc"): "UPDATE support_cases SET description_enc = ? WHERE id = ?",
    ("case_events", "message_enc"): "UPDATE case_events SET message_enc = ? WHERE id = ?",
    ("case_notes", "body_enc"): "UPDATE case_notes SET body_enc = ? WHERE id = ?",
}


def replace_ciphertext(conn, table, row_id, column, new_token):
    conn.execute(_ROTATABLE[(table, column)], (new_token, row_id))
