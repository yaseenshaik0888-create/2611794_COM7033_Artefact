"""
All SQL for the users table (users.db).

Every function uses ? placeholders, so user input is always treated as data and never as SQL.
"""
from datetime import datetime, timedelta, timezone

from ..db import get_db
from ..models import ROLE_STAFF, utc_now, utc_now_iso
from . import Page, clamp_page, like_pattern, placeholders

_USER_COLUMNS = (
    "id, email, full_name, role, student_number, course, password_hash, is_active, "
    "failed_login_count, locked_until, session_version, mfa_secret_enc, mfa_enabled, "
    "mfa_last_counter, privacy_accepted_at, created_at, last_login_at, password_changed_at"
)


def _db():
    return get_db("users")


# ---------------------------------------------------------------- lookups

def get_by_id(user_id):
    return _db().execute(f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (user_id,)).fetchone()  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters


def get_by_email(email):
    # The column uses COLLATE NOCASE, so the lookup is not case sensitive.
    return _db().execute(f"SELECT {_USER_COLUMNS} FROM users WHERE email = ?", (email.strip(),)).fetchone()  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters


def email_exists(email):
    return _db().execute("SELECT 1 FROM users WHERE email = ?", (email.strip(),)).fetchone() is not None


def student_number_exists(student_number):
    row = _db().execute("SELECT 1 FROM users WHERE student_number = ?", (student_number,)).fetchone()
    return row is not None


def get_users_by_ids(user_ids):
    """Return {id: row} for many users in ONE query (avoids one query per table row)."""
    ids = sorted({uid for uid in user_ids if uid is not None})
    if not ids:
        return {}
    sql = f"SELECT id, full_name, email, role, student_number, course FROM users WHERE id IN ({placeholders(len(ids))})"  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    return {row["id"]: row for row in _db().execute(sql, ids).fetchall()}


def list_active_staff():
    return _db().execute(
        "SELECT id, full_name, email FROM users WHERE role = ? AND is_active = 1 ORDER BY full_name",
        (ROLE_STAFF,),
    ).fetchall()


def list_users(role=None, search=None, page=1, per_page=20):
    """Paginated user list for the admin console, with optional role filter and search."""
    where, params = [], []
    if role:
        where.append("role = ?")
        params.append(role)
    if search:
        where.append("(full_name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR student_number LIKE ? ESCAPE '\\')")
        pattern = like_pattern(search)
        params.extend([pattern, pattern, pattern])
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    page = clamp_page(page)
    total = _db().execute(f"SELECT COUNT(*) FROM users{where_sql}", params).fetchone()[0]  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    rows = _db().execute(
        f"SELECT {_USER_COLUMNS} FROM users{where_sql} ORDER BY role, full_name, id LIMIT ? OFFSET ?",  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return Page(items=rows, page=page, per_page=per_page, total=total)


def count_by_role():
    rows = _db().execute("SELECT role, COUNT(*) AS n FROM users GROUP BY role").fetchall()
    return {row["role"]: row["n"] for row in rows}


def count_locked():
    now = utc_now_iso()
    return _db().execute(
        "SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL AND locked_until > ?", (now,)
    ).fetchone()[0]


# ---------------------------------------------------------------- create

def create_user(email, full_name, role, password_hash, student_number=None, course=None,
                privacy_accepted_at=None):
    now = utc_now_iso()
    conn = _db()
    cur = conn.execute(
        "INSERT INTO users (email, full_name, role, student_number, course, password_hash, "
        "privacy_accepted_at, created_at, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (email.strip().lower(), full_name.strip(), role, student_number, course, password_hash,
         privacy_accepted_at, now, now),
    )
    conn.commit()
    return cur.lastrowid


# ---------------------------------------------------------------- login state

def is_locked(row, now=None):
    """True if the account is locked at this moment."""
    if not row["locked_until"]:
        return False
    now = now or utc_now()
    try:
        until = datetime.fromisoformat(row["locked_until"])
    except ValueError:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > now


def record_failed_login(user_id, max_failed, lock_minutes):
    """Add one failed attempt. When the limit is reached, lock the account for lock_minutes.

    Returns True if this attempt caused the account to be locked.
    The counter is increased inside SQL (failed_login_count + 1), so two parallel requests
    cannot both read the same old value.
    """
    conn = _db()
    conn.execute("UPDATE users SET failed_login_count = failed_login_count + 1 WHERE id = ?", (user_id,))
    count = conn.execute("SELECT failed_login_count FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    locked = False
    if count >= max_failed:
        until = (utc_now() + timedelta(minutes=lock_minutes)).isoformat(timespec="seconds")
        conn.execute("UPDATE users SET locked_until = ?, failed_login_count = 0 WHERE id = ?", (until, user_id))
        locked = True
    conn.commit()
    return locked


def record_successful_login(user_id):
    conn = _db()
    conn.execute(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
        (utc_now_iso(), user_id),
    )
    conn.commit()


def bump_session_version(user_id):
    """Invalidate every existing session of this user (used on logout, password or role change)."""
    conn = _db()
    conn.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))
    conn.commit()


def update_password(user_id, password_hash):
    conn = _db()
    conn.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, session_version = session_version + 1 "
        "WHERE id = ?",
        (password_hash, utc_now_iso(), user_id),
    )
    conn.commit()


# ---------------------------------------------------------------- admin actions

def set_role(user_id, role):
    conn = _db()
    conn.execute("UPDATE users SET role = ?, session_version = session_version + 1 WHERE id = ?", (role, user_id))
    conn.commit()


def set_active(user_id, active):
    conn = _db()
    conn.execute(
        "UPDATE users SET is_active = ?, session_version = session_version + 1 WHERE id = ?",
        (1 if active else 0, user_id),
    )
    conn.commit()


def unlock(user_id):
    conn = _db()
    conn.execute("UPDATE users SET locked_until = NULL, failed_login_count = 0 WHERE id = ?", (user_id,))
    conn.commit()


# ---------------------------------------------------------------- two-step verification

def set_mfa_secret(user_id, secret_enc):
    """Store a new (not yet confirmed) TOTP secret. It stays disabled until a code is confirmed."""
    conn = _db()
    conn.execute(
        "UPDATE users SET mfa_secret_enc = ?, mfa_enabled = 0, mfa_last_counter = NULL WHERE id = ?",
        (secret_enc, user_id),
    )
    conn.commit()


def enable_mfa(user_id, counter):
    conn = _db()
    conn.execute(
        "UPDATE users SET mfa_enabled = 1, mfa_last_counter = ?, session_version = session_version + 1 WHERE id = ?",
        (counter, user_id),
    )
    conn.commit()


def disable_mfa(user_id):
    conn = _db()
    conn.execute(
        "UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_last_counter = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()


def set_mfa_last_counter(user_id, counter):
    conn = _db()
    conn.execute("UPDATE users SET mfa_last_counter = ? WHERE id = ?", (counter, user_id))
    conn.commit()


def all_mfa_secrets():
    """Used only by the key rotation command."""
    return _db().execute("SELECT id, mfa_secret_enc FROM users WHERE mfa_secret_enc IS NOT NULL").fetchall()


def replace_mfa_secret_ciphertext(user_id, secret_enc):
    """Used only by the key rotation command (same secret, new ciphertext)."""
    _db().execute("UPDATE users SET mfa_secret_enc = ? WHERE id = ?", (secret_enc, user_id))
