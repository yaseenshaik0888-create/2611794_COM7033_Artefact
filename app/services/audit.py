"""
Tamper-evident audit log (threats T-08 Repudiation and T-09 audit tampering).

Every important action is written to audit.db with: who (user id and role), what (action),
which record (target), when (UTC time), from where (client IP) and the outcome.

How tampering is detected:
    entry_hash = HMAC-SHA256( AUDIT_HMAC_KEY, prev_hash | canonical JSON of this entry )
Each entry stores the hash of the entry before it, so the entries form a chain. If anyone
edits, deletes or inserts a row in the middle, every hash after that point stops matching.
The HMAC key is not stored in the database, so a person who can edit the file still cannot
compute valid hashes for a forged entry. verify_chain() walks the chain and reports the
first broken entry.

Privacy rule: we never write case text, passwords or keys here. For failed logins with an
unknown email we only store a masked form of the email (data minimisation).
"""
import hashlib
import hmac
import json

from flask import current_app, has_request_context, request
from flask_login import current_user

from ..db import get_db
from ..models import utc_now_iso
from ..repositories import Page, clamp_page

GENESIS_HASH = "0" * 64

# The list of actions we record. Used for validation and for the filter on the audit page.
ACTIONS = (
    "LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT", "SESSION_EXPIRED", "REGISTER",
    "PASSWORD_CHANGED", "MFA_ENABLED", "MFA_DISABLED", "MFA_FAILED",
    "CASE_CREATED", "CASE_VIEWED", "CASE_STATUS_CHANGED", "CASE_PRIORITY_CHANGED", "CASE_MESSAGE_ADDED",
    "CASE_NOTE_ADDED", "CASE_ASSIGNED", "CASE_ARCHIVED",
    "USER_CREATED", "ROLE_CHANGED", "ACCOUNT_ACTIVATED", "ACCOUNT_DEACTIVATED", "ACCOUNT_UNLOCKED",
    "ACCESS_DENIED", "AUDIT_VERIFIED", "KEYS_ROTATED", "RETENTION_PURGE",
)
OUTCOMES = ("SUCCESS", "FAILURE", "DENIED")

_FIELDS = ("occurred_at", "actor_user_id", "actor_role", "action", "target_type", "target_ref",
           "outcome", "ip_address", "details")


def mask_email(email):
    """'jane.doe@example.com' -> 'j***@example.com'. Enough to spot patterns, not to identify."""
    if not email or "@" not in email:
        return "***"
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain[:60]}"


def _canonical(values):
    # Fixed order and compact JSON, so the same entry always gives the same bytes.
    return json.dumps(list(values), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_hash(prev_hash, values):
    key = current_app.config["AUDIT_HMAC_KEY"].encode("utf-8")
    return hmac.new(key, prev_hash.encode("ascii") + b"|" + _canonical(values), hashlib.sha256).hexdigest()


def record(action, outcome="SUCCESS", target_type=None, target_ref=None, details=None,
           actor_user_id=None, actor_role=None):
    """Append one entry to the audit log.

    The actor is taken from the logged-in user unless given explicitly (for example a failed
    login, where nobody is logged in yet but we know which account was targeted).
    """
    if action not in ACTIONS or outcome not in OUTCOMES:
        raise ValueError(f"Unknown audit action or outcome: {action}/{outcome}")

    ip_address = None
    if has_request_context():
        ip_address = request.remote_addr
        if actor_user_id is None and current_user and current_user.is_authenticated:
            actor_user_id = current_user.id
            actor_role = current_user.role

    values = (
        utc_now_iso(), actor_user_id, actor_role, action, target_type,
        (str(target_ref)[:200] if target_ref is not None else None), outcome, ip_address,
        (str(details)[:500] if details else None),
    )

    conn = get_db("audit")
    # BEGIN IMMEDIATE takes the write lock before we read the last hash. Without it, two
    # requests at the same moment could both read the same previous hash and fork the chain.
    conn.execute("BEGIN IMMEDIATE")
    try:
        last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last[0] if last else GENESIS_HASH
        entry_hash = _compute_hash(prev_hash, values)
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_user_id, actor_role, action, target_type, target_ref, "
            "outcome, ip_address, details, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*values, prev_hash, entry_hash),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def verify_chain():
    """Check every entry. Returns (is_valid, entries_checked, first_bad_id or None)."""
    conn = get_db("audit")
    expected_prev = GENESIS_HASH
    checked = 0
    rows = conn.execute(
        "SELECT id, " + ", ".join(_FIELDS) + ", prev_hash, entry_hash FROM audit_log ORDER BY id"  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    )
    for row in rows:
        values = tuple(row[name] for name in _FIELDS)
        recomputed = _compute_hash(row["prev_hash"], values)
        if row["prev_hash"] != expected_prev or not hmac.compare_digest(recomputed, row["entry_hash"]):
            return False, checked, row["id"]
        expected_prev = row["entry_hash"]
        checked += 1
    return True, checked, None


def list_entries(action=None, outcome=None, actor_user_id=None, date_from=None, date_to=None,
                 page=1, per_page=25):
    """Paginated, filtered audit entries for the admin audit page (newest first)."""
    where, params = [], []
    if action:
        where.append("action = ?")
        params.append(action)
    if outcome:
        where.append("outcome = ?")
        params.append(outcome)
    if actor_user_id is not None:
        where.append("actor_user_id = ?")
        params.append(actor_user_id)
    if date_from:
        where.append("occurred_at >= ?")
        params.append(date_from)
    if date_to:
        where.append("occurred_at < ?")
        params.append(date_to)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    conn = get_db("audit")
    page = clamp_page(page)
    total = conn.execute(f"SELECT COUNT(*) FROM audit_log{where_sql}", params).fetchone()[0]  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    rows = conn.execute(
        f"SELECT id, {', '.join(_FIELDS)}, entry_hash FROM audit_log{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return Page(items=rows, page=page, per_page=per_page, total=total)


def recent(limit=8):
    return get_db("audit").execute(
        f"SELECT id, {', '.join(_FIELDS)} FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)  # nosec B608 - only fixed SQL fragments from this module are joined; all values are ? parameters
    ).fetchall()


def count_since(action, since_iso):
    return get_db("audit").execute(
        "SELECT COUNT(*) FROM audit_log WHERE action = ? AND occurred_at >= ?", (action, since_iso)
    ).fetchone()[0]
