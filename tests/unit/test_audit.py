# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for the tamper-evident audit log (TC-27)."""
import sqlite3

import pytest

from app.services import audit
from tests.conftest import raw_db


@pytest.fixture
def ctx(app):
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "203.0.113.7"}):
        yield


def _write(n=4):
    for i in range(n):
        audit.record("CASE_VIEWED", target_type="case", target_ref=f"SSC-AAAA-AAA{i}")


def test_entries_are_chained_and_chain_verifies(app, ctx):
    """TC-27: each entry stores the previous hash; a clean log verifies."""
    _write()
    rows = raw_db(app, "audit").execute("SELECT prev_hash, entry_hash FROM audit_log ORDER BY id").fetchall()
    assert rows[0][0] == audit.GENESIS_HASH
    for previous, current in zip(rows, rows[1:]):
        assert current[0] == previous[1]
    assert audit.verify_chain() == (True, 4, None)


def test_ip_address_and_time_are_recorded(app, ctx):
    audit.record("LOGIN_FAILED", outcome="FAILURE", details="unit test")
    row = raw_db(app, "audit").execute("SELECT ip_address, occurred_at, outcome FROM audit_log").fetchone()
    assert row[0] == "203.0.113.7"
    assert row[1].endswith("+00:00")
    assert row[2] == "FAILURE"


def test_unknown_action_or_outcome_rejected(ctx):
    with pytest.raises(ValueError):
        audit.record("DROP_TABLES")
    with pytest.raises(ValueError):
        audit.record("LOGOUT", outcome="MAYBE")


def test_update_and_delete_are_blocked_by_triggers(app, ctx):
    """TC-27 / T-09: the table is append-only in the database itself."""
    _write(1)
    conn = raw_db(app, "audit")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit_log SET action = 'LOGOUT'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit_log")


def test_edit_is_detected_even_if_triggers_are_removed(app, ctx):
    """TC-27 / T-09: an insider who drops the trigger and edits a row is caught by the HMAC chain."""
    _write(5)
    conn = raw_db(app, "audit")
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("UPDATE audit_log SET details = 'nothing to see' WHERE id = 3")
    conn.commit()
    assert audit.verify_chain() == (False, 2, 3)


def test_deleted_row_is_detected(app, ctx):
    _write(5)
    conn = raw_db(app, "audit")
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log WHERE id = 2")
    conn.commit()
    valid, _, bad_id = audit.verify_chain()
    assert not valid and bad_id == 3


def test_forged_row_without_key_is_detected(app, ctx):
    """An attacker can copy the previous hash but cannot compute a valid HMAC without the key."""
    _write(2)
    conn = raw_db(app, "audit")
    last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    conn.execute(
        "INSERT INTO audit_log (occurred_at, action, outcome, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
        ("2026-01-01T00:00:00+00:00", "LOGOUT", "SUCCESS", last, "f" * 64),
    )
    conn.commit()
    assert audit.verify_chain()[0] is False


def test_mask_email():
    """Data minimisation: unknown login emails are stored masked."""
    assert audit.mask_email("jane.doe@example.com") == "j***@example.com"
    assert audit.mask_email("not-an-email") == "***"
