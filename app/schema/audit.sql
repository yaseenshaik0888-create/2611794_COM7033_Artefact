-- Yaseen Shaik
-- STUDENT ID-2611794

-- audit.db : accountability evidence, kept apart from the data it describes.
-- The application only ever INSERTs into this table. The triggers below make the table
-- append-only, and the HMAC chain (prev_hash, entry_hash) makes any change detectable
-- even by someone who removes the triggers, because they do not have the HMAC key.
-- No case content is ever written here, only who did what, to which record, and when.

CREATE TABLE IF NOT EXISTS audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at    TEXT    NOT NULL,
    actor_user_id  INTEGER,
    actor_role     TEXT,
    action         TEXT    NOT NULL,
    target_type    TEXT,
    target_ref     TEXT,
    outcome        TEXT    NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    ip_address     TEXT,
    details        TEXT,
    prev_hash      TEXT    NOT NULL,
    entry_hash     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log (action, occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_log (actor_user_id, occurred_at);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
