-- Yaseen Shaik
-- STUDENT ID-2611794

-- users.db : identities, roles and credentials.
-- Kept in its own database so that code working with cases never touches password hashes,
-- and so that this file can have its own backup and access policy.

CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    email                TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    full_name            TEXT    NOT NULL,
    role                 TEXT    NOT NULL CHECK (role IN ('student', 'staff', 'admin')),
    student_number       TEXT    UNIQUE,
    course               TEXT,
    password_hash        TEXT    NOT NULL,
    is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_login_count   INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    locked_until         TEXT,
    -- Increased on logout, password change, role change and deactivation.
    -- Any session cookie with an older version stops working (server-side revocation).
    session_version      INTEGER NOT NULL DEFAULT 1,
    mfa_secret_enc       TEXT,
    mfa_enabled          INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    mfa_last_counter     INTEGER,
    privacy_accepted_at  TEXT,
    created_at           TEXT    NOT NULL,
    last_login_at        TEXT,
    password_changed_at  TEXT    NOT NULL,
    -- A student account must always carry the Student ID and Course from the scenario.
    CHECK (role <> 'student' OR (student_number IS NOT NULL AND course IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users (role, is_active);
