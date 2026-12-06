-- Yaseen Shaik
-- STUDENT ID-2611794

-- cases.db : support cases, their history and internal staff notes.
-- Only a numeric user id is stored here, never the student's name, student number or email.
-- So a copy of this file alone does not identify anyone (pseudonymisation by separation).
-- Columns ending in _enc hold Fernet ciphertext, never plain text.

CREATE TABLE IF NOT EXISTS support_cases (
    id                           INTEGER PRIMARY KEY AUTOINCREMENT,
    reference                    TEXT    NOT NULL UNIQUE,
    student_user_id              INTEGER NOT NULL,
    category                     TEXT    NOT NULL CHECK (category IN
                                   ('Academic', 'Financial', 'Wellbeing', 'Disability', 'Accommodation', 'Other')),
    summary_enc                  TEXT    NOT NULL,
    description_enc              TEXT    NOT NULL,
    status                       TEXT    NOT NULL DEFAULT 'New' CHECK (status IN
                                   ('New', 'In Progress', 'Awaiting Student', 'Closed')),
    priority                     TEXT    NOT NULL DEFAULT 'Normal' CHECK (priority IN
                                   ('Low', 'Normal', 'High', 'Urgent')),
    assigned_staff_id            INTEGER,
    special_category_consent_at  TEXT,
    is_archived                  INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
    archived_at                  TEXT,
    archived_by                  INTEGER,
    created_at                   TEXT    NOT NULL,
    updated_at                   TEXT    NOT NULL,
    closed_at                    TEXT,
    -- Only a Closed case can be archived (the same rule is also checked in the service layer).
    CHECK (is_archived = 0 OR status = 'Closed'),
    -- Wellbeing and Disability are special category data, so consent must be recorded.
    CHECK (category NOT IN ('Wellbeing', 'Disability') OR special_category_consent_at IS NOT NULL)
);

-- These indexes match the main queries: student list, staff list and admin filters.
CREATE INDEX IF NOT EXISTS idx_cases_student  ON support_cases (student_user_id);
CREATE INDEX IF NOT EXISTS idx_cases_staff    ON support_cases (assigned_staff_id, status);
CREATE INDEX IF NOT EXISTS idx_cases_status   ON support_cases (status, is_archived);
CREATE INDEX IF NOT EXISTS idx_cases_created  ON support_cases (created_at);

-- Case history. Students only ever see rows with visible_to_student = 1.
CREATE TABLE IF NOT EXISTS case_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id             INTEGER NOT NULL REFERENCES support_cases (id) ON DELETE CASCADE,
    actor_user_id       INTEGER NOT NULL,
    event_type          TEXT    NOT NULL CHECK (event_type IN
                          ('CREATED', 'STATUS_CHANGED', 'ASSIGNED', 'MESSAGE', 'PRIORITY_CHANGED', 'ARCHIVED')),
    old_value           TEXT,
    new_value           TEXT,
    message_enc         TEXT,
    visible_to_student  INTEGER NOT NULL DEFAULT 1 CHECK (visible_to_student IN (0, 1)),
    created_at          TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_case ON case_events (case_id, id);

-- Internal Staff Notes. A separate table (not a column) so that student code paths
-- never select them, even by mistake.
CREATE TABLE IF NOT EXISTS case_notes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         INTEGER NOT NULL REFERENCES support_cases (id) ON DELETE CASCADE,
    author_user_id  INTEGER NOT NULL,
    body_enc        TEXT    NOT NULL,
    created_at      TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_case ON case_notes (case_id, id);
