# Yaseen Shaik
# STUDENT ID-2611794

"""
Database connections for the three separate SQLite databases.

    users.db  - identities, roles, password hashes
    cases.db  - support cases, history and internal notes (sensitive fields encrypted)
    audit.db  - append-only audit log

This follows the sqlite3 method taught in the module (sqlite3.connect, sqlite3.Row,
parameterised queries with ? placeholders), with one connection per database per request.
Connections are opened only when a request needs them and are always closed at the end of the
request, so no file stays locked.
"""
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, g

DATABASES = ("users", "cases", "audit")
SCHEMA_DIR = Path(__file__).resolve().parent / "schema"


def _db_path(name):
    if name not in DATABASES:
        # Only the three known names are allowed, so a file path can never come from input.
        raise ValueError(f"Unknown database '{name}'")
    return Path(current_app.config["DATA_DIR"]) / f"{name}.db"


def _connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    # Real foreign keys inside a database (for example case_notes -> support_cases).
    conn.execute("PRAGMA foreign_keys = ON")
    # When rows are deleted (for example by the retention purge), overwrite the old content
    # with zeros instead of leaving it readable inside the database file.
    conn.execute("PRAGMA secure_delete = ON")
    return conn


def get_db(name):
    """Return the open connection for 'users', 'cases' or 'audit' for this request."""
    if "dbs" not in g:
        g.dbs = {}
    if name not in g.dbs:
        g.dbs[name] = _connect(_db_path(name))
    return g.dbs[name]


def close_dbs(_exc=None):
    """Close every connection opened in this request (registered as a teardown function)."""
    dbs = g.pop("dbs", {})
    for conn in dbs.values():
        conn.close()


@contextmanager
def transaction(name):
    """Run several statements as one unit: either all are saved or none.

    Example: changing a case status and adding the history event must happen together,
    otherwise the history would not match the case.
    """
    conn = get_db(name)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_databases(app):
    """Create the tables in all three databases if they do not exist yet.

    The scripts only use CREATE ... IF NOT EXISTS, so running this again is safe.
    """
    Path(app.config["DATA_DIR"]).mkdir(parents=True, exist_ok=True)
    for name in DATABASES:
        path = Path(app.config["DATA_DIR"]) / f"{name}.db"
        conn = _connect(path)
        try:
            # WAL mode lets readers continue while one request is writing.
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript((SCHEMA_DIR / f"{name}.sql").read_text(encoding="utf-8"))
            conn.commit()
        finally:
            conn.close()


def init_app(app):
    app.teardown_appcontext(close_dbs)
    init_databases(app)
