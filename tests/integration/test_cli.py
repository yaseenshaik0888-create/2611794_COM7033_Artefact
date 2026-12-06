# Yaseen Shaik
# STUDENT ID-2611794

"""Integration tests for the operator commands (TC-41, TC-42 and deployment tasks)."""
from cryptography.fernet import Fernet

from app import create_app
from tests.conftest import make_app, raw_db


def test_seed_demo_loads_synthetic_data_once(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["seed-demo"])
    assert result.exit_code == 0 and "Synthetic demo data loaded" in result.output
    with raw_db(app, "users") as conn:
        emails = [r[0] for r in conn.execute("SELECT email FROM users")]
    assert len(emails) == 7 and all(e.endswith(".sscms.example") for e in emails)
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT COUNT(*) FROM support_cases").fetchone()[0] == 8
        assert conn.execute("SELECT COUNT(*) FROM support_cases WHERE is_archived = 1").fetchone()[0] == 1
    assert "already loaded" in runner.invoke(args=["seed-demo"]).output


def test_seed_demo_refused_in_production(tmp_path):
    app = create_app("production", {"DATA_DIR": str(tmp_path), "SECRET_KEY": "s" * 48, "AUDIT_HMAC_KEY": "a" * 48,
                                    "FIELD_ENCRYPTION_KEYS": [Fernet.generate_key().decode()]})
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    assert result.exit_code == 1 and "Refusing" in result.output


def test_create_admin_checks_policy_and_creates_account(app):
    runner = app.test_cli_runner()
    weak = runner.invoke(args=["create-admin", "--email", "boss@staff.sscms.example", "--name", "Boss Person"],
                         input="short\nshort\n")
    assert weak.exit_code == 1 and "not accepted" in weak.output
    ok = runner.invoke(args=["create-admin", "--email", "boss@staff.sscms.example", "--name", "Boss Person"],
                       input="purple river lamp morning\npurple river lamp morning\n")
    assert ok.exit_code == 0
    with raw_db(app, "users") as conn:
        assert conn.execute("SELECT role FROM users WHERE email = 'boss@staff.sscms.example'").fetchone()[0] == "admin"


def test_verify_audit_exit_codes(app):
    runner = app.test_cli_runner()
    runner.invoke(args=["seed-demo"])
    assert runner.invoke(args=["verify-audit"]).exit_code == 0
    with raw_db(app, "audit") as conn:
        conn.execute("DROP TRIGGER audit_log_no_delete")
        conn.execute("DELETE FROM audit_log WHERE id = 5")
    result = runner.invoke(args=["verify-audit"])
    assert result.exit_code == 1 and "BROKEN at entry 6" in result.output


def test_rotate_keys_then_old_key_can_be_removed(tmp_path):
    """TC-42: after rotation, data is readable with the new key alone."""
    old_key, new_key = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    first = make_app(tmp_path, FIELD_ENCRYPTION_KEYS=[old_key])
    first.test_cli_runner().invoke(args=["seed-demo"])
    during = make_app(tmp_path, FIELD_ENCRYPTION_KEYS=[new_key, old_key])
    result = during.test_cli_runner().invoke(args=["rotate-keys"])
    assert result.exit_code == 0 and "Re-encrypted" in result.output
    after = make_app(tmp_path, FIELD_ENCRYPTION_KEYS=[new_key])
    with after.app_context():
        from app.services import crypto

        with raw_db(after, "cases") as conn:
            tokens = [r[0] for r in conn.execute("SELECT description_enc FROM support_cases")]
        assert all(crypto.decrypt(token) for token in tokens)


def test_purge_expired_respects_retention(app):
    """TC-41: only archived cases older than the retention period are deleted."""
    runner = app.test_cli_runner()
    runner.invoke(args=["seed-demo"])
    dry = runner.invoke(args=["purge-expired", "--dry-run"])
    assert "0 archived cases are older" in dry.output
    with raw_db(app, "cases") as conn:
        conn.execute("UPDATE support_cases SET archived_at = '2010-01-01T00:00:00+00:00' WHERE is_archived = 1")
    assert "1 archived cases are older" in runner.invoke(args=["purge-expired", "--dry-run"]).output
    assert "Deleted 1" in runner.invoke(args=["purge-expired"]).output
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT COUNT(*) FROM support_cases").fetchone()[0] == 7
        assert conn.execute("SELECT COUNT(*) FROM support_cases WHERE is_archived = 1").fetchone()[0] == 0
    assert runner.invoke(args=["verify-audit"]).exit_code == 0


def test_init_db_is_idempotent(app):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["init-db"]).exit_code == 0


def test_seeded_accounts_have_unique_salted_hashes(app):
    """Each demo account gets its own salt, so equal passwords never give equal hashes."""
    app.test_cli_runner().invoke(args=["seed-demo"])
    with raw_db(app, "users") as conn:
        hashes = [row[0] for row in conn.execute("SELECT password_hash FROM users")]
    assert len(set(hashes)) == len(hashes) == 7

def test_show_encrypted_prints_only_ciphertext_and_hashes(app):
    runner = app.test_cli_runner()
    runner.invoke(args=["seed-demo"])
    result = runner.invoke(args=["show-encrypted"])
    assert result.exit_code == 0
    # Fernet tokens start with gAAAAA and bcrypt hashes with $2b$.
    assert "summary_enc     = gAAAAA" in result.output and "body_enc = gAAAAA" in result.output
    assert "$2b$" in result.output
    # The plain text of the seeded case must not appear, because it is stored encrypted.
    assert "Extension request" not in result.output and "chest infection" not in result.output
