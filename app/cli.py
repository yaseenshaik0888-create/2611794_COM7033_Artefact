# Yaseen Shaik
# STUDENT ID-2611794

"""
Operator commands, run with "flask --app wsgi <command>".

    init-db        create the three databases (safe to run again)
    create-admin   create the first administrator account (interactive, for production)
    seed-demo      fill the databases with SYNTHETIC demo data (refused in production)
    verify-audit   check the HMAC chain of the audit log (exit code 1 if broken)
    rotate-keys    re-encrypt all encrypted fields with the newest Fernet key
    purge-expired  delete archived cases that are older than the retention period
    show-encrypted print raw database rows, to show that sensitive fields are encrypted
"""
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

import click
from flask import current_app
from flask.cli import with_appcontext
from flask_login import login_user, logout_user

from .db import get_db, init_databases, transaction
from .models import ROLE_ADMIN, User, utc_now, utc_now_iso
from .repositories import cases as cases_repo
from .repositories import users as users_repo
from .services import audit, crypto, passwords, workflow

# Shared password for the synthetic demo accounts only. It is printed in the README so that
# markers can log in. The seed command refuses to run in production, so it cannot reach a real system.
# Bandit B105 note: this is the shared password of the SYNTHETIC demo accounts only. It is
# documented in the README for marking, and the seed command refuses to run in production.
DEMO_PASSWORD = "Demo-Passphrase-2026"  # nosec B105


def register_cli(app):
    app.cli.add_command(init_db_command)
    app.cli.add_command(create_admin_command)
    app.cli.add_command(seed_demo_command)
    app.cli.add_command(verify_audit_command)
    app.cli.add_command(rotate_keys_command)
    app.cli.add_command(purge_expired_command)
    app.cli.add_command(show_encrypted_command)


@click.command("init-db")
@with_appcontext
def init_db_command():
    init_databases(current_app)
    click.echo(f"Databases ready in {current_app.config['DATA_DIR']}")


@click.command("create-admin")
@with_appcontext
@click.option("--email", prompt="Administrator email")
@click.option("--name", prompt="Full name")
@click.password_option(prompt="Password (at least 15 characters)")
def create_admin_command(email, name, password):
    """Create an administrator. The password is typed twice and never echoed."""
    with current_app.test_request_context("/cli/create-admin"):
        problems = passwords.password_problems(password, email=email, full_name=name)
        if problems:
            click.echo("Password not accepted: " + " ".join(problems))
            sys.exit(1)
        if users_repo.email_exists(email):
            click.echo("An account with this email already exists.")
            sys.exit(1)
        user_id = users_repo.create_user(email=email.lower(), full_name=name, role=ROLE_ADMIN,
                                         password_hash=passwords.hash_password(password))
        audit.record("USER_CREATED", target_type="account", target_ref=user_id,
                     details="first administrator created from the command line")
    click.echo(f"Administrator account created for {email}.")


def _short(value, width=60):
    text = str(value)
    return text if len(text) <= width else text[:width] + "..."


@click.command("show-encrypted")
@with_appcontext
def show_encrypted_command():
    """Show what an attacker would see if they copied the database files.

    The files are opened directly with sqlite3, without the encryption keys, exactly as a stolen
    copy would be read. Sensitive fields appear only as Fernet ciphertext, passwords only as bcrypt
    hashes, and cases.db holds no names, emails or student numbers. Used in the demonstration.
    """
    data_dir = Path(current_app.config["DATA_DIR"])
    with sqlite3.connect(data_dir / "cases.db") as conn:
        click.echo("cases.db  support_cases (first 3 rows, read directly from the file)")
        for row in conn.execute("SELECT reference, student_user_id, category, status, summary_enc, "
                                "description_enc FROM support_cases ORDER BY id LIMIT 3"):
            click.echo(f"  {row[0]}  student_user_id={row[1]}  {row[2]}  {row[3]}")
            click.echo(f"    summary_enc     = {_short(row[4])}")
            click.echo(f"    description_enc = {_short(row[5])}")
        click.echo("cases.db  case_notes (internal staff notes)")
        for row in conn.execute("SELECT case_id, body_enc FROM case_notes ORDER BY id LIMIT 2"):
            click.echo(f"  case_id={row[0]}  body_enc = {_short(row[1])}")
    with sqlite3.connect(data_dir / "users.db") as conn:
        click.echo("users.db  users (password column)")
        for row in conn.execute("SELECT email, role, password_hash FROM users ORDER BY id LIMIT 3"):
            click.echo(f"  {row[0]:<38} {row[1]:<8} {_short(row[2], 40)}")


@click.command("verify-audit")
@with_appcontext
def verify_audit_command():
    with current_app.test_request_context("/cli/verify-audit"):
        valid, checked, bad_id = audit.verify_chain()
    if valid:
        click.echo(f"Audit log OK: {checked} entries verified.")
    else:
        click.echo(f"Audit log BROKEN at entry {bad_id} (after {checked} valid entries).")
        sys.exit(1)


@click.command("rotate-keys")
@with_appcontext
def rotate_keys_command():
    """Re-encrypt every encrypted value with the FIRST key in FIELD_ENCRYPTION_KEYS.

    Steps for a key change (also in the Deployment Guide):
      1. Generate a new key and put it FIRST in FIELD_ENCRYPTION_KEYS, keeping the old key after it.
      2. Restart the app, then run this command.
      3. Remove the old key from FIELD_ENCRYPTION_KEYS and restart again.
    MultiFernet.rotate() decrypts with whichever key works and encrypts again with the first key.
    """
    with current_app.test_request_context("/cli/rotate-keys"):
        count = 0
        with transaction("cases") as conn:
            for table, row_id, column, token in list(cases_repo.all_encrypted_fields()):
                cases_repo.replace_ciphertext(conn, table, row_id, column, crypto.rotate(token))
                count += 1
        users_conn = get_db("users")
        for row in users_repo.all_mfa_secrets():
            users_repo.replace_mfa_secret_ciphertext(row["id"], crypto.rotate(row["mfa_secret_enc"]))
            count += 1
        users_conn.commit()
        audit.record("KEYS_ROTATED", details=f"{count} encrypted values re-encrypted with the current key")
    click.echo(f"Re-encrypted {count} values with the current primary key.")


@click.command("purge-expired")
@click.option("--dry-run", is_flag=True, help="Only list the cases that would be deleted.")
@with_appcontext
def purge_expired_command(dry_run):
    """Delete archived cases older than RETENTION_DAYS (UK GDPR storage limitation).

    The audit entries about these cases are kept; they hold no case content, only references.
    """
    days = current_app.config["RETENTION_DAYS"]
    cutoff = (utc_now() - timedelta(days=days)).isoformat(timespec="seconds")
    with current_app.test_request_context("/cli/purge-expired"):
        expired = cases_repo.list_expired_archived(cutoff)
        if dry_run:
            for row in expired:
                click.echo(f"would delete {row['reference']} (archived {row['archived_at']})")
            click.echo(f"{len(expired)} archived cases are older than {days} days.")
            return
        with transaction("cases") as conn:
            for row in expired:
                cases_repo.delete_case(conn, row["id"])
        # secure_delete overwrote the rows; this also clears the old pages out of the WAL file.
        get_db("cases").execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for row in expired:
            audit.record("RETENTION_PURGE", target_type="case", target_ref=row["reference"],
                         details=f"archived {row['archived_at']}, retention {days} days")
    click.echo(f"Deleted {len(expired)} archived cases older than {days} days.")


# ---------------------------------------------------------------- synthetic demo data

_DEMO_USERS = [
    # (email, full name, role, student number, course)
    ("kavya.rao@staff.sscms.example", "Kavya Rao", "admin", None, None),
    ("daniel.okafor@staff.sscms.example", "Daniel Okafor", "staff", None, None),
    ("sarah.collins@staff.sscms.example", "Sarah Collins", "staff", None, None),
    ("arjun.mehta@student.sscms.example", "Arjun Mehta", "student", "S2400001", "BSc (Hons) Computer Science"),
    ("emily.clarke@student.sscms.example", "Emily Clarke", "student", "S2400002", "BA (Hons) Psychology"),
    ("liam.turner@student.sscms.example", "Liam Turner", "student", "S2400003", "BSc (Hons) Nursing"),
    ("aisha.khan@student.sscms.example", "Aisha Khan", "student", "S2400004", "MSc Data Science"),
]


def _as(email):
    """Act as a demo user, so that every seeded action goes through the normal rules and audit."""
    logout_user()
    user = User(users_repo.get_by_email(email))
    login_user(user)
    return user


def _case(reference, user):
    return workflow.get_case_for_user(user, reference)


@click.command("seed-demo")
@with_appcontext
def seed_demo_command():
    """Create synthetic users and cases for demonstration and marking."""
    if current_app.config["ENV_NAME"] == "production":
        click.echo("Refusing to load demo data in production.")
        sys.exit(1)
    with current_app.test_request_context("/cli/seed-demo"):
        if users_repo.email_exists(_DEMO_USERS[0][0]):
            click.echo("Demo data is already loaded.")
            return
        ids = {}
        for email, name, role, number, course in _DEMO_USERS:
            # Hash separately for each account, so every stored hash has its own random salt.
            ids[email] = users_repo.create_user(email=email, full_name=name, role=role,
                                                password_hash=passwords.hash_password(DEMO_PASSWORD),
                                                student_number=number, course=course,
                                                privacy_accepted_at=None if role != "student" else utc_now_iso())
        daniel, sarah = ids["daniel.okafor@staff.sscms.example"], ids["sarah.collins@staff.sscms.example"]

        # Arjun: academic case in progress, and a financial case waiting for assignment.
        arjun = _as("arjun.mehta@student.sscms.example")
        r1 = workflow.create_case(arjun, "Academic", "Extension request for AI coursework",
                                  "I was unwell for most of last week with a chest infection and could not work on my "
                                  "COM7025 coursework. I would like to ask for a one week extension. I have a note from the GP.", False)
        r2 = workflow.create_case(arjun, "Financial", "Support with hardship fund application",
                                  "My part-time job hours were cut and I am struggling to pay rent this month. I would like "
                                  "help applying to the student hardship fund.", False)

        # Emily: wellbeing case (special category, consent given) and an accommodation case.
        emily = _as("emily.clarke@student.sscms.example")
        r3 = workflow.create_case(emily, "Wellbeing", "Struggling with exam anxiety",
                                  "I have been having panic attacks before exams and I am not sleeping well. I would like to "
                                  "talk to someone and find out if any exam arrangements are possible.", True)
        r4 = workflow.create_case(emily, "Accommodation", "Damp and mould in my halls room",
                                  "There is black mould on the wall next to my bed and the window does not close properly. "
                                  "I reported it to the halls office two weeks ago but nothing has happened.", False)

        # Liam: disability case (special category) and a simple closed case.
        liam = _as("liam.turner@student.sscms.example")
        r5 = workflow.create_case(liam, "Disability", "Reasonable adjustments for clinical placement",
                                  "I have dyslexia and I am starting a clinical placement next month. I would like to discuss "
                                  "adjustments such as extra time for written handovers.", True)
        r6 = workflow.create_case(liam, "Other", "Replacement student ID card",
                                  "I lost my student ID card on the bus. How do I get a replacement so I can access the library?", False)

        # Aisha: two new cases, one of them waiting for assignment.
        aisha = _as("aisha.khan@student.sscms.example")
        r7 = workflow.create_case(aisha, "Academic", "Change of dissertation supervisor",
                                  "My dissertation supervisor has left the university. I would like to know who will supervise "
                                  "my project and whether my deadline changes.", False)
        r8 = workflow.create_case(aisha, "Wellbeing", "Feeling isolated as an international student",
                                  "I moved to the UK this term and I am finding it hard to make friends. I feel lonely most "
                                  "evenings and it is affecting my studies.", True)

        # Administrator assigns most cases; r2 and r7 stay unassigned for the demo.
        admin = _as("kavya.rao@staff.sscms.example")
        for ref, staff_id in ((r1, daniel), (r3, sarah), (r4, daniel), (r5, sarah), (r6, daniel), (r8, sarah)):
            workflow.assign_case(admin, _case(ref, admin), staff_id)

        # Daniel works on his cases.
        dan = _as("daniel.okafor@staff.sscms.example")
        workflow.change_status(dan, _case(r1, dan), "In Progress")
        workflow.staff_message(dan, _case(r1, dan), "Hello Arjun, thank you for letting us know. Please send the GP note "
                               "to your module leader and I will confirm the extension once it is approved.")
        workflow.add_note(dan, _case(r1, dan), "Module leader contacted by email. Extension likely to be approved.")
        workflow.change_status(dan, _case(r4, dan), "In Progress")
        workflow.add_note(dan, _case(r4, dan), "Raised urgent repair ticket with the halls maintenance team.")
        workflow.staff_message(dan, _case(r4, dan), "The maintenance team fixed the window and treated the mould today. "
                               "Please let us know if the problem comes back.")
        workflow.change_status(dan, _case(r4, dan), "Closed")
        workflow.change_status(dan, _case(r6, dan), "Closed")

        # Sarah works on hers, including special category cases.
        sar = _as("sarah.collins@staff.sscms.example")
        workflow.change_status(sar, _case(r3, sar), "In Progress")
        workflow.add_note(sar, _case(r3, sar), "Discussed with the counselling team. Added to the priority waiting list.")
        workflow.staff_message(sar, _case(r3, sar), "Hi Emily, I have referred you to the counselling service. Could you "
                               "tell me which exams you have in January so that we can look at exam arrangements?")
        workflow.change_status(sar, _case(r3, sar), "Awaiting Student")
        workflow.change_status(sar, _case(r5, sar), "In Progress")
        workflow.change_priority(sar, _case(r5, sar), "High")
        workflow.add_note(sar, _case(r5, sar), "Placement starts in four weeks. Disability adviser booked for Thursday.")

        # Administrator archives the closed accommodation case.
        admin = _as("kavya.rao@staff.sscms.example")
        workflow.archive_case(admin, _case(r4, admin))
        logout_user()

    click.echo("Synthetic demo data loaded. All demo accounts use the password: " + DEMO_PASSWORD)
