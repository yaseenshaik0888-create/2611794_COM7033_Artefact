"""
Operator commands, run with "flask --app wsgi <command>".

    init-db        create the three databases (safe to run again)
    create-admin   create the first administrator account (interactive, for production)
    seed-demo      fill the databases with SYNTHETIC demo data (refused in production)
    verify-audit   check the HMAC chain of the audit log (exit code 1 if broken)
"""
import sys

import click
from flask import current_app
from flask.cli import with_appcontext
from flask_login import login_user, logout_user

from .db import init_databases
from .models import ROLE_ADMIN, User, utc_now_iso
from .repositories import users as users_repo
from .services import audit, passwords, workflow

# Shared password for the synthetic demo accounts only. It is printed in the README so that
# markers can log in. The seed command refuses to run in production, so it cannot reach a real system.
DEMO_PASSWORD = "Demo-Passphrase-2026"


def register_cli(app):
    app.cli.add_command(init_db_command)
    app.cli.add_command(create_admin_command)
    app.cli.add_command(seed_demo_command)
    app.cli.add_command(verify_audit_command)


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
        pw_hash = passwords.hash_password(DEMO_PASSWORD)
        ids = {}
        for email, name, role, number, course in _DEMO_USERS:
            ids[email] = users_repo.create_user(email=email, full_name=name, role=role, password_hash=pw_hash,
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
