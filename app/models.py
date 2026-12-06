# Yaseen Shaik
# STUDENT ID-2611794

"""
Domain constants and the User class used by Flask-Login.

The allowed values below are the single source of truth for roles, categories, statuses and
priorities. Forms, services and the database CHECK constraints all use the same lists, so a
value that is not in these lists is rejected at every layer.
"""
from datetime import datetime, timezone

from flask_login import UserMixin

ROLE_STUDENT = "student"
ROLE_STAFF = "staff"
ROLE_ADMIN = "admin"
ROLES = (ROLE_STUDENT, ROLE_STAFF, ROLE_ADMIN)
ROLE_LABELS = {ROLE_STUDENT: "Student", ROLE_STAFF: "Support staff", ROLE_ADMIN: "Administrator"}

# Support categories exactly as given in the scenario.
CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
# Wellbeing and disability details are health data, which is special category data under
# UK GDPR Article 9, so these two categories need explicit consent before we store them.
SPECIAL_CATEGORIES = frozenset({"Wellbeing", "Disability"})

# Case statuses exactly as given in the scenario.
STATUS_NEW = "New"
STATUS_IN_PROGRESS = "In Progress"
STATUS_AWAITING = "Awaiting Student"
STATUS_CLOSED = "Closed"
STATUSES = (STATUS_NEW, STATUS_IN_PROGRESS, STATUS_AWAITING, STATUS_CLOSED)

PRIORITIES = ("Low", "Normal", "High", "Urgent")


def utc_now():
    return datetime.now(timezone.utc)


def utc_now_iso():
    """Current time as ISO 8601 text in UTC. All dates are stored this way."""
    return utc_now().isoformat(timespec="seconds")


class User(UserMixin):
    """A logged-in user, built from a row of the users table.

    The password hash and the TOTP secret are deliberately NOT copied into this object, so they
    can never be passed to a template by mistake.
    """

    def __init__(self, row):
        self.id = row["id"]
        self.email = row["email"]
        self.full_name = row["full_name"]
        self.role = row["role"]
        self.student_number = row["student_number"]
        self.course = row["course"]
        self._active = bool(row["is_active"])
        self.session_version = row["session_version"]
        self.mfa_enabled = bool(row["mfa_enabled"])
        self.last_login_at = row["last_login_at"]

    # Flask-Login uses get_id() to store the user in the session. We add the session version,
    # so that when the version in the database is increased, old cookies no longer match.
    def get_id(self):
        return f"{self.id}:{self.session_version}"

    @property
    def is_active(self):
        # A deactivated account cannot log in and any open session is rejected.
        return self._active

    @property
    def role_label(self):
        return ROLE_LABELS.get(self.role, self.role)

    @property
    def is_student(self):
        return self.role == ROLE_STUDENT

    @property
    def is_staff(self):
        return self.role == ROLE_STAFF

    @property
    def is_admin(self):
        return self.role == ROLE_ADMIN
