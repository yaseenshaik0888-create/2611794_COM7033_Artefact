# Yaseen Shaik
# STUDENT ID-2611794

"""
Shared pytest fixtures.

Each test gets a brand new app with its own temporary folder for the three databases and its own
random keys, so tests never share data and never touch the real instance/ databases.

CSRF protection stays ON in the tests. The Browser helper below reads the CSRF token from the
form page first, exactly like a real browser would, so the tests also prove that the normal
forms work with CSRF enabled.
"""
import re
import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from app import create_app
from app.repositories import users as users_repo
from app.services import passwords

PASSWORD = "purple river lamp morning"
TOKEN_PATTERN = re.compile(r'name="csrf_token" value="([^"]+)"')


def make_app(tmp_path, **overrides):
    settings = {
        "DATA_DIR": str(tmp_path / "data"),
        "SECRET_KEY": "test-secret-key-for-pytest-only-0123456789",
        "FIELD_ENCRYPTION_KEYS": [Fernet.generate_key().decode()],
        "AUDIT_HMAC_KEY": "test-audit-hmac-key-for-pytest-only-0123456789",
    }
    settings.update(overrides)
    return create_app("testing", settings)


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


class Browser:
    """Wraps the Flask test client and handles CSRF tokens like a real browser."""

    def __init__(self, client):
        self.client = client

    def get(self, path, **kwargs):
        return self.client.get(path, **kwargs)

    def token(self, page):
        html = self.client.get(page).get_data(as_text=True)
        match = TOKEN_PATTERN.search(html)
        assert match, f"No CSRF token found on {page}"
        return match.group(1)

    def post(self, path, data=None, form_page=None, **kwargs):
        data = dict(data or {})
        data.setdefault("csrf_token", self.token(form_page or path))
        return self.client.post(path, data=data, **kwargs)

    def login(self, email, password=PASSWORD):
        return self.post("/auth/login", {"email": email, "password": password})

    def logout(self):
        return self.post("/auth/logout", form_page="/auth/account")

    def register(self, student_number="S2400100", email="new.student@student.sscms.example",
                 full_name="Riya Student", course="BSc Computing", password=PASSWORD, **extra):
        data = {"student_number": student_number, "full_name": full_name, "course": course, "email": email,
                "password": password, "confirm_password": password, "accept_privacy": "y"}
        data.update(extra)
        return self.post("/auth/register", data)

    def new_case(self, category="Academic", summary="Extension request",
                 description="I was ill last week and need an extension for my coursework.", consent=False):
        data = {"category": category, "summary": summary, "description": description}
        if consent:
            data["special_category_consent"] = "y"
        response = self.post("/student/cases/new", data)
        assert response.status_code == 302, response.get_data(as_text=True)[:500]
        return response.headers["Location"].rsplit("/", 1)[1]


@pytest.fixture
def browser(app):
    return Browser(app.test_client())


@pytest.fixture
def new_browser(app):
    """Factory for extra, independent browsers (for example a second user)."""
    return lambda: Browser(app.test_client())


@pytest.fixture
def people(app):
    """Create a standard set of users directly in the database (fast, no HTTP)."""
    with app.app_context():
        pw_hash = passwords.hash_password(PASSWORD)
        ids = {
            "student": users_repo.create_user("stu.one@student.sscms.example", "Stu One", "student", pw_hash,
                                              "S2400001", "BSc Computing"),
            "student2": users_repo.create_user("stu.two@student.sscms.example", "Stu Two", "student", pw_hash,
                                               "S2400002", "BA History"),
            "staff": users_repo.create_user("sam.staff@staff.sscms.example", "Sam Staff", "staff", pw_hash),
            "staff2": users_repo.create_user("kim.staff@staff.sscms.example", "Kim Staff", "staff", pw_hash),
            "admin": users_repo.create_user("ada.admin@staff.sscms.example", "Ada Admin", "admin", pw_hash),
            "admin2": users_repo.create_user("bob.admin@staff.sscms.example", "Bob Admin", "admin", pw_hash),
        }
    emails = {
        "student": "stu.one@student.sscms.example", "student2": "stu.two@student.sscms.example",
        "staff": "sam.staff@staff.sscms.example", "staff2": "kim.staff@staff.sscms.example",
        "admin": "ada.admin@staff.sscms.example", "admin2": "bob.admin@staff.sscms.example",
    }
    return {"ids": ids, "emails": emails}


def as_user(new_browser, people, role):
    """Return a Browser that is logged in as the given role from the people fixture."""
    b = new_browser()
    response = b.login(people["emails"][role])
    assert response.status_code == 302, "login failed in test set-up"
    return b


@pytest.fixture
def assigned_case(app, people, new_browser):
    """A case submitted by 'student' and assigned to 'staff' by 'admin', through the real routes."""
    student = as_user(new_browser, people, "student")
    reference = student.new_case(summary="Exam stress", description="I am very stressed about my exams this term.",
                                 category="Wellbeing", consent=True)
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/cases/{reference}"
    response = admin.post(page + "/assign", {"staff_id": people["ids"]["staff"]}, form_page=page)
    assert response.status_code == 302
    return reference


def raw_db(app, name):
    """Open a database file directly, the way an attacker with file access would."""
    return sqlite3.connect(Path(app.config["DATA_DIR"]) / f"{name}.db")


def audit_actions(app):
    with raw_db(app, "audit") as conn:
        return [row[0] for row in conn.execute("SELECT action FROM audit_log ORDER BY id")]
