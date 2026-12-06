# Yaseen Shaik
# STUDENT ID-2611794

"""Unit tests for server-side form validation (TC-02, TC-30, SR-09)."""
import pytest
from werkzeug.datastructures import MultiDict

from app.forms import CreateUserForm, NewCaseForm, RegistrationForm, StatusForm, choice


@pytest.fixture
def form_ctx(app):
    # CSRF is tested separately in the security tests; here we only test field rules.
    app.config["WTF_CSRF_ENABLED"] = False
    with app.test_request_context("/"):
        yield


def _registration(**changes):
    data = {"student_number": "s2400123", "full_name": "Riya O'Neil-Smith", "course": "BSc (Hons) Computing",
            "email": "riya@student.sscms.example", "password": "purple river lamp morning",
            "confirm_password": "purple river lamp morning", "accept_privacy": "y"}
    data.update(changes)
    return RegistrationForm(formdata=MultiDict(data))


def test_valid_registration_passes_and_normalises(form_ctx):
    form = _registration()
    assert form.validate(), form.errors
    assert form.student_number.data == "S2400123"  # upper-cased by the filter


@pytest.mark.parametrize("field, value", [
    ("student_number", "12345678"),
    ("student_number", "S240001"),
    ("full_name", "<script>alert(1)</script>"),
    ("full_name", "R"),
    ("course", "Computing; DROP TABLE users"),
    ("email", "not-an-email"),
    ("password", "short"),
    ("confirm_password", "something else entirely"),
    ("accept_privacy", ""),
])
def test_invalid_registration_fields_are_rejected(form_ctx, field, value):
    """TC-02: allow-list patterns and lengths reject unexpected input."""
    form = _registration(**{field: value})
    assert not form.validate()
    assert field in form.errors


def test_registration_form_has_no_role_field(form_ctx):
    """TC-03 / T-19: there is nothing in the form that could set a role."""
    assert "role" not in _registration()._fields


def test_new_case_requires_consent_for_special_category(form_ctx):
    """TC-30: Wellbeing and Disability need explicit consent (UK GDPR Article 9)."""
    base = {"summary": "Need help", "description": "A description that is long enough to pass."}
    for category in ("Wellbeing", "Disability"):
        assert not NewCaseForm(formdata=MultiDict({**base, "category": category})).validate()
        assert NewCaseForm(formdata=MultiDict({**base, "category": category,
                                               "special_category_consent": "y"})).validate()
    assert NewCaseForm(formdata=MultiDict({**base, "category": "Academic"})).validate()


@pytest.mark.parametrize("category", ["", "Medical", "Academic' OR '1'='1"])
def test_new_case_rejects_unknown_category(form_ctx, category):
    form = NewCaseForm(formdata=MultiDict({"category": category, "summary": "Need help",
                                           "description": "A description that is long enough."}))
    assert not form.validate()


def test_new_case_length_limits(form_ctx):
    too_long = NewCaseForm(formdata=MultiDict({"category": "Other", "summary": "Fine summary",
                                               "description": "x" * 4001}))
    too_short = NewCaseForm(formdata=MultiDict({"category": "Other", "summary": "Fine summary",
                                                "description": "short"}))
    assert not too_long.validate() and not too_short.validate()


def test_status_form_only_accepts_offered_choices(form_ctx):
    """TC-28 / T-06: a status not offered in the drop-down is refused by the form itself."""
    form = StatusForm(formdata=MultiDict({"new_status": "Closed"}))
    form.new_status.choices = [choice("In Progress")]
    assert not form.validate()


def test_create_user_form_limits_roles(form_ctx):
    data = {"full_name": "New Staff", "email": "new@staff.sscms.example", "password": "purple river lamp morning",
            "confirm_password": "purple river lamp morning"}
    assert CreateUserForm(formdata=MultiDict({**data, "role": "staff"})).validate()
    assert not CreateUserForm(formdata=MultiDict({**data, "role": "student"})).validate()
    assert not CreateUserForm(formdata=MultiDict({**data, "role": "superuser"})).validate()
