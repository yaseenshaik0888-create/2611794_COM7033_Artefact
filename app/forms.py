# Yaseen Shaik
# STUDENT ID-2611794

"""
Forms with server-side validation (Flask-WTF / WTForms).

Every form here:
    - carries a CSRF token automatically (FlaskForm), checked on every POST (threat T-03)
    - validates on the SERVER with length limits and allow-lists (threats T-05, T-06, T-13)
Browser checks such as "required" or "maxlength" are only for convenience; an attacker can
remove them, so the rules below are the ones that really count.
"""
import re

from flask_wtf import FlaskForm
from wtforms import BooleanField, EmailField, PasswordField, SelectField, StringField, TextAreaField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import AnyOf, DataRequired, Email, EqualTo, Length, Regexp, ValidationError

from .models import CATEGORIES, PRIORITIES, SPECIAL_CATEGORIES, STATUSES
from .services.passwords import password_problems

# Allow-list patterns. Names may contain letters (including accented letters), spaces,
# apostrophes, hyphens and dots, which covers real names without allowing markup.
NAME_PATTERN = r"^[A-Za-zÀ-ɏ][A-Za-zÀ-ɏ' .\-]{1,99}$"
COURSE_PATTERN = r"^[A-Za-z0-9À-ɏ][A-Za-z0-9À-ɏ ,.&()'\-]{1,119}$"
# Student ID format used by this university: one letter followed by seven digits, e.g. S2400001.
STUDENT_NUMBER_PATTERN = r"^[A-Za-z]\d{7}$"


def choice(value, label=None):
    """One option for a drop-down list (WTForms 3.3 style)."""
    return SelectChoice(value=value, label=label if label is not None else str(value))


def _strip(value):
    return value.strip() if isinstance(value, str) else value


def _upper(value):
    return value.strip().upper() if isinstance(value, str) else value


class _PasswordPolicyMixin:
    """Shared check that applies the password policy from services/passwords.py."""

    def _check_policy(self, field, email=None, full_name=None):
        problems = password_problems(field.data, email=email, full_name=full_name)
        if problems:
            raise ValidationError(" ".join(problems))


class LoginForm(FlaskForm):
    # The login form only checks that something was typed. It must not say "this email is not
    # registered" or "invalid email format", because that would help account enumeration.
    email = StringField("Email address", validators=[DataRequired(), Length(max=254)], filters=[_strip],
                        render_kw={"autocomplete": "username", "autocapitalize": "none", "spellcheck": "false"})
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)],
                             render_kw={"autocomplete": "current-password"})


class RegistrationForm(_PasswordPolicyMixin, FlaskForm):
    # Note: there is NO role field. The role is always set to "student" in the code, so a
    # user cannot make themselves staff or admin by adding a field to the request (T-19).
    student_number = StringField(
        "Student ID", filters=[_upper],
        validators=[DataRequired(), Regexp(STUDENT_NUMBER_PATTERN, message="Enter your Student ID, for example S2400001.")],
        render_kw={"autocomplete": "off", "maxlength": 8},
    )
    full_name = StringField(
        "Full name", filters=[_strip],
        validators=[DataRequired(), Length(min=2, max=100),
                    Regexp(NAME_PATTERN, message="Use letters, spaces, apostrophes, hyphens and dots only.")],
        render_kw={"autocomplete": "name", "maxlength": 100},
    )
    course = StringField(
        "Course", filters=[_strip],
        validators=[DataRequired(), Length(min=2, max=120),
                    Regexp(COURSE_PATTERN, message="Use letters, numbers, spaces and simple punctuation only.")],
        render_kw={"maxlength": 120},
    )
    email = EmailField(
        "University email address", filters=[_strip],
        validators=[DataRequired(), Length(max=254), Email(check_deliverability=False, message="Enter a valid email address.")],
        render_kw={"autocomplete": "email", "maxlength": 254},
    )
    password = PasswordField("Password", validators=[DataRequired()], render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="The two passwords do not match.")],
        render_kw={"autocomplete": "new-password"},
    )
    accept_privacy = BooleanField(
        "I have read the privacy notice and understand how my information will be used.",
        validators=[DataRequired(message="Please confirm that you have read the privacy notice.")],
    )

    def validate_password(self, field):
        self._check_policy(field, email=self.email.data, full_name=self.full_name.data)


class ChangePasswordForm(_PasswordPolicyMixin, FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)],
                                     render_kw={"autocomplete": "current-password"})
    new_password = PasswordField("New password", validators=[DataRequired()], render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField(
        "Confirm new password",
        validators=[DataRequired(), EqualTo("new_password", message="The two passwords do not match.")],
        render_kw={"autocomplete": "new-password"},
    )

    def __init__(self, *args, user_email=None, user_name=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._user_email = user_email
        self._user_name = user_name

    def validate_new_password(self, field):
        self._check_policy(field, email=self._user_email, full_name=self._user_name)
        if field.data and field.data == self.current_password.data:
            raise ValidationError("The new password must be different from the current one.")


class MfaCodeForm(FlaskForm):
    code = StringField(
        "6-digit code from your authenticator app", filters=[_strip],
        validators=[DataRequired(), Regexp(r"^\d{6}$", message="Enter the 6 digits shown in your app.")],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": 6},
    )


class MfaDisableForm(FlaskForm):
    password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)],
                             render_kw={"autocomplete": "current-password"})
    code = StringField(
        "Current 6-digit code", filters=[_strip],
        validators=[DataRequired(), Regexp(r"^\d{6}$", message="Enter the 6 digits shown in your app.")],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": 6},
    )


class NewCaseForm(FlaskForm):
    category = SelectField(
        "Support category",
        # The first option is an empty prompt; AnyOf below makes sure only real categories pass.
        choices=[choice("", "Choose a category")] + [choice(c) for c in CATEGORIES],
        validators=[DataRequired(message="Please choose a category."),
                    AnyOf(CATEGORIES, message="Please choose a valid category.")],
    )
    summary = StringField(
        "Short summary", filters=[_strip],
        validators=[DataRequired(), Length(min=5, max=120)],
        render_kw={"maxlength": 120},
    )
    description = TextAreaField(
        "Describe what you need help with",
        filters=[lambda value: normalise_whitespace(value)],
        validators=[DataRequired(), Length(min=20, max=4000)],
        render_kw={"maxlength": 4000, "rows": 8},
    )
    special_category_consent = BooleanField(
        "I give my explicit consent for the Student Support Service to store and use the health, "
        "wellbeing or disability information in this request to provide me with support."
    )

    def validate_special_category_consent(self, field):
        # UK GDPR Article 9: health data needs a lawful condition. We use explicit consent,
        # so the request is refused without it. The database CHECK enforces the same rule.
        if self.category.data in SPECIAL_CATEGORIES and not field.data:
            raise ValidationError("Consent is needed for Wellbeing and Disability requests.")


class MessageForm(FlaskForm):
    message = TextAreaField(
        "Message",
        filters=[lambda value: normalise_whitespace(value)],
        validators=[DataRequired(), Length(min=2, max=2000)],
        render_kw={"maxlength": 2000, "rows": 4},
    )


class StatusForm(FlaskForm):
    # Choices are filled in the view with the statuses allowed from the current one, but the
    # AnyOf check and the workflow service still refuse anything outside the official list.
    new_status = SelectField("New status", choices=[], validators=[DataRequired(), AnyOf(STATUSES)])


class PriorityForm(FlaskForm):
    priority = SelectField("Priority", choices=[choice(p) for p in PRIORITIES],
                           validators=[DataRequired(), AnyOf(PRIORITIES)])


class NoteForm(FlaskForm):
    note = TextAreaField(
        "Internal note",
        filters=[lambda value: normalise_whitespace(value)],
        validators=[DataRequired(), Length(min=2, max=4000)],
        render_kw={"maxlength": 4000, "rows": 4},
    )


class AssignForm(FlaskForm):
    # Choices are the active staff accounts, filled in the view. coerce=int means anything that
    # is not a number fails validation before reaching the service.
    staff_id = SelectField("Assign to", coerce=int, choices=[], validators=[DataRequired()])


class ConfirmForm(FlaskForm):
    """Used for actions that are hard to undo (archive, deactivate). A checkbox instead of a
    JavaScript pop-up keeps it accessible and works with our strict CSP."""

    confirm = BooleanField("I confirm this action", validators=[DataRequired(message="Please tick the box to confirm.")])


class CreateUserForm(_PasswordPolicyMixin, FlaskForm):
    full_name = StringField(
        "Full name", filters=[_strip],
        validators=[DataRequired(), Length(min=2, max=100),
                    Regexp(NAME_PATTERN, message="Use letters, spaces, apostrophes, hyphens and dots only.")],
    )
    email = EmailField("Email address", filters=[_strip],
                       validators=[DataRequired(), Length(max=254), Email(check_deliverability=False)])
    role = SelectField("Role", choices=[choice("staff", "Support staff"), choice("admin", "Administrator")],
                       validators=[DataRequired(), AnyOf(["staff", "admin"])])
    password = PasswordField("Initial password", validators=[DataRequired()], render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField(
        "Confirm initial password",
        validators=[DataRequired(), EqualTo("password", message="The two passwords do not match.")],
        render_kw={"autocomplete": "new-password"},
    )

    def validate_password(self, field):
        self._check_policy(field, email=self.email.data, full_name=self.full_name.data)


class RoleForm(FlaskForm):
    role = SelectField("New role", choices=[choice("staff", "Support staff"), choice("admin", "Administrator")],
                       validators=[DataRequired(), AnyOf(["staff", "admin"])])
    confirm = BooleanField("I confirm this change of access rights",
                           validators=[DataRequired(message="Please tick the box to confirm.")])


def normalise_whitespace(text):
    """Trim and limit runs of blank lines in free text, without changing the words."""
    if not isinstance(text, str):
        return text
    text = text.replace("\r\n", "\n").strip()
    return re.sub(r"\n{3,}", "\n\n", text)
