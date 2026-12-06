# Yaseen Shaik
# STUDENT ID-2611794

"""
Authentication: registration, login, logout and account settings.

Threats handled here (see Design Document, section 6):
    T-01 password guessing      -> bcrypt, password policy, lockout, rate limit
    T-02 session hijack/fixation -> session cleared and rebuilt at login, revoked at logout
    T-04 open redirect          -> safe_next_url
    T-15 account enumeration    -> one generic message and equal timing
    T-19 role escalation        -> role is fixed to "student" at registration
"""
import sqlite3
import time

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..extensions import limiter
from ..forms import ChangePasswordForm, LoginForm, MfaCodeForm, MfaDisableForm, RegistrationForm
from ..models import ROLE_STUDENT, User, utc_now_iso
from ..repositories import users as users_repo
from ..security import safe_next_url, start_session_timers
from ..services import audit, crypto, mfa, passwords

bp = Blueprint("auth", __name__, url_prefix="/auth")

# One message for every kind of login failure, so the page never tells an attacker whether
# the email exists, the password was wrong, or the account is locked.
GENERIC_LOGIN_ERROR = (
    "The email or password is not correct. For your security, an account is locked for "
    "15 minutes after 5 failed attempts."
)


def _login_limit():
    return current_app.config["LOGIN_RATE_LIMIT"]


def _register_limit():
    return current_app.config["REGISTER_RATE_LIMIT"]


def _mfa_limit():
    return current_app.config["MFA_RATE_LIMIT"]


# The second step must be completed within 5 minutes of the correct password.
MFA_PENDING_SECONDS = 300
MFA_MAX_ATTEMPTS = 5


def start_authenticated_session(user_id, next_url=None):
    """Create a brand new session for a user who has fully proved who they are.

    session.clear() throws away everything that was in the session before login. So if an
    attacker managed to plant a session cookie on the victim's browser before login, it is not
    carried into the logged-in session (session fixation defence).
    """
    row = users_repo.get_by_id(user_id)
    session.clear()
    user = User(row)
    login_user(user, remember=False, fresh=True)
    start_session_timers()
    users_repo.record_successful_login(user.id)
    audit.record("LOGIN_SUCCESS", target_type="account", target_ref=user.id)
    first_name = user.full_name.split(" ", 1)[0]
    flash(f"Welcome, {first_name}. You are logged in.", "success")
    return redirect(safe_next_url(next_url) or url_for("main.dashboard"))


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit(_register_limit, methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    form = RegistrationForm()
    if form.validate_on_submit():
        email = form.email.data.lower()
        if users_repo.email_exists(email) or users_repo.student_number_exists(form.student_number.data):
            # We do not say which field already exists.
            flash("We could not create an account with these details. If you already have an account, "
                  "please log in, or contact the Student Support Service.", "danger")
            return render_template("auth/register.html", form=form), 200
        try:
            user_id = users_repo.create_user(
                email=email,
                full_name=form.full_name.data,
                role=ROLE_STUDENT,  # never taken from the request
                password_hash=passwords.hash_password(form.password.data),
                student_number=form.student_number.data,
                course=form.course.data,
                privacy_accepted_at=utc_now_iso(),
            )
        except sqlite3.IntegrityError:
            # Two registrations with the same email at the same moment: the UNIQUE constraint wins.
            flash("We could not create an account with these details.", "danger")
            return render_template("auth/register.html", form=form), 200
        audit.record("REGISTER", target_type="account", target_ref=user_id,
                     actor_user_id=user_id, actor_role=ROLE_STUDENT)
        flash("Your account has been created. Please log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    form = LoginForm()
    next_url = request.args.get("next")
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data
        row = users_repo.get_by_email(email)

        if row is None:
            passwords.dummy_verify(password)  # same work as a real check, so timing is similar
            audit.record("LOGIN_FAILED", outcome="FAILURE", target_type="account",
                         target_ref=audit.mask_email(email), details="unknown account")
        elif users_repo.is_locked(row):
            passwords.dummy_verify(password)
            audit.record("LOGIN_FAILED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                         actor_user_id=row["id"], actor_role=row["role"], details="account is locked")
        elif not row["is_active"]:
            passwords.dummy_verify(password)
            audit.record("LOGIN_FAILED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                         actor_user_id=row["id"], actor_role=row["role"], details="account is deactivated")
        elif not passwords.verify_password(password, row["password_hash"]):
            locked_now = users_repo.record_failed_login(
                row["id"], current_app.config["MAX_FAILED_LOGINS"], current_app.config["LOCKOUT_MINUTES"])
            audit.record("LOGIN_FAILED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                         actor_user_id=row["id"], actor_role=row["role"], details="wrong password")
            if locked_now:
                audit.record("ACCOUNT_LOCKED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                             actor_user_id=row["id"], actor_role=row["role"],
                             details=f"locked for {current_app.config['LOCKOUT_MINUTES']} minutes")
        else:
            # Password is correct.
            if passwords.needs_rehash(row["password_hash"]):
                users_repo.update_password(row["id"], passwords.hash_password(password))
            if row["mfa_enabled"]:
                # Second step needed. Nobody is logged in yet; we only remember who passed step one.
                session.clear()
                session["mfa_pending_user"] = row["id"]
                session["mfa_started"] = time.time()
                session["mfa_attempts"] = 0
                session["mfa_next"] = safe_next_url(next_url)
                return redirect(url_for("auth.mfa_verify"))
            return start_authenticated_session(row["id"], next_url)

        flash(GENERIC_LOGIN_ERROR, "danger")
    return render_template("auth/login.html", form=form, next_url=safe_next_url(next_url))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Logout is POST only (with CSRF token), so a link on another site cannot log users out."""
    user_id = current_user.id
    audit.record("LOGOUT", target_type="account", target_ref=user_id)
    # Increase the session version: this session cookie, and any copy of it, stops working.
    users_repo.bump_session_version(user_id)
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    response = redirect(url_for("auth.login"))
    # Ask the browser to drop anything it cached or stored for this site (shared computers).
    response.headers["Clear-Site-Data"] = '"cache", "storage"'
    return response


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    form = ChangePasswordForm(user_email=current_user.email, user_name=current_user.full_name)
    if form.validate_on_submit():
        row = users_repo.get_by_id(current_user.id)
        if not passwords.verify_password(form.current_password.data, row["password_hash"]):
            audit.record("PASSWORD_CHANGED", outcome="FAILURE", target_type="account",
                         target_ref=current_user.id, details="current password wrong")
            form.current_password.errors.append("Your current password is not correct.")
        else:
            # update_password also increases the session version, which signs out every other
            # device. We then start a fresh session here so this browser stays logged in.
            users_repo.update_password(current_user.id, passwords.hash_password(form.new_password.data))
            audit.record("PASSWORD_CHANGED", target_type="account", target_ref=current_user.id)
            _restart_session_for(current_user.id)
            flash("Your password has been changed. Any other sessions have been signed out.", "success")
            return redirect(url_for("auth.account"))
    row = users_repo.get_by_id(current_user.id)
    return render_template("auth/account.html", form=form, account=row, mfa_form=MfaDisableForm())


# ---------------------------------------------------------------- two-step verification

def _restart_session_for(user_id):
    """Start a fresh session after a change that increased the session version."""
    logout_user()
    session.clear()
    login_user(User(users_repo.get_by_id(user_id)), remember=False, fresh=True)
    start_session_timers()


@bp.route("/mfa", methods=["GET", "POST"])
@limiter.limit(_mfa_limit, methods=["POST"])
def mfa_verify():
    """Second login step: the 6-digit code from the authenticator app."""
    user_id = session.get("mfa_pending_user")
    started = session.get("mfa_started", 0)
    if not user_id or time.time() - started > MFA_PENDING_SECONDS:
        session.clear()
        flash("Please log in again.", "info")
        return redirect(url_for("auth.login"))
    row = users_repo.get_by_id(user_id)
    if row is None or not row["is_active"] or not row["mfa_enabled"] or users_repo.is_locked(row):
        session.clear()
        flash(GENERIC_LOGIN_ERROR, "danger")
        return redirect(url_for("auth.login"))

    form = MfaCodeForm()
    if form.validate_on_submit():
        secret = crypto.decrypt(row["mfa_secret_enc"])
        counter = mfa.verify(secret, form.code.data, row["mfa_last_counter"])
        if counter is not None:
            users_repo.set_mfa_last_counter(row["id"], counter)
            return start_authenticated_session(row["id"], session.get("mfa_next"))
        # A wrong code counts as a failed login, so the 6-digit code cannot be brute forced.
        session["mfa_attempts"] = session.get("mfa_attempts", 0) + 1
        locked_now = users_repo.record_failed_login(
            row["id"], current_app.config["MAX_FAILED_LOGINS"], current_app.config["LOCKOUT_MINUTES"])
        audit.record("MFA_FAILED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                     actor_user_id=row["id"], actor_role=row["role"], details="wrong or reused code")
        if locked_now:
            audit.record("ACCOUNT_LOCKED", outcome="FAILURE", target_type="account", target_ref=row["id"],
                         actor_user_id=row["id"], actor_role=row["role"], details="too many wrong codes")
        if locked_now or session["mfa_attempts"] >= MFA_MAX_ATTEMPTS:
            session.clear()
            flash(GENERIC_LOGIN_ERROR, "danger")
            return redirect(url_for("auth.login"))
        form.code.errors.append("That code is not correct, or it has already been used. Please wait for a new code.")
    return render_template("auth/mfa_verify.html", form=form)


@bp.route("/mfa/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():
    row = users_repo.get_by_id(current_user.id)
    if row["mfa_enabled"]:
        return redirect(url_for("auth.account"))
    # A new secret is created once and kept (encrypted, not yet enabled) until a code confirms it.
    if not row["mfa_secret_enc"]:
        users_repo.set_mfa_secret(current_user.id, crypto.encrypt(mfa.new_secret()))
        row = users_repo.get_by_id(current_user.id)
    secret = crypto.decrypt(row["mfa_secret_enc"])

    form = MfaCodeForm()
    if form.validate_on_submit():
        counter = mfa.verify(secret, form.code.data)
        if counter is None:
            form.code.errors.append("That code did not match. Check the time on your phone and try the newest code.")
        else:
            users_repo.enable_mfa(current_user.id, counter)
            audit.record("MFA_ENABLED", target_type="account", target_ref=current_user.id)
            _restart_session_for(current_user.id)
            flash("Two-step verification is now on. You will need a code from your app each time you log in.", "success")
            return redirect(url_for("auth.account"))
    uri = mfa.provisioning_uri(secret, row["email"])
    # Show the secret in groups of four so it is easier to type by hand.
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("auth/mfa_setup.html", form=form, qr=mfa.qr_data_uri(uri), secret=grouped)


@bp.route("/mfa/disable", methods=["POST"])
@login_required
def mfa_disable():
    row = users_repo.get_by_id(current_user.id)
    form = MfaDisableForm()
    if row["mfa_enabled"] and form.validate_on_submit():
        password_ok = passwords.verify_password(form.password.data, row["password_hash"])
        counter = mfa.verify(crypto.decrypt(row["mfa_secret_enc"]), form.code.data, row["mfa_last_counter"])
        if password_ok and counter is not None:
            users_repo.disable_mfa(current_user.id)
            audit.record("MFA_DISABLED", target_type="account", target_ref=current_user.id)
            flash("Two-step verification has been turned off.", "warning")
            return redirect(url_for("auth.account"))
    audit.record("MFA_DISABLED", outcome="FAILURE", target_type="account", target_ref=current_user.id,
                 details="password or code not correct")
    flash("Two-step verification was not turned off. Check your password and code.", "danger")
    return redirect(url_for("auth.account"))
