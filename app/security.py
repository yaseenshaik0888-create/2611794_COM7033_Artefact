# Yaseen Shaik
# STUDENT ID-2611794

"""
Security helpers used across the blueprints.

    load_user         - Flask-Login loader that also checks the session version
    guard_blueprint   - role check for EVERY request in a blueprint (deny by default)
    safe_next_url     - stops open redirects after login
    init_app          - session timeouts and "no-store" caching for every request
"""
import time
from urllib.parse import urlsplit

from flask import abort, current_app, flash, redirect, request, session, url_for
from flask_login import current_user, logout_user

from .extensions import login_manager
from .models import User
from .repositories import users as users_repo

# Menu items per role. The base template draws the navigation from this list.
NAV_ITEMS = {
    "student": [("student.dashboard", "My cases", "student.dashboard"), ("student.new_case", "New request", "student.new_case")],
    "staff": [("staff.dashboard", "My assigned cases", "staff.")],
    "admin": [
        ("admin.dashboard", "Overview", "admin.dashboard"),
        ("admin.cases", "All cases", "admin.case"),
        ("admin.users", "Users", "admin.user"),
        ("admin.audit_log", "Audit log", "admin.audit"),
    ],
}
PUBLIC_NAV = [("main.index", "Home", "main.index"), ("main.privacy", "Privacy notice", "main.privacy")]

# Pages an administrator can still open before two-step verification is set up (when required).
_MFA_SETUP_ALLOWED = {"auth.mfa_setup", "auth.logout", "auth.account", "main.privacy"}


@login_manager.user_loader
def load_user(session_user_id):
    """Rebuild the current user from the id saved in the session cookie.

    The id looks like "12:3" (user id 12, session version 3). If the version in the database
    has moved on (because of logout, password change, role change or deactivation), the cookie
    no longer matches and the user is treated as logged out. This gives us server-side
    revocation even though Flask keeps the session in a signed cookie.
    """
    try:
        uid_text, version_text = str(session_user_id).split(":", 1)
        uid, version = int(uid_text), int(version_text)
    except ValueError:
        return None
    row = users_repo.get_by_id(uid)
    if row is None or not row["is_active"] or row["session_version"] != version:
        return None
    return User(row)


def guard_blueprint(blueprint, *allowed_roles):
    """Attach a role check that runs before every view in the blueprint.

    Putting the check on the blueprint (instead of on each route) means a new route added later
    is protected automatically. This is "complete mediation" and "deny by default".
    """

    @blueprint.before_request
    def _require_role():
        if not current_user.is_authenticated:
            # Sends the user to the login page and remembers where they wanted to go.
            return login_manager.unauthorized()
        if current_user.role not in allowed_roles:
            # Imported here to avoid a circular import at module load time.
            from .services import audit

            audit.record(
                "ACCESS_DENIED",
                outcome="DENIED",
                target_type="route",
                target_ref=request.path[:200],
                details=f"role '{current_user.role}' tried a {'/'.join(allowed_roles)} area",
            )
            abort(403)
        return None

    return _require_role


def safe_next_url(target):
    """Return target only if it is a local path on this site, otherwise None.

    "/student/cases" is accepted. "https://evil.example", "//evil.example" and
    "javascript:..." are refused, so the login page cannot be used to send people to a
    phishing site after a real login (threat T-04).
    """
    if not target or not isinstance(target, str):
        return None
    target = target.strip()
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return target


def start_session_timers():
    """Record when the session started and when the user was last active (called at login)."""
    now = time.time()
    session.permanent = True
    session["login_at"] = now
    session["last_active"] = now


def init_app(app):
    """Register the checks that must run on every request."""

    @app.before_request
    def _enforce_session_timeouts():
        # Static files (CSS, JS, images) do not need a user and must not extend the session.
        if request.endpoint in (None, "static") or not current_user.is_authenticated:
            return None
        now = time.time()
        idle_limit = current_app.config["IDLE_TIMEOUT_MINUTES"] * 60
        absolute_limit = current_app.config["ABSOLUTE_TIMEOUT_HOURS"] * 3600
        last_active = session.get("last_active", 0)
        login_at = session.get("login_at", 0)
        if now - last_active > idle_limit or now - login_at > absolute_limit:
            from .services import audit

            reason = "idle timeout" if now - last_active > idle_limit else "absolute timeout"
            audit.record("SESSION_EXPIRED", details=reason)
            # Revoke the session on the server too, so a copied cookie cannot be reused.
            users_repo.bump_session_version(current_user.id)
            logout_user()
            session.clear()
            flash("Your session has expired for your security. Please log in again.", "info")
            return redirect(url_for("auth.login"))
        session["last_active"] = now

        # Policy option: administrators must use two-step verification (on by default in production).
        # Until they set it up, they can only reach the set-up page, their account page and logout.
        if (current_app.config["REQUIRE_ADMIN_MFA"] and current_user.is_admin and not current_user.mfa_enabled
                and request.endpoint not in _MFA_SETUP_ALLOWED):
            flash("Administrator accounts must use two-step verification. Please set it up to continue.", "warning")
            return redirect(url_for("auth.mfa_setup"))
        return None

    @app.after_request
    def _no_store_for_pages(response):
        # Pages can show personal or special category data. "no-store" tells the browser and any
        # proxy not to keep a copy, which matters on shared university computers (threat T-16).
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.context_processor
    def _inject_nav():
        # Only show links to areas that exist in this app (endpoints are registered by blueprints).
        if current_user.is_authenticated:
            items = NAV_ITEMS.get(current_user.role, [])
        else:
            items = PUBLIC_NAV
        return {"nav_items": [item for item in items if item[0] in current_app.view_functions]}
