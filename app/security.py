"""
Security helpers used across the blueprints.

    load_user         - Flask-Login loader that also checks the session version
    guard_blueprint   - role check for EVERY request in a blueprint (deny by default)
    safe_next_url     - stops open redirects after login
"""
from urllib.parse import urlsplit

from flask import abort, request
from flask_login import current_user

from .extensions import login_manager
from .models import User
from .repositories import users as users_repo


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
