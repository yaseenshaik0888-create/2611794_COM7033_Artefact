# Yaseen Shaik
# STUDENT ID-2611794

"""
Shared Flask extension objects.

They are created here without an app and connected later inside create_app() with init_app().
This is the normal pattern for the application factory, and it also avoids circular imports
between the blueprints.

Why these third-party libraries (instead of writing our own security code):
    Flask-Login   - proven session based login handling (who is the current user)
    Flask-WTF     - CSRF synchroniser tokens for every form, plus server-side validation
    Flask-Limiter - rate limiting to slow down password guessing and flooding
    Flask-Talisman - security headers and Content Security Policy in one place
"""
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect

login_manager = LoginManager()
# Where to send people who are not logged in.
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to continue."
login_manager.login_message_category = "info"
# "strong" means: if the browser identity (IP address and user agent) changes in the middle of
# a session, Flask-Login deletes the session. This makes a stolen cookie harder to reuse.
login_manager.session_protection = "strong"

csrf = CSRFProtect()

# Limits are counted per client IP address. No default limit is set, we add limits only on the
# sensitive endpoints (login, registration, two-step code), so normal browsing is not affected.
limiter = Limiter(key_func=get_remote_address, default_limits=[])

talisman = Talisman()

# Content Security Policy. Everything must come from our own site. No inline script is allowed,
# so even if some text slipped past escaping, a <script> tag in it would not run.
CONTENT_SECURITY_POLICY = {
    "default-src": "'self'",
    "script-src": "'self'",
    "style-src": "'self'",
    "img-src": ["'self'", "data:"],
    "font-src": "'self'",
    "connect-src": "'self'",
    "object-src": "'none'",
    "base-uri": "'none'",  # we never use a <base> tag, so none is allowed (ASVS 3.4.3)
    "form-action": "'self'",
    "frame-ancestors": "'none'",
}

# Browser features this app never needs are switched off.
PERMISSIONS_POLICY = {
    "camera": "()",
    "microphone": "()",
    "geolocation": "()",
    "payment": "()",
    "usb": "()",
}
