# Yaseen Shaik
# STUDENT ID-2611794

"""
Safe error handling (threat T-14, requirement SR-15).

Users only ever see a short, friendly page. Technical details (stack trace, SQL, file paths)
are written to the server log, never to the browser. For unexpected errors we show a random
incident reference, so that a user can report the problem and an operator can find the matching
log line, without the page revealing anything about how the system works inside.
"""
import uuid

from flask import Response, render_template, request
from flask_wtf.csrf import CSRFError

_MESSAGES = {
    400: ("Bad request", "The request could not be understood. Please go back and try again."),
    403: ("Access denied", "You do not have permission to view this page. If you think this is wrong, contact the service administrator."),
    404: ("Page not found", "We could not find that page or record. It may not exist, or it may not be available to your account."),
    405: ("Not allowed", "This action cannot be done in that way."),
    413: ("Request too large", "The information you sent is too large. Please shorten it and try again."),
    429: ("Too many requests", "You have made too many attempts in a short time. Please wait a minute and try again."),
    500: ("Something went wrong", "An unexpected problem happened. It has been logged and the team will look into it."),
}


def _render(code, incident=None, title=None, message=None):
    default_title, default_message = _MESSAGES.get(code, _MESSAGES[500])
    title, message = title or default_title, message or default_message
    try:
        return render_template("errors/error.html", code=code, title=title, message=message, incident=incident), code
    except Exception:  # noqa: BLE001 - deliberate last-resort handler
        # Fail securely: some errors happen before Flask can build URLs (for example a Host header
        # that is not in TRUSTED_HOSTS), so the normal page cannot be drawn. A plain text answer
        # still tells the user what happened without exposing any details.
        return Response(f"{code} {title}. {message}", status=code, mimetype="text/plain")


def register_error_handlers(app):

    @app.errorhandler(CSRFError)
    def csrf_error(error):
        # Missing or wrong CSRF token: the form may be old, or the request came from another site.
        app.logger.warning("CSRF check failed on %s %s: %s", request.method, request.path, error.description)
        return _render(400, title="Form expired or invalid",
                       message="For your security this form could not be accepted. Please reload the page and try again.")

    @app.errorhandler(429)
    def too_many_requests(error):
        app.logger.warning("Rate limit hit on %s from %s", request.path, request.remote_addr)
        return _render(429)

    for code in (400, 403, 404, 405, 413):
        app.register_error_handler(code, lambda error, code=code: _render(code))

    @app.errorhandler(500)
    def internal_error(error):
        incident = uuid.uuid4().hex[:12].upper()
        # The full traceback goes to the log file with the incident reference, not to the user.
        original = getattr(error, "original_exception", None) or error
        app.logger.error("Incident %s on %s %s", incident, request.method, request.path,
                         exc_info=(type(original), original, original.__traceback__))
        return _render(500, incident=incident)
