# Yaseen Shaik
# STUDENT ID-2611794

"""
Public pages (home, privacy notice) and the dashboard redirect.
These are the only pages, together with login and registration, that work without logging in.
"""
from flask import Blueprint, current_app, redirect, render_template, url_for
from flask_login import current_user, login_required

from ..models import CATEGORIES

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return render_template("main/index.html", categories=CATEGORIES)


@bp.route("/privacy")
def privacy():
    # Transparency (UK GDPR Articles 5(1)(a) and 13): tell people what we collect and why.
    retention_years = round(current_app.config["RETENTION_DAYS"] / 365)
    return render_template("main/privacy.html", retention_years=retention_years)


@bp.route("/dashboard")
@login_required
def dashboard():
    """Send each user to the home page of their own role."""
    endpoint = f"{current_user.role}.dashboard"
    if endpoint in current_app.view_functions:
        return redirect(url_for(endpoint))
    return redirect(url_for("auth.account"))
