# Yaseen Shaik
# STUDENT ID-2611794

"""
Student portal: submit a support request, see own cases, reply to the support team.

Every route here is protected by guard_blueprint(bp, "student"), so only logged-in students
can reach them. Inside, every case lookup is scoped to the student's own id.
"""
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user

from ..forms import MessageForm, NewCaseForm
from ..models import SPECIAL_CATEGORIES, STATUSES
from ..repositories import cases as cases_repo
from ..security import guard_blueprint
from ..services import audit, workflow

bp = Blueprint("student", __name__, url_prefix="/student")
guard_blueprint(bp, "student")


@bp.route("/")
def dashboard():
    page = cases_repo.list_for_student(current_user.id, page=request.args.get("page", 1),
                                       per_page=current_app.config["CASES_PER_PAGE"])
    counts = cases_repo.count_by_status(student_user_id=current_user.id)
    return render_template("student/dashboard.html", page=page, cases=workflow.summarise_cases(page.items),
                           counts=counts, statuses=STATUSES)


@bp.route("/cases/new", methods=["GET", "POST"])
def new_case():
    form = NewCaseForm()
    if form.validate_on_submit():
        try:
            reference = workflow.create_case(
                current_user, form.category.data, form.summary.data, form.description.data,
                form.special_category_consent.data,
            )
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash(f"Your request has been submitted. Your case reference is {reference}.", "success")
            return redirect(url_for("student.case_detail", reference=reference))
    return render_template("student/new_case.html", form=form, special_categories=sorted(SPECIAL_CATEGORIES))


def _own_case_or_404(reference):
    """Load the case only if it belongs to the logged-in student.

    If the reference belongs to someone else (or does not exist), the student gets the same
    "not found" page, so they cannot even learn that the case exists (IDOR, threat T-10).
    The attempt is written to the audit log.
    """
    case_row = workflow.get_case_for_user(current_user, reference)
    if case_row is None:
        workflow.deny_case_access(reference)
        abort(404)
    return case_row


@bp.route("/cases/<reference>")
def case_detail(reference):
    case_row = _own_case_or_404(reference)
    # include_internal=False: internal staff notes are not even read from the database here.
    case = workflow.build_case_view(case_row, include_internal=False)
    audit.record("CASE_VIEWED", target_type="case", target_ref=case_row["reference"])
    return render_template("student/case_detail.html", case=case, form=MessageForm())


@bp.route("/cases/<reference>/reply", methods=["POST"])
def reply(reference):
    case_row = _own_case_or_404(reference)
    form = MessageForm()
    if form.validate_on_submit():
        try:
            moved = workflow.add_message(current_user, case_row, form.message.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash("Your message has been sent to the support team."
                  + (" The case is now back In Progress." if moved else ""), "success")
    else:
        for error in form.message.errors:
            flash(f"Message not sent: {error}", "danger")
    return redirect(url_for("student.case_detail", reference=case_row["reference"]))
