# Yaseen Shaik
# STUDENT ID-2611794

"""
Staff workspace: cases assigned to me, status workflow, internal notes, messages, history.

guard_blueprint(bp, "staff") protects every route. Case lookups use get_for_staff(), which
only returns a case if it is assigned to the logged-in staff member (threat T-21).
"""
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user

from ..forms import MessageForm, NoteForm, PriorityForm, StatusForm, choice
from ..models import STATUSES
from ..repositories import cases as cases_repo
from ..security import guard_blueprint
from ..services import audit, workflow

bp = Blueprint("staff", __name__, url_prefix="/staff")
guard_blueprint(bp, "staff")


@bp.route("/")
def dashboard():
    # The filter value comes from the URL, so it is checked against the allow-list first.
    status = request.args.get("status")
    status = status if status in STATUSES else None
    page = cases_repo.list_for_staff(current_user.id, status=status, page=request.args.get("page", 1),
                                     per_page=current_app.config["CASES_PER_PAGE"])
    counts = cases_repo.count_by_status(staff_user_id=current_user.id)
    return render_template("staff/dashboard.html", page=page, cases=workflow.summarise_cases(page.items),
                           counts=counts, statuses=STATUSES, status=status)


def _assigned_case_or_404(reference):
    case_row = workflow.get_case_for_user(current_user, reference)
    if case_row is None:
        # Same response whether the case does not exist or belongs to a colleague.
        workflow.deny_case_access(reference)
        abort(404)
    return case_row


def _status_form(case_row):
    form = StatusForm()
    form.new_status.choices = [choice(s) for s in workflow.allowed_next_statuses(case_row["status"])]
    return form


@bp.route("/cases/<reference>")
def case_detail(reference):
    case_row = _assigned_case_or_404(reference)
    case = workflow.build_case_view(case_row, include_internal=True)
    audit.record("CASE_VIEWED", target_type="case", target_ref=case_row["reference"])
    priority_form = PriorityForm(priority=case_row["priority"])
    return render_template(
        "staff/case_detail.html", case=case, status_form=_status_form(case_row),
        priority_form=priority_form, note_form=NoteForm(), message_form=MessageForm(),
    )


def _back(case_row):
    return redirect(url_for("staff.case_detail", reference=case_row["reference"]))


def _flash_form_errors(form, prefix):
    for field in form:
        for error in field.errors:
            flash(f"{prefix}: {error}", "danger")


@bp.route("/cases/<reference>/status", methods=["POST"])
def update_status(reference):
    case_row = _assigned_case_or_404(reference)
    form = _status_form(case_row)
    if form.validate_on_submit():
        try:
            workflow.change_status(current_user, case_row, form.new_status.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash(f"Status changed to {form.new_status.data}.", "success")
    else:
        _flash_form_errors(form, "Status not changed")
    return _back(case_row)


@bp.route("/cases/<reference>/priority", methods=["POST"])
def update_priority(reference):
    case_row = _assigned_case_or_404(reference)
    form = PriorityForm()
    if form.validate_on_submit():
        try:
            changed = workflow.change_priority(current_user, case_row, form.priority.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash(f"Priority set to {form.priority.data}." if changed else "Priority was already set to that value.",
                  "success" if changed else "info")
    else:
        _flash_form_errors(form, "Priority not changed")
    return _back(case_row)


@bp.route("/cases/<reference>/note", methods=["POST"])
def add_note(reference):
    case_row = _assigned_case_or_404(reference)
    form = NoteForm()
    if form.validate_on_submit():
        try:
            workflow.add_note(current_user, case_row, form.note.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash("Internal note added. It is visible to staff and administrators only.", "success")
    else:
        _flash_form_errors(form, "Note not added")
    return _back(case_row)


@bp.route("/cases/<reference>/message", methods=["POST"])
def send_message(reference):
    case_row = _assigned_case_or_404(reference)
    form = MessageForm()
    if form.validate_on_submit():
        try:
            workflow.staff_message(current_user, case_row, form.message.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash("Message sent to the student.", "success")
    else:
        _flash_form_errors(form, "Message not sent")
    return _back(case_row)
