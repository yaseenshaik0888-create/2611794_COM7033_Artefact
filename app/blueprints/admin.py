# Yaseen Shaik
# STUDENT ID-2611794

"""
Admin console: oversight dashboard, all cases, assignment, archiving, users and roles, audit log.

guard_blueprint(bp, "admin") checks the role on EVERY request to /admin/..., so a student or
staff member typing an admin URL gets 403 and the attempt is audited (threat T-20).
Admins can READ case content for oversight, but they do not edit case text or notes.
"""
from datetime import date, datetime, timedelta, timezone

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user

from ..forms import AssignForm, ConfirmForm, CreateUserForm, RoleForm, choice
from ..models import CATEGORIES, ROLE_LABELS, ROLES, STATUSES
from ..repositories import cases as cases_repo
from ..repositories import users as users_repo
from ..security import guard_blueprint
from ..services import accounts, audit, workflow

bp = Blueprint("admin", __name__, url_prefix="/admin")
guard_blueprint(bp, "admin")


# ---------------------------------------------------------------- dashboard

@bp.route("/")
def dashboard():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    by_status = cases_repo.count_by_status()
    by_category = cases_repo.count_by_category()
    stats = {
        "open_total": sum(by_status.values()),
        "by_status": by_status,
        "by_category": by_category,
        "category_max": max(by_category.values(), default=0),
        "unassigned": cases_repo.count_unassigned(),
        "archived": cases_repo.count_archived(),
        "users_by_role": users_repo.count_by_role(),
        "locked": users_repo.count_locked(),
        "failed_logins_24h": audit.count_since("LOGIN_FAILED", since),
        "denied_24h": audit.count_since("ACCESS_DENIED", since),
    }
    return render_template("admin/dashboard.html", stats=stats, statuses=STATUSES, categories=CATEGORIES,
                           recent=audit.recent(8), role_labels=ROLE_LABELS)


# ---------------------------------------------------------------- cases

def _case_filters():
    """Read the list filters from the URL and keep only allowed values."""
    status = request.args.get("status")
    category = request.args.get("category")
    archived = request.args.get("archived", "active")
    assignment_raw = request.args.get("assigned", "")
    assignment = None
    if assignment_raw == "unassigned":
        assignment = "unassigned"
    elif assignment_raw.isdigit():
        assignment = int(assignment_raw)
    return {
        "status": status if status in STATUSES else None,
        "category": category if category in CATEGORIES else None,
        "archived": archived if archived in ("active", "archived", "all") else "active",
        "assignment": assignment,
    }


@bp.route("/cases")
def cases():
    filters = _case_filters()
    page = cases_repo.list_all(page=request.args.get("page", 1), per_page=current_app.config["CASES_PER_PAGE"],
                               **filters)
    link_args = {k: v for k, v in {
        "status": filters["status"], "category": filters["category"], "archived": filters["archived"],
        "assigned": filters["assignment"],
    }.items() if v not in (None, "")}
    return render_template("admin/cases.html", page=page, cases=workflow.summarise_cases(page.items),
                           filters=filters, link_args=link_args, statuses=STATUSES, categories=CATEGORIES,
                           staff=users_repo.list_active_staff())


def _case_or_404(reference):
    case_row = workflow.get_case_for_user(current_user, reference)
    if case_row is None:
        abort(404)
    return case_row


def _assign_form(case_row):
    form = AssignForm()
    form.staff_id.choices = [choice(row["id"], row["full_name"]) for row in users_repo.list_active_staff()]
    if request.method == "GET" and case_row["assigned_staff_id"]:
        form.staff_id.data = case_row["assigned_staff_id"]
    return form


@bp.route("/cases/<reference>")
def case_detail(reference):
    case_row = _case_or_404(reference)
    case = workflow.build_case_view(case_row, include_internal=True)
    audit.record("CASE_VIEWED", target_type="case", target_ref=case_row["reference"])
    return render_template("admin/case_detail.html", case=case, assign_form=_assign_form(case_row),
                           archive_form=ConfirmForm())


@bp.route("/cases/<reference>/assign", methods=["POST"])
def assign(reference):
    case_row = _case_or_404(reference)
    form = _assign_form(case_row)
    if form.validate_on_submit():
        try:
            name = workflow.assign_case(current_user, case_row, form.staff_id.data)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash(f"Case assigned to {name}.", "success")
    else:
        flash("Please choose an active staff member.", "danger")
    return redirect(url_for("admin.case_detail", reference=case_row["reference"]))


@bp.route("/cases/<reference>/archive", methods=["POST"])
def archive(reference):
    case_row = _case_or_404(reference)
    form = ConfirmForm()
    if form.validate_on_submit():
        try:
            workflow.archive_case(current_user, case_row)
        except workflow.WorkflowError as exc:
            flash(str(exc), "danger")
        else:
            flash("Case archived. It is now read-only.", "success")
    else:
        flash("Please tick the box to confirm archiving.", "danger")
    return redirect(url_for("admin.case_detail", reference=case_row["reference"]))


# ---------------------------------------------------------------- users

@bp.route("/users")
def users():
    role = request.args.get("role")
    role = role if role in ROLES else None
    search = (request.args.get("q") or "").strip()[:100] or None
    page = users_repo.list_users(role=role, search=search, page=request.args.get("page", 1), per_page=20)
    link_args = {k: v for k, v in {"role": role, "q": search}.items() if v}
    return render_template("admin/users.html", page=page, role=role, search=search, roles=ROLES,
                           role_labels=ROLE_LABELS, link_args=link_args, is_locked=users_repo.is_locked)


@bp.route("/users/new", methods=["GET", "POST"])
def user_new():
    form = CreateUserForm()
    if form.validate_on_submit():
        try:
            user_id = accounts.create_account(current_user, form.email.data.lower(), form.full_name.data,
                                              form.role.data, form.password.data)
        except accounts.AccountError as exc:
            flash(str(exc), "danger")
        else:
            flash("Account created. Share the initial password through a separate, secure channel and ask "
                  "the user to change it after their first login.", "success")
            return redirect(url_for("admin.user_detail", user_id=user_id))
    return render_template("admin/user_new.html", form=form)


@bp.route("/users/<int:user_id>")
def user_detail(user_id):
    row = users_repo.get_by_id(user_id)
    if row is None:
        abort(404)
    role_form = RoleForm(role=row["role"] if row["role"] in ("staff", "admin") else "staff")
    activity = audit.list_entries(actor_user_id=user_id, per_page=10)
    return render_template(
        "admin/user_detail.html", account=row, role_form=role_form, confirm_form=ConfirmForm(),
        role_labels=ROLE_LABELS, locked=users_repo.is_locked(row),
        open_cases=cases_repo.count_open_for_staff(user_id) if row["role"] == "staff" else 0,
        activity=activity.items,
    )


@bp.route("/users/<int:user_id>/role", methods=["POST"])
def user_role(user_id):
    form = RoleForm()
    if form.validate_on_submit():
        try:
            accounts.change_role(current_user, user_id, form.role.data)
        except accounts.AccountError as exc:
            flash(str(exc), "danger")
        else:
            flash("Role changed. The user's open sessions have been ended.", "success")
    else:
        flash("Please choose a role and tick the box to confirm.", "danger")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/status", methods=["POST"])
def user_status(user_id):
    form = ConfirmForm()
    activate = request.form.get("active") == "1"
    if form.validate_on_submit():
        try:
            accounts.set_active(current_user, user_id, activate)
        except accounts.AccountError as exc:
            flash(str(exc), "danger")
        else:
            flash("Account activated." if activate else "Account deactivated. The user can no longer log in.", "success")
    else:
        flash("Please tick the box to confirm.", "danger")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
def user_unlock(user_id):
    form = ConfirmForm()
    if form.validate_on_submit():
        try:
            accounts.unlock(current_user, user_id)
        except accounts.AccountError as exc:
            flash(str(exc), "danger")
        else:
            flash("Account unlocked.", "success")
    else:
        flash("Please tick the box to confirm.", "danger")
    return redirect(url_for("admin.user_detail", user_id=user_id))


# ---------------------------------------------------------------- audit log

def _parse_day(value):
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


@bp.route("/audit")
def audit_log():
    action = request.args.get("action")
    outcome = request.args.get("outcome")
    user_raw = request.args.get("user", "")
    day_from = _parse_day(request.args.get("from"))
    day_to = _parse_day(request.args.get("to"))
    filters = {
        "action": action if action in audit.ACTIONS else None,
        "outcome": outcome if outcome in audit.OUTCOMES else None,
        "actor_user_id": int(user_raw) if user_raw.isdigit() else None,
        "date_from": day_from.isoformat() if day_from else None,
        # "to" is inclusive for the admin, so we search up to the start of the next day.
        "date_to": (day_to + timedelta(days=1)).isoformat() if day_to else None,
    }
    page = audit.list_entries(page=request.args.get("page", 1), per_page=current_app.config["AUDIT_PER_PAGE"],
                              **filters)
    actors = users_repo.get_users_by_ids([row["actor_user_id"] for row in page.items])
    link_args = {k: v for k, v in {
        "action": filters["action"], "outcome": filters["outcome"],
        "user": filters["actor_user_id"], "from": day_from.isoformat() if day_from else None,
        "to": day_to.isoformat() if day_to else None,
    }.items() if v}
    return render_template("admin/audit.html", page=page, actors=actors, actions=audit.ACTIONS,
                           outcomes=audit.OUTCOMES, filters=filters, link_args=link_args,
                           day_from=day_from, day_to=day_to, verify_form=ConfirmForm())


@bp.route("/audit/verify", methods=["POST"])
def audit_verify():
    valid, checked, bad_id = audit.verify_chain()
    audit.record("AUDIT_VERIFIED", outcome="SUCCESS" if valid else "FAILURE",
                 details=f"{checked} entries checked" + ("" if valid else f", first broken entry {bad_id}"))
    if valid:
        flash(f"Audit log integrity verified: all {checked} entries are unchanged and in order.", "success")
    else:
        current_app.logger.critical("Audit chain verification failed at entry %s", bad_id)
        flash(f"Audit log integrity check FAILED at entry {bad_id}. The log may have been changed. "
              "Report this to the security team.", "danger")
    return redirect(url_for("admin.audit_log"))
