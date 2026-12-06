# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Information disclosure (threats T-10, T-11, T-13, T-14, T-16, T-21)."""
from tests.conftest import as_user, audit_actions, make_app

XSS = '<script>alert("xss")</script><img src=x onerror=alert(1)>'


def test_student_cannot_open_another_students_case(app, new_browser, people, assigned_case):
    """TC-16 / T-10 (IDOR): changing the reference in the URL gives 'not found' and is audited."""
    other = as_user(new_browser, people, "student2")
    response = other.get(f"/student/cases/{assigned_case}")
    assert response.status_code == 404
    text = response.get_data(as_text=True)
    assert "Exam stress" not in text and "very stressed" not in text
    reply = other.post(f"/student/cases/{assigned_case}/reply", {"message": "hijack"}, form_page="/student/")
    assert reply.status_code == 404
    assert "ACCESS_DENIED" in audit_actions(app)


def test_not_found_and_not_yours_look_identical(new_browser, people, assigned_case):
    """The response does not confirm that a case reference exists."""
    other = as_user(new_browser, people, "student2")
    not_yours = other.get(f"/student/cases/{assigned_case}")
    missing = other.get("/student/cases/SSC-2222-2222")
    assert not_yours.status_code == missing.status_code == 404
    assert "Page not found" in not_yours.get_data(as_text=True) and "Page not found" in missing.get_data(as_text=True)


def test_staff_cannot_open_cases_assigned_to_colleagues(new_browser, people, assigned_case):
    """TC-17 / T-21: horizontal access between caseworkers is blocked."""
    colleague = as_user(new_browser, people, "staff2")
    assert colleague.get(f"/staff/cases/{assigned_case}").status_code == 404
    response = colleague.post(f"/staff/cases/{assigned_case}/note", {"note": "sneaky"}, form_page="/staff/")
    assert response.status_code == 404


def test_internal_notes_never_reach_the_student(new_browser, people, assigned_case):
    """TC-18 / T-11: the note text and the notes section are absent from every student page."""
    staff = as_user(new_browser, people, "staff")
    page = f"/staff/cases/{assigned_case}"
    staff.post(page + "/note", {"note": "INTERNAL-ONLY risk assessment wording"}, form_page=page)
    staff.post(page + "/priority", {"priority": "Urgent"}, form_page=page)
    student = as_user(new_browser, people, "student")
    for path in (f"/student/cases/{assigned_case}", "/student/"):
        text = student.get(path).get_data(as_text=True)
        assert "INTERNAL-ONLY" not in text
        assert "Internal staff notes" not in text
        assert "Priority changed" not in text   # staff-only history event
    # The admin oversight view does show the note.
    admin = as_user(new_browser, people, "admin")
    assert "INTERNAL-ONLY" in admin.get(f"/admin/cases/{assigned_case}").get_data(as_text=True)


def test_stored_xss_is_escaped_for_every_role(new_browser, people):
    """TC-21 / T-13: script in a description or message is shown as text on student, staff and admin pages."""
    student = as_user(new_browser, people, "student")
    reference = student.new_case(summary="Help " + XSS[:40], description="Please help " + XSS)
    admin = as_user(new_browser, people, "admin")
    page = f"/admin/cases/{reference}"
    admin.post(page + "/assign", {"staff_id": people["ids"]["staff"]}, form_page=page)
    staff = as_user(new_browser, people, "staff")
    staff.post(f"/staff/cases/{reference}/note", {"note": XSS}, form_page=f"/staff/cases/{reference}")
    for b, path in ((student, f"/student/cases/{reference}"), (staff, f"/staff/cases/{reference}"),
                    (admin, page), (admin, "/admin/cases"), (student, "/student/")):
        text = b.get(path).get_data(as_text=True)
        assert '<script>alert("xss")</script>' not in text
        assert "<img src=x onerror" not in text
        assert "&lt;script&gt;" in text


def test_security_headers_on_every_page(browser):
    """TC-22 / T-13, T-16: CSP, frame blocking, no sniffing, referrer and permissions policies."""
    response = browser.get("/")
    csp = response.headers["Content-Security-Policy"]
    for directive in ("default-src 'self'", "script-src 'self'", "style-src 'self'", "object-src 'none'",
                      "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"):
        assert directive in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in response.headers["Permissions-Policy"]


def test_pages_are_not_cached_but_static_files_are(new_browser, people, assigned_case):
    """TC-22 / T-16: personal pages carry no-store; CSS can be cached."""
    student = as_user(new_browser, people, "student")
    assert student.get(f"/student/cases/{assigned_case}").headers["Cache-Control"] == "no-store"
    assert student.get("/static/css/app.css").headers.get("Cache-Control") != "no-store"


def test_no_inline_script_or_style_in_templates():
    """The strict CSP only works if templates never use inline script, event handlers or style attributes."""
    import re
    from pathlib import Path

    for template in Path("app/templates").rglob("*.html"):
        # Jinja comments {# ... #} are removed first: they are never sent to the browser.
        text = re.sub(r"\{#.*?#\}", "", template.read_text(encoding="utf-8"), flags=re.S)
        assert not re.search(r"<script(?![^>]*\bsrc=)", text), template
        assert not re.search(r"\son[a-z]+\s*=", text), template
        assert 'style="' not in text, template
        assert "|safe" not in text.replace(" ", ""), template


def test_error_pages_do_not_leak_details(tmp_path):
    """TC-23 / T-14: an unexpected error shows an incident reference, never the exception or trace."""
    app = make_app(tmp_path, PROPAGATE_EXCEPTIONS=False)

    @app.route("/explode")
    def explode():
        raise RuntimeError("DB password is hunter2 at C:\\secret\\path")

    response = app.test_client().get("/explode")
    text = response.get_data(as_text=True)
    assert response.status_code == 500
    assert "Incident reference" in text
    for leak in ("hunter2", "Traceback", "RuntimeError", "secret\\path", "werkzeug"):
        assert leak not in text
    assert app.config["DEBUG"] is False


def test_404_page_is_generic(browser):
    response = browser.get("/no/such/page")
    assert response.status_code == 404 and "Page not found" in response.get_data(as_text=True)


def test_log_injection_is_neutralised(app, browser):
    """CWE-117 (found in the hardening review): a newline in the URL cannot forge a log line."""
    from pathlib import Path

    log_file = Path(app.config["LOG_DIR"], "app.log")
    before = log_file.stat().st_size if log_file.exists() else 0
    forged = "2026-12-06 20:00:00,000 CRITICAL [app] FORGED ENTRY"
    browser.client.post("/student/cases/X%0A" + forged.replace(" ", "%20") + "/reply")
    with log_file.open(encoding="utf-8") as handle:
        handle.seek(before)
        new_lines = handle.read().splitlines()
    assert new_lines, "the CSRF failure should have been logged"
    assert not any(line.startswith(forged) for line in new_lines)
    assert any("\\n" + forged in line for line in new_lines)  # shown as the two characters \ and n


def test_logout_asks_browser_to_clear_site_data(new_browser, people):
    from tests.conftest import as_user

    response = as_user(new_browser, people, "student").logout()
    assert response.headers["Clear-Site-Data"] == '"cache", "storage"'
