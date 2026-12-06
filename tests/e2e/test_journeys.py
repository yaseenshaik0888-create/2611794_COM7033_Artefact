# Yaseen Shaik
# STUDENT ID-2611794

"""End-to-end user journeys in a real browser (TC-43, TC-44, TC-45)."""
import re

import pytest

from tests.conftest import raw_db
from tests.e2e.conftest import case_reference_for

pytestmark = pytest.mark.e2e

ARJUN = "arjun.mehta@student.sscms.example"
EMILY = "emily.clarke@student.sscms.example"
LIAM = "liam.turner@student.sscms.example"
DANIEL = "daniel.okafor@staff.sscms.example"
KAVYA = "kavya.rao@staff.sscms.example"


def test_student_registers_and_submits_a_request(session):
    """TC-43: a new student registers, logs in and submits a Wellbeing request with consent."""
    page = session.go("/auth/register")
    page.fill("#student_number", "S2499001")
    page.fill("#full_name", "Neha Verma")
    page.fill("#course", "BSc (Hons) Cyber Security")
    page.fill("#email", "neha.verma@student.sscms.example")
    page.fill("#password", "orange kite seven bridges")
    page.fill("#confirm_password", "orange kite seven bridges")
    page.check("#accept_privacy")
    page.click("main button[type=submit]")
    assert "Your account has been created" in page.content()

    session.login("neha.verma@student.sscms.example", "orange kite seven bridges")
    assert "You have not submitted any support requests yet" in page.content()

    session.go("/student/cases/new")
    consent_box = page.locator("#consent-box")
    page.select_option("#category", "Academic")
    assert not consent_box.is_visible()          # our JavaScript hides it for normal categories
    page.select_option("#category", "Wellbeing")
    assert consent_box.is_visible()              # ...and shows it for special category data
    page.fill("#summary", "Feeling overwhelmed this term")
    page.fill("#description", "I have too many deadlines at once and I am not sleeping well.")
    page.click("main button[type=submit]")
    assert "Consent is needed" in page.content()  # the server enforces the rule too

    page.check("#special_category_consent")
    page.click("main button[type=submit]")
    page.wait_for_load_state("domcontentloaded")
    assert re.search(r"/student/cases/SSC-[A-Z0-9]{4}-[A-Z0-9]{4}$", page.url)
    assert "Feeling overwhelmed this term" in page.content() and "Consent given" in page.content()
    session.shot("e2e_student_case_created")
    session.go("/student/")
    assert "Feeling overwhelmed this term" in page.content()
    assert session.csp_violations() == []


def test_admin_assigns_staff_updates_and_student_sees_progress(live_app, new_session):
    """TC-44: admin assigns, staff works the case, student sees the update but never the internal note."""
    app, _ = live_app
    reference = case_reference_for(app, ARJUN, "Financial")

    admin = new_session()
    admin.login(KAVYA)
    page = admin.go(f"/admin/cases/{reference}")
    page.select_option("#staff_id", label="Daniel Okafor")
    page.click("text=Assign case")
    assert "Case assigned to Daniel Okafor" in page.content()
    admin.shot("e2e_admin_assigned")

    staff = new_session()
    staff.login(DANIEL)
    page = staff.go("/staff/")
    page.click(f"text={reference}")
    page.select_option("#new_status", "Awaiting Student")
    page.click("text=Update status")
    assert "Status changed to Awaiting Student" in page.content()
    page.fill("#note", "E2E-INTERNAL: checked hardship fund criteria")
    page.click("text=Add internal note")
    page.fill("#message", "Please send your last two bank statements so we can complete the form.")
    page.click("text=Send to student")
    assert "Message sent to the student" in page.content()
    staff.shot("e2e_staff_updated")

    student = new_session()
    student.login(ARJUN)
    page = student.go(f"/student/cases/{reference}")
    text = page.content()
    assert "Awaiting Student" in text
    assert "Please send your last two bank statements" in text
    assert "E2E-INTERNAL" not in text
    page.fill("#message", "I have uploaded them to the student portal.")
    page.click("text=Send message")
    assert "back In Progress" in page.content()
    student.shot("e2e_student_replied")
    with raw_db(app, "cases") as conn:
        assert conn.execute("SELECT status FROM support_cases WHERE reference = ?", (reference,)).fetchone()[0] == "In Progress"
    for s in (admin, staff, student):
        assert s.csp_violations() == []


def test_security_controls_seen_by_a_user(live_app, new_session):
    """TC-45: IDOR attempt, forbidden admin area and lockout message, as a real user would see them."""
    app, _ = live_app
    emily_case = case_reference_for(app, EMILY, "Wellbeing")

    arjun = new_session()
    arjun.login(ARJUN)
    page = arjun.go(f"/student/cases/{emily_case}")
    assert "Page not found" in page.content() and "exam anxiety" not in page.content()
    arjun.shot("e2e_idor_blocked")
    page = arjun.go("/admin/users")
    assert "Access denied" in page.content()

    attacker = new_session()
    for _ in range(5):
        attacker.login(LIAM, "wrong password guess here")
    assert "locked for 15 minutes after 5 failed attempts" in attacker.page.content()
    attacker.login(LIAM)  # the right password is now refused too
    assert "/auth/login" in attacker.page.url
    attacker.shot("e2e_lockout")
    with raw_db(app, "audit") as conn:
        actions = {row[0] for row in conn.execute("SELECT action FROM audit_log")}
    assert {"ACCESS_DENIED", "ACCOUNT_LOCKED"} <= actions
    assert arjun.csp_violations() == [] and attacker.csp_violations() == []


def test_logout_and_back_button_do_not_show_private_pages(session):
    """T-16: after logout, going back or reopening a case page needs a new login."""
    session.login(EMILY)
    page = session.go("/student/")
    assert "Struggling with exam anxiety" in page.content()
    session.logout()                 # history is now: ... /student/ -> / -> /auth/login
    page.go_back()                   # the public home page
    page.go_back()                   # the private dashboard: no-store means the browser must ask the server
    assert "/auth/login" in page.url
    assert "Struggling with exam anxiety" not in page.content()
    session.go("/student/")
    assert "/auth/login" in page.url


def test_forms_are_accessible(session):
    """ER-09: every visible form control has a label, the page language is set and a skip link exists."""
    session.login(EMILY)
    for path in ("/student/", "/student/cases/new", "/auth/account"):
        page = session.go(path)
        unlabeled = page.evaluate("""() => Array.from(document.querySelectorAll('input, select, textarea'))
            .filter(el => el.type !== 'hidden' && el.offsetParent !== null)
            .filter(el => !(el.labels && el.labels.length) && !el.getAttribute('aria-label'))
            .map(el => el.name || el.id)""")
        assert unlabeled == [], f"{path}: {unlabeled}"
        assert page.evaluate("document.documentElement.lang") == "en-GB"
        assert page.locator("a.skip-link").count() == 1
        assert page.locator("h1").count() == 1
        duplicates = page.evaluate("""() => { const ids = Array.from(document.querySelectorAll('[id]')).map(e => e.id);
            return ids.filter((id, i) => ids.indexOf(id) !== i); }""")
        assert duplicates == [], f"{path}: duplicate ids {duplicates}"


def test_mobile_navigation_menu(new_session):
    """NFR-02: on a phone-sized screen the navigation collapses behind a Menu button."""
    phone = new_session(viewport={"width": 390, "height": 844})
    phone.login(KAVYA)
    page = phone.go("/admin/")
    nav = page.locator("#site-nav")
    toggle = page.locator(".nav-toggle")
    assert toggle.is_visible() and not nav.is_visible()
    toggle.click()
    assert nav.is_visible() and toggle.get_attribute("aria-expanded") == "true"
    phone.shot("e2e_mobile_menu")
    assert phone.csp_violations() == []
