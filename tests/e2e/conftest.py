# Yaseen Shaik
# STUDENT ID-2611794

"""
End-to-end test fixtures: a real server and a real browser.

The app runs in a background thread on a free port with its own temporary databases and the
synthetic demo data. Playwright drives a headless Chromium browser against it, so these tests
cover the whole stack: HTML, CSS, our JavaScript, the CSP, cookies, redirects and the databases.
"""
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from tests.conftest import make_app, raw_db

playwright_sync = pytest.importorskip("playwright.sync_api")

SCREENSHOT_DIR = Path("test-results") / "e2e"
DEMO_PASSWORD = "Demo-Passphrase-2026"


@pytest.fixture
def live_app(tmp_path):
    app = make_app(tmp_path)
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    assert result.exit_code == 0
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield app, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join(timeout=5)


@pytest.fixture(scope="session")
def chromium():
    with playwright_sync.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover - only when the browser is not installed
            pytest.skip(f"Chromium for Playwright is not installed: {exc}")
        yield browser
        browser.close()


class Session:
    """A browser tab plus the console messages it produced (used to detect CSP violations)."""

    def __init__(self, page, base):
        self.page = page
        self.base = base
        self.console = []
        page.on("console", lambda msg: self.console.append(msg.text))
        page.on("pageerror", lambda err: self.console.append(f"pageerror: {err}"))

    def go(self, path):
        self.page.goto(self.base + path)
        return self.page

    def login(self, email, password=DEMO_PASSWORD):
        self.go("/auth/login")
        self.page.fill("#email", email)
        self.page.fill("#password", password)
        self.page.click("main button[type=submit]")
        self.page.wait_for_load_state("domcontentloaded")

    def logout(self):
        self.go("/")
        self.page.click("header button:has-text('Log out')")
        self.page.wait_for_load_state("domcontentloaded")

    def shot(self, name):
        SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
        self.page.screenshot(path=str(SCREENSHOT_DIR / f"{name}.png"), full_page=True)

    def csp_violations(self):
        return [m for m in self.console if "Content Security Policy" in m or "Refused to" in m or "pageerror" in m]


@pytest.fixture
def session(live_app, chromium):
    _, base = live_app
    context = chromium.new_context(viewport={"width": 1280, "height": 900})
    s = Session(context.new_page(), base)
    yield s
    context.close()


@pytest.fixture
def new_session(live_app, chromium):
    """Factory for extra independent browser sessions (separate cookies)."""
    _, base = live_app
    contexts = []

    def _make(viewport=None):
        context = chromium.new_context(viewport=viewport or {"width": 1280, "height": 900})
        contexts.append(context)
        return Session(context.new_page(), base)

    yield _make
    for context in contexts:
        context.close()


def case_reference_for(app, student_email, category):
    """Look up a seeded case reference directly in the two databases (test set-up only)."""
    with raw_db(app, "users") as users:
        user_id = users.execute("SELECT id FROM users WHERE email = ?", (student_email,)).fetchone()[0]
    with raw_db(app, "cases") as cases:
        return cases.execute("SELECT reference FROM support_cases WHERE student_user_id = ? AND category = ?",
                             (user_id, category)).fetchone()[0]
