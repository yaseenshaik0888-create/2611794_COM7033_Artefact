# Yaseen Shaik
# STUDENT ID-2611794

"""STRIDE - Denial of service (threats T-17, T-18)."""
from tests.conftest import Browser, as_user, make_app


def test_oversized_request_body_is_rejected(browser):
    """TC-39 / T-17: bodies over 64 KB get 413 before any form processing."""
    response = browser.client.post("/auth/register", data={"full_name": "x" * 70_000})
    assert response.status_code == 413
    assert "Request too large" in response.get_data(as_text=True)


def test_registration_rate_limit(tmp_path):
    """TC-07 / T-17: scripted mass registration is slowed down (10 per hour per address)."""
    app = make_app(tmp_path, RATELIMIT_ENABLED=True)
    b = Browser(app.test_client())
    token = b.token("/auth/register")
    codes = [b.client.post("/auth/register", data={"csrf_token": token}).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


def test_rate_limit_does_not_block_normal_browsing(tmp_path):
    """Usability trade-off: only POSTs to sensitive endpoints are limited, not page views."""
    app = make_app(tmp_path, RATELIMIT_ENABLED=True)
    client = app.test_client()
    assert all(client.get("/auth/login").status_code == 200 for _ in range(30))


def test_field_lengths_are_capped(new_browser, people):
    """Very long text in a field is refused with a clear message instead of being stored."""
    student = as_user(new_browser, people, "student")
    response = student.post("/student/cases/new", {"category": "Other", "summary": "Long text",
                                                   "description": "a" * 4500})
    assert response.status_code == 200 and "between 20 and 4000" in response.get_data(as_text=True)


def test_paging_parameters_are_clamped(new_browser, people):
    admin = as_user(new_browser, people, "admin")
    for value in ("-1", "abc", "99999999999999999999", "1e9"):
        assert admin.get(f"/admin/cases?page={value}").status_code == 200
