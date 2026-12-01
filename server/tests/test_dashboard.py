"""Tests for the parent dashboard (CONTRACT 7S9) and the JSON error format (CONTRACT 1, 8).

Offline: TestClient, in-memory DB (``tests.helpers.make_client`` sets
``Settings(cookie_secure=False)``), no network. Redirects are never followed
when a 303 is checked.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.helpers import csrf_headers, make_client, register_login

# --------------------------------------------------------------------------- #
# Constants taken from CONTRACT 7S9
# --------------------------------------------------------------------------- #

SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}

# server/tests/test_dashboard.py -> repo root is two levels above server/
REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = REPO_ROOT / "dashboard" / "templates"

ABSOLUTE_URL_RE = re.compile(r"https?://", re.IGNORECASE)
ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_]*")
VIETNAMESE_LETTER_RE = re.compile(r"[ăâđêôơưĂÂĐÊÔƠƯ]")

URL_ATTRS = {"href", "src", "action", "formaction", "srcset", "poster", "data"}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


class _HtmlScan(HTMLParser):
    """Collects everything the "no inline script/style, no external URL" rules forbid."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_srcs: list[str] = []
        self.inline_scripts = 0
        self.style_tags = 0
        self.style_attrs: list[str] = []
        self.event_handlers: list[str] = []
        self.javascript_urls: list[str] = []
        self.protocol_relative: list[str] = []
        self._in_script = False
        self._script_has_src = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "script":
            self._in_script = True
            self._script_has_src = "src" in attr_map
            if self._script_has_src:
                self.script_srcs.append(attr_map["src"])
            else:
                self.inline_scripts += 1
        elif tag == "style":
            self.style_tags += 1
        for name, value in attr_map.items():
            if name == "style":
                self.style_attrs.append(f"<{tag} style={value!r}>")
            if name.startswith("on"):
                self.event_handlers.append(f"<{tag} {name}=...>")
            if value.strip().lower().startswith("javascript:"):
                self.javascript_urls.append(f"<{tag} {name}={value!r}>")
            if name in URL_ATTRS and value.strip().startswith("//"):
                self.protocol_relative.append(f"<{tag} {name}={value!r}>")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
            self._script_has_src = False

    def handle_data(self, data: str) -> None:
        # A script that has a src but also a body is still inline code.
        if self._in_script and self._script_has_src and data.strip():
            self.inline_scripts += 1


def _scan(html: str) -> _HtmlScan:
    scanner = _HtmlScan()
    scanner.feed(html)
    scanner.close()
    return scanner


def _inline_problems(scan: _HtmlScan) -> list[str]:
    problems: list[str] = []
    if scan.inline_scripts:
        problems.append(f"{scan.inline_scripts} inline <script> block(s)")
    if scan.style_tags:
        problems.append(f"{scan.style_tags} <style> block(s)")
    problems += [f"inline style attribute: {s}" for s in scan.style_attrs]
    problems += [f"inline event handler: {s}" for s in scan.event_handlers]
    problems += [f"javascript: URL: {s}" for s in scan.javascript_urls]
    problems += [f"protocol-relative URL: {s}" for s in scan.protocol_relative]
    return problems


def _assert_security_headers(response) -> None:  # type: ignore[no-untyped-def]
    for name, expected in SECURITY_HEADERS.items():
        assert name in response.headers, f"missing header {name}"
        assert response.headers[name] == expected, f"wrong value for {name}"


def _assert_error_body(response, status: int, code: str | None = None) -> None:  # type: ignore[no-untyped-def]
    """Error format of CONTRACT 1: {"error": {"code": snake_case, "message": str}}."""
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert set(body) == {"error"}, body
    error = body["error"]
    assert set(error) == {"code", "message"}, error
    assert ERROR_CODE_RE.fullmatch(error["code"]), error["code"]
    assert isinstance(error["message"], str) and error["message"]
    if code is not None:
        assert error["code"] == code


@pytest.fixture
def client() -> TestClient:
    return make_client()


@pytest.fixture
def logged_in(client: TestClient) -> tuple[TestClient, str]:
    csrf = register_login(client)
    return client, csrf


def _rendered_pages(client: TestClient) -> dict[str, str]:
    """HTML of every page reachable today: /login (anonymous) and / (logged in)."""
    login = client.get("/login", follow_redirects=False)
    assert login.status_code == 200, login.text
    pages = {"/login": login.text}
    register_login(client)
    index = client.get("/", follow_redirects=False)
    assert index.status_code == 200, index.text
    pages["/ (logged in)"] = index.text
    return pages


# --------------------------------------------------------------------------- #
# Pages: /login and /
# --------------------------------------------------------------------------- #


def test_login_page_is_html_200(client: TestClient) -> None:
    r = client.get("/login", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert r.text.strip()


def test_login_page_is_reachable_without_a_session(client: TestClient) -> None:
    # No cookie at all: the login page itself must not bounce to /login.
    assert "ogk_session" not in client.cookies
    r = client.get("/login", follow_redirects=False)
    assert r.status_code == 200


def test_index_without_session_redirects_303_to_login(client: TestClient) -> None:
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_index_with_bogus_session_cookie_redirects_303_to_login(client: TestClient) -> None:
    client.cookies.set("ogk_session", "not-a-real-session-token")
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_index_after_register_and_login_is_200_html(client: TestClient) -> None:
    register_login(client)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")


def test_index_after_logout_redirects_303_to_login_again(
    logged_in: tuple[TestClient, str],
) -> None:
    client, csrf = logged_in
    assert client.get("/", follow_redirects=False).status_code == 200

    r = client.post("/api/v1/auth/logout", headers=csrf_headers(csrf))
    assert r.status_code == 204

    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_old_session_cookie_is_dead_after_logout(
    logged_in: tuple[TestClient, str],
) -> None:
    client, csrf = logged_in
    old_cookie = client.cookies.get("ogk_session")
    assert old_cookie
    assert client.post("/api/v1/auth/logout", headers=csrf_headers(csrf)).status_code == 204

    # Replay the pre-logout cookie on a brand-new client sharing nothing else.
    replay = TestClient(client.app)  # type: ignore[attr-defined]
    replay.cookies.set("ogk_session", old_cookie)
    r = replay.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_pages_are_vietnamese_and_mobile_friendly(client: TestClient) -> None:
    html = _rendered_pages(client)["/login"]
    # 7S9: "usable on a phone browser", "UI text is Vietnamese" (heuristic checks).
    assert re.search(r"<meta[^>]+name=[\"']viewport[\"']", html, re.IGNORECASE)
    assert VIETNAMESE_LETTER_RE.search(html), "no Vietnamese-specific letters found in /login"


# --------------------------------------------------------------------------- #
# Security headers (7S9)
# --------------------------------------------------------------------------- #


def test_login_page_has_the_four_security_headers(client: TestClient) -> None:
    _assert_security_headers(client.get("/login", follow_redirects=False))


def test_index_page_has_the_four_security_headers(client: TestClient) -> None:
    register_login(client)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 200
    _assert_security_headers(r)


def test_redirect_to_login_has_the_four_security_headers(client: TestClient) -> None:
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    _assert_security_headers(r)


# --------------------------------------------------------------------------- #
# No inline script/style, no external URL, scripts only from /static
# --------------------------------------------------------------------------- #


def test_rendered_pages_have_no_inline_script_or_style(client: TestClient) -> None:
    for name, html in _rendered_pages(client).items():
        problems = _inline_problems(_scan(html))
        assert not problems, f"{name}: {problems}"


def test_rendered_pages_contain_no_absolute_url(client: TestClient) -> None:
    for name, html in _rendered_pages(client).items():
        found = ABSOLUTE_URL_RE.findall(html)
        assert not found, f"{name}: contains http(s):// URL(s)"


def test_every_rendered_script_has_a_src_under_static(client: TestClient) -> None:
    for name, html in _rendered_pages(client).items():
        scan = _scan(html)
        for src in scan.script_srcs:
            assert src.startswith("/static/"), f"{name}: script src {src!r} is not under /static"


def test_login_page_loads_at_least_one_script_from_static(client: TestClient) -> None:
    # The login/register forms are driven by /static/app.js (SURFACE: login_page docstring).
    scan = _scan(client.get("/login", follow_redirects=False).text)
    assert "/static/app.js" in scan.script_srcs


def test_template_files_exist() -> None:
    assert TEMPLATES_DIR.is_dir(), f"{TEMPLATES_DIR} does not exist"
    assert [p for p in TEMPLATES_DIR.rglob("*") if p.is_file()], "dashboard/templates is empty"


def test_template_files_have_no_inline_script_style_or_absolute_url() -> None:
    files = sorted(p for p in TEMPLATES_DIR.rglob("*") if p.is_file())
    assert files, "dashboard/templates is empty"
    problems: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(REPO_ROOT).as_posix()
        if ABSOLUTE_URL_RE.search(text):
            problems.append(f"{rel}: contains http(s):// URL")
        problems += [f"{rel}: {p}" for p in _inline_problems(_scan(text))]
    assert not problems, "\n".join(problems)


# --------------------------------------------------------------------------- #
# Static files
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("path", "content_type_part"),
    [
        ("/static/app.js", "javascript"),
        ("/static/app.css", "text/css"),
        ("/static/htmx.min.js", "javascript"),  # 7S9: HTMX is a local file
    ],
)
def test_static_files_are_served(client: TestClient, path: str, content_type_part: str) -> None:
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 200
    assert content_type_part in r.headers["content-type"]
    assert len(r.content) > 0


def test_static_files_are_served_without_a_session(client: TestClient) -> None:
    assert "ogk_session" not in client.cookies
    assert client.get("/static/app.js", follow_redirects=False).status_code == 200
    assert client.get("/static/app.css", follow_redirects=False).status_code == 200


# --------------------------------------------------------------------------- #
# The JSON API still answers errors in the contract format
# --------------------------------------------------------------------------- #


def test_api_weak_password_is_422_weak_password(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/register", json={"email": "w@example.com", "password": "short-pw9"}
    )
    _assert_error_body(r, 422, "weak_password")


def test_api_duplicate_email_is_409_email_taken(client: TestClient) -> None:
    body = {"email": "dup@example.com", "password": "correct-horse-battery"}
    assert client.post("/api/v1/auth/register", json=body).status_code == 201
    _assert_error_body(client.post("/api/v1/auth/register", json=body), 409, "email_taken")


def test_api_login_with_unknown_email_is_401_invalid_credentials(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "correct-horse-battery"},
    )
    _assert_error_body(r, 401, "invalid_credentials")


def test_api_login_with_wrong_password_is_401_invalid_credentials(client: TestClient) -> None:
    client.post(
        "/api/v1/auth/register",
        json={"email": "p@example.com", "password": "correct-horse-battery"},
    )
    r = client.post(
        "/api/v1/auth/login", json={"email": "p@example.com", "password": "wrong-password-123"}
    )
    _assert_error_body(r, 401, "invalid_credentials")


def test_api_me_without_session_is_json_401_not_a_redirect(client: TestClient) -> None:
    r = client.get("/api/v1/auth/me", follow_redirects=False)
    _assert_error_body(r, 401)
    assert "location" not in r.headers


def test_api_device_endpoint_without_bearer_is_json_401(client: TestClient) -> None:
    _assert_error_body(client.get("/api/v1/policy", follow_redirects=False), 401)


def test_api_post_without_csrf_header_is_403_csrf_failed(
    logged_in: tuple[TestClient, str],
) -> None:
    client, _csrf = logged_in
    r = client.post("/api/v1/children", json={"display_name": "Bi"})
    _assert_error_body(r, 403, "csrf_failed")


def test_api_post_with_bad_csrf_header_is_403_csrf_failed(
    logged_in: tuple[TestClient, str],
) -> None:
    client, _csrf = logged_in
    r = client.post(
        "/api/v1/children", json={"display_name": "Bi"}, headers=csrf_headers("not-the-token")
    )
    _assert_error_body(r, 403, "csrf_failed")


def test_api_logout_without_csrf_header_is_403_csrf_failed(
    logged_in: tuple[TestClient, str],
) -> None:
    client, _csrf = logged_in
    _assert_error_body(client.post("/api/v1/auth/logout"), 403, "csrf_failed")
    # ...and the session is still alive (the failed logout did nothing).
    assert client.get("/", follow_redirects=False).status_code == 200


def test_api_validation_error_is_422_in_contract_format(client: TestClient) -> None:
    _assert_error_body(client.post("/api/v1/auth/register", json={}), 422)


def test_api_unknown_path_is_404_in_contract_format(client: TestClient) -> None:
    _assert_error_body(client.get("/api/v1/does-not-exist"), 404)


def test_api_wrong_method_is_405_in_contract_format(client: TestClient) -> None:
    _assert_error_body(client.get("/api/v1/auth/login"), 405)


def test_api_errors_are_not_html_and_carry_no_dashboard_redirect(client: TestClient) -> None:
    # The dashboard's 303-to-/login rule applies to pages only, never to /api/v1.
    for path in ("/api/v1/auth/me", "/api/v1/children", "/api/v1/policy"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code != 303, path
        assert r.headers["content-type"].startswith("application/json"), path


def test_api_account_lockout_is_423_account_locked(client: TestClient) -> None:
    email = "lock@example.com"
    client.post(
        "/api/v1/auth/register", json={"email": email, "password": "correct-horse-battery"}
    )
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password-123"})
    r = client.post(
        "/api/v1/auth/login", json={"email": email, "password": "correct-horse-battery"}
    )
    _assert_error_body(r, 423, "account_locked")


def test_api_login_rate_limit_is_429_rate_limited(client: TestClient) -> None:
    # Default login_rate is (10, 60): 10 attempts per 60 s. Unknown e-mail, so no lockout.
    statuses = []
    last = None
    for _ in range(15):
        last = client.post(
            "/api/v1/auth/login",
            json={"email": "ghost@example.com", "password": "correct-horse-battery"},
        )
        statuses.append(last.status_code)
        if last.status_code == 429:
            break
    assert 429 in statuses, statuses
    assert last is not None
    _assert_error_body(last, 429, "rate_limited")