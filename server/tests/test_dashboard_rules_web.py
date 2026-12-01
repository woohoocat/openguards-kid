"""Tests of the parent dashboard page "apps and web rules" (CONTRACT 3, 7b, 7S1, 7S5, 7S9, 8).

Covered: GET /rules/web (303 to the first child), GET /children/{id}/rules/web (form built
from the latest policy), ownership (404), session (303 to /login), the 7S9 security headers,
no inline script/style, no external URL, and the static file /static/rules_web.js.

Saving is done in the browser via PUT /api/v1/children/{id}/policy; here the PUT is only
used to create the data that the page must show. Every test asserts only data it created.
"""

from __future__ import annotations

import re
import uuid
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from tests.helpers import create_child, csrf_headers, make_client, register_login

NOW_MS = 1_795_000_000_000

CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

# CONTRACT 7b: default category actions of the 6_11 policy.
DEFAULT_CATEGORY_ACTIONS = {
    "education": "allow",
    "entertainment": "allow",
    "social": "block",
    "games": "block",
    "inappropriate": "block",
    "uncategorized": "allow",
}

# Valid rule data (CONTRACT 3 example values).
APP_RULE_ID = "a1"
APP_NAME = "game.exe"
PARENT_DOMAIN = "parent-site.com"
SCHOOL_PORTAL = "school.example.edu.vn"

EXEMPT_HOSTS = ("tongdai111.vn", "moet.gov.vn")  # CONTRACT 7S5


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """All server time comes from app.clock.now_ms; pin it."""
    monkeypatch.setattr("app.clock.now_ms", lambda: NOW_MS)


# --------------------------------------------------------------------------- HTML parsing


class Page(HTMLParser):
    """Collects what the tests need from the rendered HTML (stdlib only)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []
        self.rows: list[dict[str, Any]] = []
        self.selects: dict[str, list[dict[str, Any]]] = {}
        self.inputs: list[dict[str, str | None]] = []
        self.textareas: dict[str, str] = {}
        self._row: dict[str, Any] | None = None
        self._select: str | None = None
        self._option: dict[str, Any] | None = None
        self._textarea: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "tr":
            self._row = {"attrs": a, "text": []} if "data-kind" in a else None
        elif tag == "select":
            self._select = a.get("name")
            if self._select is not None:
                self.selects[self._select] = []
        elif tag == "option" and self._select is not None:
            self._option = {"value": a.get("value"), "selected": "selected" in a, "text": ""}
            self.selects[self._select].append(self._option)
        elif tag == "input":
            self.inputs.append(a)
        elif tag == "textarea":
            self._textarea = a.get("name")
            if self._textarea is not None:
                self.textareas[self._textarea] = ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "tr" and self._row is not None:
            self._row["text"] = " ".join(self._row["text"])
            self.rows.append(self._row)
            self._row = None
        elif tag == "select":
            self._select = None
            self._option = None
        elif tag == "option":
            self._option = None
        elif tag == "textarea":
            self._textarea = None

    def handle_data(self, data: str) -> None:
        self.text.append(data)
        if self._row is not None:
            self._row["text"].append(data)
        if self._option is not None:
            self._option["text"] += data
        if self._textarea is not None:
            self.textareas[self._textarea] += data

    # -- views used by the tests

    def rows_of(self, kind: str) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["attrs"].get("data-kind") == kind]

    def selected_value(self, select_name: str) -> str:
        """Value the browser would submit: the selected option, else the first one."""
        options = self.selects[select_name]
        assert options, f"select {select_name!r} has no options"
        chosen = next((o for o in options if o["selected"]), options[0])
        return (chosen["value"] if chosen["value"] is not None else chosen["text"]).strip()

    def page_text(self) -> str:
        return " ".join(self.text)


def parse(html: str) -> Page:
    page = Page()
    page.feed(html)
    page.close()
    return page


# --------------------------------------------------------------------------- fixtures / helpers


def web_url(child_id: str) -> str:
    return f"/children/{child_id}/rules/web"


@pytest.fixture
def parent() -> tuple[TestClient, str, str]:
    """A logged-in parent with one child: (client, csrf, child_id)."""
    client = make_client()
    csrf = register_login(client)
    child_id = create_child(client, csrf, "Bi")
    return client, csrf, child_id


def get_page(client: TestClient, child_id: str) -> tuple[Any, Page]:
    r = client.get(web_url(child_id), follow_redirects=False)
    assert r.status_code == 200, r.text
    return r, parse(r.text)


def put_rules(client: TestClient, csrf: str, child_id: str) -> None:
    """PUT a policy holding one app rule, one parent domain and one always_allow entry."""
    r = client.get(f"/api/v1/children/{child_id}/policy")
    assert r.status_code == 200, r.text
    current = r.json()
    body = {
        "time": current["time"],
        "apps": {
            "mode": "blocklist",
            "rules": [
                {
                    "rule_id": APP_RULE_ID,
                    "name": APP_NAME,
                    "sha256": None,
                    "category": "games",
                    "action": "block",
                    "source": "parent",
                }
            ],
        },
        "web": {
            "category_actions": current["web"]["category_actions"],
            "domains": [
                {
                    "domain": PARENT_DOMAIN,
                    "category": "entertainment",
                    "action": "block",
                    "subdomains": True,
                    "source": "parent",
                }
            ],
            "safesearch": True,
            "doh_block": current["web"]["doh_block"],
        },
        "always_allow": [SCHOOL_PORTAL],
    }
    r = client.put(
        f"/api/v1/children/{child_id}/policy", json=body, headers=csrf_headers(csrf)
    )
    assert r.status_code == 201, r.text


# --------------------------------------------------------------------------- redirect / session


def test_rules_web_index_redirects_to_first_child(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    r = client.get("/rules/web", follow_redirects=False)
    assert r.status_code == 303
    assert urlsplit(r.headers["location"]).path == web_url(child_id)


def test_rules_web_index_without_session_redirects_to_login() -> None:
    client = make_client()
    r = client.get("/rules/web", follow_redirects=False)
    assert r.status_code == 303
    assert urlsplit(r.headers["location"]).path == "/login"


def test_page_without_session_redirects_to_login(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    anonymous = TestClient(client.app)  # same app and DB, empty cookie jar
    r = anonymous.get(web_url(child_id), follow_redirects=False)
    assert r.status_code == 303
    assert urlsplit(r.headers["location"]).path == "/login"


# --------------------------------------------------------------------------- isolation


def test_other_parents_child_is_404(parent: tuple[TestClient, str, str]) -> None:
    client_a, _csrf_a, _child_a = parent
    client_b = TestClient(client_a.app)
    csrf_b = register_login(client_b, email="other@example.com")
    foreign_child = create_child(client_b, csrf_b, "Zed-Secret")

    r = client_a.get(web_url(foreign_child), follow_redirects=False)
    assert r.status_code == 404
    assert "Zed-Secret" not in r.text


def test_unknown_child_is_404(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, _child_id = parent
    r = client.get(web_url(str(uuid.uuid4())), follow_redirects=False)
    assert r.status_code == 404


# --------------------------------------------------------------------------- default policy


def test_default_page_apps_mode_is_blocklist(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    assert "apps_mode" in page.selects
    assert page.selected_value("apps_mode") == "blocklist"


def test_default_page_has_no_app_rows(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    assert page.rows_of("app") == []


def test_default_page_has_no_domain_rows(parent: tuple[TestClient, str, str]) -> None:
    # The default policy carries 200+ compiled default domains (7S1); none may be rendered.
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    assert page.rows_of("domain") == []


def test_default_page_safesearch_checked(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    boxes = [
        i for i in page.inputs if i.get("type") == "checkbox" and i.get("name") == "safesearch"
    ]
    assert len(boxes) == 1
    assert "checked" in boxes[0]


@pytest.mark.parametrize("category", sorted(DEFAULT_CATEGORY_ACTIONS))
def test_default_page_category_action(
    parent: tuple[TestClient, str, str], category: str
) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    name = f"category_action_{category}"
    assert name in page.selects
    assert page.selected_value(name) == DEFAULT_CATEGORY_ACTIONS[category]


def test_default_page_shows_fixed_exempt_hosts(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    text = page.page_text()
    for host in EXEMPT_HOSTS:
        assert host in text


def test_default_page_has_always_allow_textarea(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    assert "always_allow" in page.textareas


# --------------------------------------------------------------------------- after a PUT


def test_page_shows_saved_app_rule(parent: tuple[TestClient, str, str]) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)
    _r, page = get_page(client, child_id)
    rows = page.rows_of("app")
    assert [r["attrs"].get("data-rule-id") for r in rows] == [APP_RULE_ID]
    assert APP_NAME in rows[0]["text"]


def test_page_shows_saved_parent_domain_only(parent: tuple[TestClient, str, str]) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)
    _r, page = get_page(client, child_id)
    rows = page.rows_of("domain")
    # exactly the parent row: no default domain row is rendered
    assert [r["attrs"].get("data-domain") for r in rows] == [PARENT_DOMAIN]
    assert PARENT_DOMAIN in rows[0]["text"]


def test_page_shows_saved_always_allow(parent: tuple[TestClient, str, str]) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)
    _r, page = get_page(client, child_id)
    assert SCHOOL_PORTAL in page.textareas["always_allow"].split()


def test_page_after_put_still_shows_fixed_exempt_hosts(
    parent: tuple[TestClient, str, str],
) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)
    _r, page = get_page(client, child_id)
    for host in EXEMPT_HOSTS:
        assert host in page.page_text()


# --------------------------------------------------------------------------- security


def test_page_security_headers(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    r, _page = get_page(client, child_id)
    assert " ".join(r.headers["content-security-policy"].split()) == CSP
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_page_has_no_inline_script_or_style(parent: tuple[TestClient, str, str]) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)  # also covers the rows rendered from rule data
    _r, page = get_page(client, child_id)

    scripts = [a for tag, a in page.tags if tag == "script"]
    assert scripts, "the page must load its script from a file"
    assert all(a.get("src") for a in scripts), "inline <script> found"
    assert not [1 for tag, _a in page.tags if tag == "style"], "inline <style> found"
    for tag, a in page.tags:
        assert "style" not in a, f"style attribute on <{tag}>"
        handlers = [k for k in a if k.startswith("on")]
        assert not handlers, f"inline event handler {handlers} on <{tag}>"
        href = (a.get("href") or "").strip().lower()
        assert not href.startswith("javascript:"), f"javascript: URL on <{tag}>"


def test_page_has_no_external_url(parent: tuple[TestClient, str, str]) -> None:
    client, csrf, child_id = parent
    put_rules(client, csrf, child_id)
    _r, page = get_page(client, child_id)
    external = re.compile(r"^\s*(?:[a-z][a-z0-9+.-]*:)?//", re.IGNORECASE)
    for tag, a in page.tags:
        for key in ("src", "href", "action", "srcset", "poster", "data", "formaction"):
            value = a.get(key)
            if value:
                assert not external.match(value), f"external URL in <{tag} {key}={value!r}>"


def test_page_loads_rules_web_script_from_static(parent: tuple[TestClient, str, str]) -> None:
    client, _csrf, child_id = parent
    _r, page = get_page(client, child_id)
    sources = [a.get("src") or "" for tag, a in page.tags if tag == "script"]
    assert "/static/rules_web.js" in [urlsplit(s).path for s in sources]


def test_static_rules_web_js_is_served() -> None:
    client = make_client()
    r = client.get("/static/rules_web.js", follow_redirects=False)
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"].lower()
    assert r.text.strip()