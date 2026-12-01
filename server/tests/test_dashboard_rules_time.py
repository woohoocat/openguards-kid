"""Dashboard page "time rules" (CONTRACT sections 3, 7b, 7S9, 8; docs/SURFACE.txt).

The pages are checked through their HTML only (stdlib parser). Saving is done by the browser
with ``PUT /api/v1/children/{id}/policy``; the tests send that request themselves and then read
the page again. Time is controlled through ``app.clock.now_ms``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from tests.helpers import create_child, csrf_headers, make_client, register_login

NOW_MS = 1_795_000_000_000

CATEGORIES = (
    "education",
    "entertainment",
    "social",
    "games",
    "inappropriate",
    "uncategorized",
)
ALL_SLOTS = {f"{day}-{index}" for day in range(7) for index in range(48)}
DEFAULT_CHECKED = {f"{day}-{index}" for day in range(7) for index in range(14, 42)}

SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}

SCRIPT_PATH = "/static/rules_time.js"

# Attributes whose value is a URL the browser may load, follow or submit to.
URL_ATTRS = frozenset(
    {
        "action",
        "background",
        "cite",
        "data",
        "formaction",
        "href",
        "hx-delete",
        "hx-get",
        "hx-patch",
        "hx-post",
        "hx-put",
        "manifest",
        "ping",
        "poster",
        "src",
        "xlink:href",
    }
)
NETWORK_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})


# --------------------------------------------------------------------------- HTML helpers


class Page(HTMLParser):
    """Collects start tags, text nodes and the content of every ``<script>``."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, dict[str, str]]] = []
        self.texts: list[str] = []
        self.script_bodies: list[str] = []
        self._in_script = False
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # A boolean attribute such as ``checked`` has no value; keep it as "".
        self.elements.append((tag, {name: value or "" for name, value in attrs}))
        if tag == "script":
            self._in_script = True
            self.script_bodies.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.script_bodies[-1] += data
        else:
            self.texts.append(data)

    def tags(self, tag: str) -> list[dict[str, str]]:
        return [attrs for name, attrs in self.elements if name == tag]

    def number_value(self, name: str) -> str:
        """Value of the one number input called ``name`` ("" when it is empty)."""
        found = [a for a in self.tags("input") if a.get("name") == name]
        assert len(found) == 1, f"expected exactly one input named {name!r}, got {len(found)}"
        assert found[0].get("type") == "number", f"{name!r} is not a number input"
        return found[0].get("value", "")

    def quotas(self) -> dict[str, str]:
        return {key: self.number_value(f"quota_{key}") for key in ("weekday", "weekend")}

    def budgets(self) -> dict[str, str]:
        return {c: self.number_value(f"budget_{c}") for c in CATEGORIES}

    def checked_slots(self) -> set[str]:
        """Checked slot values, after verifying the grid is exactly 7 x 48 checkboxes."""
        boxes = [a for a in self.tags("input") if a.get("name") == "slot"]
        assert len(boxes) == 336
        assert all(a.get("type") == "checkbox" for a in boxes)
        assert {a.get("value") for a in boxes} == ALL_SLOTS  # with 336 boxes: no duplicates
        return {a["value"] for a in boxes if "checked" in a}


# --------------------------------------------------------------------------- app helpers


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setattr("app.clock.now_ms", lambda: NOW_MS)
    with make_client() as test_client:
        yield test_client


def rules_url(child_id: str) -> str:
    return f"/children/{child_id}/rules/time"


def assert_security_headers(response: Any) -> None:
    for header, expected in SECURITY_HEADERS.items():
        assert response.headers.get(header) == expected, header


def get_rules_page(client: TestClient, child_id: str) -> Page:
    response = client.get(rules_url(child_id), follow_redirects=False)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    return Page(response.text)


def get_policy(client: TestClient, child_id: str) -> dict[str, Any]:
    response = client.get(f"/api/v1/children/{child_id}/policy")
    assert response.status_code == 200, response.text
    return dict(response.json())


def put_time(client: TestClient, csrf: str, child_id: str, time: dict[str, Any]) -> Any:
    return client.put(
        f"/api/v1/children/{child_id}/policy",
        json={"time": time},
        headers=csrf_headers(csrf),
    )


def set_slot(schedule: list[str], day: int, index: int, allowed: bool) -> None:
    """Change one half-hour slot of a policy schedule in place (section 3 layout)."""
    row = schedule[day]
    schedule[day] = row[:index] + ("1" if allowed else "0") + row[index + 1 :]


# --------------------------------------------------------------------------- GET /rules


def test_rules_redirects_to_the_childs_time_rules(client: TestClient) -> None:
    # Exactly one child, so "first" is unambiguous.
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    response = client.get("/rules", follow_redirects=False)

    assert response.status_code == 303, response.text
    assert response.headers["location"] == rules_url(child_id)


# --------------------------------------------------------------------------- page content


def test_default_policy_is_shown(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    page = get_rules_page(client, child_id)

    assert page.quotas() == {"weekday": "90", "weekend": "120"}
    assert page.budgets() == {
        "education": "",
        "entertainment": "",
        "social": "",
        "games": "45",
        "inappropriate": "",
        "uncategorized": "",
    }
    # 07:00-21:00 on all 7 days, and no other slot.
    assert page.checked_slots() == DEFAULT_CHECKED


def test_page_reflects_a_saved_change(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf, name="Bi")
    untouched_id = create_child(client, csrf, name="Na")

    time = get_policy(client, child_id)["time"]
    time["daily_quota_min"] = {"weekday": 61, "weekend": 175}
    time["group_budget_min"] = {"games": 30}
    set_slot(time["schedule"], day=2, index=5, allowed=True)  # Wednesday 02:30
    response = put_time(client, csrf, child_id, time)
    assert response.status_code == 201, response.text

    page = get_rules_page(client, child_id)

    assert page.quotas() == {"weekday": "61", "weekend": "175"}
    assert page.budgets() == {c: "30" if c == "games" else "" for c in CATEGORIES}
    assert page.checked_slots() == DEFAULT_CHECKED | {"2-5"}

    # The sibling still has the default policy.
    other = get_rules_page(client, untouched_id)
    assert other.quotas() == {"weekday": "90", "weekend": "120"}
    assert other.budgets()["games"] == "45"
    assert other.checked_slots() == DEFAULT_CHECKED


def test_zero_is_not_shown_as_empty_and_removals_are_shown(client: TestClient) -> None:
    """0 minutes and "no budget" (unlimited, section 3) are different values."""
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    time = get_policy(client, child_id)["time"]
    time["daily_quota_min"] = {"weekday": 0, "weekend": 1440}
    time["group_budget_min"] = {"social": 0}  # games budget removed
    set_slot(time["schedule"], day=6, index=41, allowed=False)  # Sunday 20:30
    response = put_time(client, csrf, child_id, time)
    assert response.status_code == 201, response.text

    page = get_rules_page(client, child_id)

    assert page.quotas() == {"weekday": "0", "weekend": "1440"}
    assert page.budgets() == {c: "0" if c == "social" else "" for c in CATEGORIES}
    assert page.checked_slots() == DEFAULT_CHECKED - {"6-41"}


# --------------------------------------------------------------------------- access control


def test_other_parents_child_is_404(client: TestClient) -> None:
    secret_name = "Zyxw-private-child"
    csrf_a = register_login(client, email="a@example.com")
    child_a = create_child(client, csrf_a, name=secret_name)
    time_a = get_policy(client, child_a)["time"]
    # Positive control: the owner sees the page, with the name on it.
    owner_view = client.get(rules_url(child_a), follow_redirects=False)
    assert owner_view.status_code == 200, owner_view.text
    assert secret_name in owner_view.text

    client.cookies.clear()
    csrf_b = register_login(client, email="b@example.com")
    child_b = create_child(client, csrf_b, name="Other")

    response = client.get(rules_url(child_a), follow_redirects=False)
    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "not_found"
    assert secret_name not in response.text

    # The save request of the page is refused too.
    time_a["daily_quota_min"] = {"weekday": 1, "weekend": 2}
    saved = put_time(client, csrf_b, child_a, time_a)
    assert saved.status_code == 404, saved.text
    assert saved.json()["error"]["code"] == "not_found"

    # /rules leads parent B to B's own child, never to A's.
    index = client.get("/rules", follow_redirects=False)
    assert index.status_code == 303, index.text
    assert index.headers["location"] == rules_url(child_b)
    own_view = client.get(rules_url(child_b), follow_redirects=False)
    assert own_view.status_code == 200, own_view.text
    assert secret_name not in own_view.text

    # A's rules are unchanged.
    client.cookies.clear()
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "a@example.com", "password": "correct-horse-battery"},
    )
    assert r.status_code == 200, r.text
    assert get_rules_page(client, child_a).quotas() == {"weekday": "90", "weekend": "120"}


def test_unknown_child_is_404(client: TestClient) -> None:
    register_login(client)

    response = client.get(rules_url("00000000-0000-4000-8000-000000000000"), follow_redirects=False)

    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "not_found"


@pytest.mark.parametrize("cookie", [None, "not-a-real-session"], ids=["no-cookie", "bad-cookie"])
def test_without_a_session_pages_redirect_to_login(client: TestClient, cookie: str | None) -> None:
    secret_name = "Zyxw-private-child"
    csrf = register_login(client)
    child_id = create_child(client, csrf, name=secret_name)
    client.cookies.clear()
    if cookie is not None:
        client.cookies.set("ogk_session", cookie)

    unknown_id = "00000000-0000-4000-8000-000000000000"
    for url in ("/rules", rules_url(child_id), rules_url(unknown_id)):
        response = client.get(url, follow_redirects=False)
        assert response.status_code == 303, f"{url}: {response.status_code}"
        assert response.headers["location"] == "/login", url
        assert secret_name not in response.text, url
        assert_security_headers(response)  # SURFACE: same headers as every page


# --------------------------------------------------------------------------- hardening


def test_security_headers(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    response = client.get(rules_url(child_id), follow_redirects=False)

    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    assert_security_headers(response)


def test_no_inline_script_or_style(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    page = get_rules_page(client, child_id)

    scripts = page.tags("script")
    assert scripts, "the page needs at least one script to save the form"
    assert all(attrs.get("src") for attrs in scripts)
    assert all(not body.strip() for body in page.script_bodies)
    assert page.tags("style") == []
    for tag, attrs in page.elements:
        for name, value in attrs.items():
            assert name != "style", f"style attribute on <{tag}>"
            # onclick=..., and htmx's hx-on* which also holds code.
            assert not name.startswith(("on", "hx-on", "data-hx-on")), f"{name} on <{tag}>"
            if name in URL_ATTRS:
                assert not value.strip().lower().startswith("javascript:"), f"{name} on <{tag}>"


def test_no_external_url(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    page = get_rules_page(client, child_id)

    urls: list[str] = []
    for tag, attrs in page.elements:
        urls += [value for name, value in attrs.items() if name in URL_ATTRS]
        if "srcset" in attrs:
            urls += [part.split()[0] for part in attrs["srcset"].split(",") if part.strip()]
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh":
            _, _, target = attrs.get("content", "").partition("=")
            urls.append(target)
    assert urls, "the page references at least its own script"
    for url in urls:
        # Browsers drop tab/newline and read a backslash as a slash.
        parts = urlsplit(re.sub(r"[\t\r\n]", "", url).strip().replace("\\", "/"))
        assert parts.netloc == "", f"external URL: {url}"
        assert parts.scheme.lower() not in NETWORK_SCHEMES, f"external URL: {url}"

    # Our own script and the stylesheets the page loads must not point elsewhere either.
    assets = [SCRIPT_PATH] + [
        attrs["href"]
        for attrs in page.tags("link")
        if "stylesheet" in attrs.get("rel", "").lower().split()
    ]
    external = re.compile(
        r"""(?ix)
        \b(?:https?|wss?|ftp)://                  # absolute URL
        | (?:["'`]|url\(\s*)//[a-z0-9]            # protocol-relative URL
        """
    )
    for asset in assets:
        response = client.get(asset)
        assert response.status_code == 200, asset
        match = external.search(response.text)
        assert match is None, f"{asset}: external URL near {match.group(0)!r}"


def test_rules_time_script_is_referenced_and_served(client: TestClient) -> None:
    csrf = register_login(client)
    child_id = create_child(client, csrf)

    page = get_rules_page(client, child_id)
    sources = [urlsplit(attrs.get("src", "")).path for attrs in page.tags("script")]
    assert SCRIPT_PATH in sources

    response = client.get(SCRIPT_PATH)
    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]
    assert response.text.strip()


def test_hostile_child_name_is_escaped(client: TestClient) -> None:
    hostile = "\"'><script>alert(1)</script><img src=x onerror=a()>&"
    assert len(hostile) <= 64  # the API limit for display_name
    csrf = register_login(client)
    child_id = create_child(client, csrf, name=hostile)

    response = client.get(rules_url(child_id), follow_redirects=False)
    assert response.status_code == 200, response.text
    page = Page(response.text)

    assert "<script>alert(1)" not in response.text
    assert "<img src=x" not in response.text
    # No element or handler was created from the name.
    assert all(not body.strip() for body in page.script_bodies)
    assert all(attrs.get("src") != "x" for attrs in page.tags("img"))
    assert all("onerror" not in attrs for _, attrs in page.elements)
    # The name is really on the page, and decodes back to exactly what was entered.
    attribute_values = [v for _, attrs in page.elements for v in attrs.values()]
    assert any(hostile in chunk for chunk in page.texts + attribute_values)