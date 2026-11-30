"""Tests for the category table loader, ``compile_domains`` and the policy compile (CONTRACT §3, §7b, §7c, §7S1, §7S6, §8).

Layout: real table, loader strictness, ``compile_domains`` unit tests, the
60-row acceptance data, then API and audit tests on a fresh in-memory app.
"""

from __future__ import annotations

import copy
import csv
import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from agent.core.matching import classify_domain, host_matches
from app.models.tables import AuditLog
from app.services.categories import (
    CATEGORIES_CSV,
    CategoryEntry,
    compile_domains,
    load_category_table,
)
from common.models import Category, Policy
from common.signing import generate_keypair, verify
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_DOMAINS_CSV = REPO_ROOT / "testdata" / "test_domains.csv"

DEFAULT_ACTIONS: dict[str, str] = {
    "education": "allow",
    "entertainment": "allow",
    "social": "block",
    "games": "block",
    "inappropriate": "block",
    "uncategorized": "allow",
}
DOH_HOSTS: list[str] = [
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
]
EXPECTED_GROUP_COUNTS: dict[str, int] = {
    "education": 20,
    "entertainment": 10,
    "social": 8,
    "games": 7,
    "doh": 5,
    "simulated": 10,
}
EXPECTED_GROUP_ACTIONS: dict[str, str] = {
    "education": "allow",
    "entertainment": "allow",
    "social": "block",
    "games": "block",
    "doh": "block",
    "simulated": "block",
}
SIM_NAMES: set[str] = {f"sim-inappropriate-{i:02d}.test" for i in range(1, 21)}
HEADER = "domain,category,subdomains\n"


# --------------------------------------------------------------------------- helpers


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "categories.csv"
    path.write_bytes(text.encode("utf-8"))
    return path


def _parent_row(
    domain: str,
    *,
    category: str = "education",
    action: str = "allow",
    subdomains: bool = True,
) -> dict[str, Any]:
    return {
        "domain": domain,
        "category": category,
        "action": action,
        "subdomains": subdomains,
        "source": "parent",
    }


def _read_test_domains() -> list[dict[str, str]]:
    with TEST_DOMAINS_CSV.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _first_domain_of(category: Category) -> str:
    return next(e.domain for e in load_category_table() if e.category == category)


def _walk(value: Any) -> Iterator[Any]:
    """Yield every nested value of a JSON-like structure."""
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


@dataclass
class Env:
    client: TestClient
    csrf: str
    child_id: str
    public_key: str


@pytest.fixture
def env() -> Iterator[Env]:
    private, public = generate_keypair()
    with make_client(
        signing_private_key_b64u=private, signing_public_key_b64u=public
    ) as client:
        csrf = register_login(client)
        child_id = create_child(client, csrf)
        yield Env(client=client, csrf=csrf, child_id=child_id, public_key=public)


def _get_policy(env: Env) -> dict[str, Any]:
    r = env.client.get(f"/api/v1/children/{env.child_id}/policy")
    assert r.status_code == 200, r.text
    return dict(r.json())


def _put_policy(env: Env, body: dict[str, Any]) -> Any:
    return env.client.put(
        f"/api/v1/children/{env.child_id}/policy",
        json=body,
        headers=csrf_headers(env.csrf),
    )


def _put_ok(env: Env, body: dict[str, Any]) -> dict[str, Any]:
    r = _put_policy(env, body)
    assert r.status_code == 201, r.text
    return dict(r.json())


def _audit(env: Env, action: str) -> list[tuple[Any, Any]]:
    """Parsed (old, new) values of every audit row of ``action``, oldest first."""
    app: Any = env.client.app
    with app.state.session_factory() as session:
        rows = session.scalars(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
        ).all()
        return [
            (
                None if r.old_value_json is None else json.loads(r.old_value_json),
                None if r.new_value_json is None else json.loads(r.new_value_json),
            )
            for r in rows
        ]


def _all_audit_raw(env: Env) -> list[str]:
    app: Any = env.client.app
    with app.state.session_factory() as session:
        rows = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        raw: list[str] = []
        for r in rows:
            raw.extend(v for v in (r.old_value_json, r.new_value_json) if v is not None)
        return raw


def _web_without_domains(web: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in web.items() if k != "domains"}


# --------------------------------------------------------------------------- real table


def test_real_table_basic_shape() -> None:
    table = load_category_table()
    assert len(table) >= 200
    domains = [e.domain for e in table]
    assert len(domains) == len(set(domains))
    assert {e.category for e in table} == set(Category)
    assert all(isinstance(e, CategoryEntry) for e in table)
    assert all(isinstance(e.category, Category) for e in table)
    assert all(isinstance(e.subdomains, bool) for e in table)


def test_real_table_inappropriate_is_exactly_the_simulated_names() -> None:
    inappropriate = [e.domain for e in load_category_table() if e.category == Category.INAPPROPRIATE]
    assert len(inappropriate) == 20
    assert set(inappropriate) == SIM_NAMES


def test_real_table_education_contains_exempt_hosts() -> None:
    education = {e.domain for e in load_category_table() if e.category == Category.EDUCATION}
    assert "tongdai111.vn" in education
    assert "moet.gov.vn" in education


def test_real_table_does_not_list_doh_hosts() -> None:
    domains = {e.domain for e in load_category_table()}
    assert domains.isdisjoint(DOH_HOSTS)


def test_default_table_is_cached() -> None:
    assert load_category_table() is load_category_table()
    assert load_category_table(CATEGORIES_CSV) is load_category_table()


def test_categories_csv_is_resolved_from_the_common_package() -> None:
    assert CATEGORIES_CSV.is_absolute()
    assert CATEGORIES_CSV.parts[-3:] == ("common", "data", "categories.csv")
    assert CATEGORIES_CSV.is_file()


# --------------------------------------------------------------------------- loader


def test_loader_accepts_a_minimal_valid_file(tmp_path: Path) -> None:
    path = _write(tmp_path, HEADER + "example.com,education,true\nexample.org,games,false\n")
    assert load_category_table(path) == (
        CategoryEntry("example.com", Category.EDUCATION, True),
        CategoryEntry("example.org", Category.GAMES, False),
    )


def test_loader_has_no_minimum_row_count(tmp_path: Path) -> None:
    assert load_category_table(_write(tmp_path, HEADER)) == ()


@pytest.mark.parametrize(
    "header",
    [
        "domain,cat,subdomains",
        "domain,category",
        "category,domain,subdomains",
        "Domain,Category,Subdomains",
        "domain,category,subdomains,extra",
        "",
    ],
)
def test_loader_rejects_bad_header(tmp_path: Path, header: str) -> None:
    path = _write(tmp_path, f"{header}\nexample.com,education,true\n")
    with pytest.raises(ValueError):
        load_category_table(path)


def test_loader_rejects_empty_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_category_table(_write(tmp_path, ""))


@pytest.mark.parametrize("category", ["weird", "Education", "EDUCATION", "", " education"])
def test_loader_rejects_unknown_category(tmp_path: Path, category: str) -> None:
    path = _write(tmp_path, HEADER + f"example.com,{category},true\n")
    with pytest.raises(ValueError):
        load_category_table(path)


@pytest.mark.parametrize("value", ["True", "TRUE", "yes", "1", "0", "", " true", "false "])
def test_loader_rejects_bad_boolean(tmp_path: Path, value: str) -> None:
    path = _write(tmp_path, HEADER + f"example.com,education,{value}\n")
    with pytest.raises(ValueError):
        load_category_table(path)


def test_loader_rejects_duplicate_domain(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        HEADER + "example.com,education,true\nother.example.org,games,true\nexample.com,social,false\n",
    )
    with pytest.raises(ValueError):
        load_category_table(path)


@pytest.mark.parametrize(
    "domain",
    ["bad domain.com", "http://example.com", "example.com/path", "", "a..com"],
)
def test_loader_rejects_invalid_domain(tmp_path: Path, domain: str) -> None:
    path = _write(tmp_path, HEADER + f"{domain},education,true\n")
    with pytest.raises(ValueError):
        load_category_table(path)


def test_loader_rejects_wrong_field_count(tmp_path: Path) -> None:
    path = _write(tmp_path, HEADER + "example.com,education\n")
    with pytest.raises(ValueError):
        load_category_table(path)


# --------------------------------------------------------------------------- compile_domains


def test_compile_without_parent_rows_is_the_sorted_default_table() -> None:
    table = load_category_table()
    result = compile_domains(DEFAULT_ACTIONS, [])
    expected = [
        {
            "domain": e.domain,
            "category": e.category.value,
            "action": DEFAULT_ACTIONS[e.category.value],
            "subdomains": e.subdomains,
            "source": "default",
        }
        for e in sorted(table, key=lambda e: e.domain)
    ]
    assert result == expected
    assert [r["domain"] for r in result] == sorted(r["domain"] for r in result)


def test_compile_default_actions_come_from_category_actions() -> None:
    actions = {
        "education": "block",
        "entertainment": "block",
        "social": "allow",
        "games": "allow",
        "inappropriate": "allow",
        "uncategorized": "block",
    }
    result = compile_domains(actions, [])
    assert result
    assert all(r["action"] == actions[r["category"]] for r in result)
    assert all(r["source"] == "default" for r in result)


def test_compile_parent_rows_come_first_and_verbatim() -> None:
    first = _parent_row("zzz-parent.example.com", category="social", action="block", subdomains=False)
    second = _parent_row("aaa-parent.example.com", category="games", action="allow")
    parent_rows = [first, second]
    result = compile_domains(DEFAULT_ACTIONS, parent_rows)
    assert result[0] == first
    assert result[1] == second
    assert result[0] is not first
    assert result[1] is not second
    assert all(r["source"] == "default" for r in result[2:])
    assert len(result) == len(load_category_table()) + 2


def test_compile_parent_row_replaces_default_of_same_domain() -> None:
    domain = _first_domain_of(Category.SOCIAL)
    parent = _parent_row(domain, category="uncategorized", action="allow")
    result = compile_domains(DEFAULT_ACTIONS, [parent])
    matching = [r for r in result if r["domain"] == domain]
    assert matching == [parent]
    assert result[0] == parent
    assert len(result) == len(load_category_table())


def test_compile_default_section_stays_sorted_with_parent_rows() -> None:
    parent_rows = [
        _parent_row("zzz-parent.example.com"),
        _parent_row("aaa-parent.example.com"),
        _parent_row(_first_domain_of(Category.GAMES), category="games", action="allow"),
    ]
    result = compile_domains(DEFAULT_ACTIONS, parent_rows)
    defaults = [r["domain"] for r in result if r["source"] == "default"]
    assert defaults == sorted(defaults)
    assert [r["source"] for r in result[:3]] == ["parent"] * 3


def test_compile_ignores_incoming_default_rows() -> None:
    social = _first_domain_of(Category.SOCIAL)
    forged = [
        {
            "domain": "forged-default.example.com",
            "category": "education",
            "action": "allow",
            "subdomains": True,
            "source": "default",
        },
        {
            "domain": social,
            "category": "social",
            "action": "allow",
            "subdomains": True,
            "source": "default",
        },
    ]
    result = compile_domains(DEFAULT_ACTIONS, forged)
    assert result == compile_domains(DEFAULT_ACTIONS, [])
    assert all(r["domain"] != "forged-default.example.com" for r in result)
    assert next(r for r in result if r["domain"] == social)["action"] == "block"


def test_compile_rejects_duplicate_parent_domains() -> None:
    rows = [
        _parent_row("dup.example.com"),
        _parent_row("other.example.com"),
        _parent_row("dup.example.com", action="block"),
    ]
    with pytest.raises(ValueError):
        compile_domains(DEFAULT_ACTIONS, rows)


def test_compile_a_default_row_does_not_collide_with_a_parent_row() -> None:
    domain = _first_domain_of(Category.EDUCATION)
    default_like = {**_parent_row(domain), "source": "default"}
    parent = _parent_row(domain, action="block")
    result = compile_domains(DEFAULT_ACTIONS, [default_like, parent])
    assert [r for r in result if r["domain"] == domain] == [parent]


@pytest.mark.parametrize("missing", [c.value for c in Category])
def test_compile_rejects_missing_category(missing: str) -> None:
    actions = {k: v for k, v in DEFAULT_ACTIONS.items() if k != missing}
    with pytest.raises(ValueError):
        compile_domains(actions, [])


def test_compile_does_not_mutate_its_inputs() -> None:
    actions = copy.deepcopy(DEFAULT_ACTIONS)
    parent_rows = [_parent_row("keep.example.com"), {**_parent_row("drop.example.com"), "source": "default"}]
    actions_before = copy.deepcopy(actions)
    rows_before = copy.deepcopy(parent_rows)
    compile_domains(actions, parent_rows)
    assert actions == actions_before
    assert parent_rows == rows_before


# --------------------------------------------------------------------------- testdata/test_domains.csv


def test_test_domains_file_shape() -> None:
    rows = _read_test_domains()
    assert len(rows) == 60
    assert list(rows[0].keys()) == ["domain", "group", "expected_action"]
    assert Counter(r["group"] for r in rows) == EXPECTED_GROUP_COUNTS
    domains = [r["domain"] for r in rows]
    assert len(domains) == len(set(domains))
    for r in rows:
        assert r["expected_action"] == EXPECTED_GROUP_ACTIONS[r["group"]], r


def test_test_domains_doh_rows_are_the_seven_b_hosts() -> None:
    doh = [r["domain"] for r in _read_test_domains() if r["group"] == "doh"]
    assert sorted(doh) == sorted(DOH_HOSTS)


def test_test_domains_simulated_rows_are_simulated_names() -> None:
    sim = [r["domain"] for r in _read_test_domains() if r["group"] == "simulated"]
    assert len(sim) == 10
    assert set(sim) <= SIM_NAMES


def test_test_domains_match_the_category_table() -> None:
    by_domain = {e.domain: e.category.value for e in load_category_table()}
    for r in _read_test_domains():
        if r["group"] == "doh":
            assert r["domain"] not in by_domain, r
        elif r["group"] == "simulated":
            assert by_domain.get(r["domain"]) == "inappropriate", r
        else:
            assert by_domain.get(r["domain"]) == r["group"], r


# --------------------------------------------------------------------------- acceptance on the default policy


def test_acceptance_default_policy_blocks_and_allows_as_expected(env: Env) -> None:
    policy = Policy.model_validate(_get_policy(env))
    failures: list[str] = []
    for row in _read_test_domains():
        host, group, expected = row["domain"], row["group"], row["expected_action"]
        if group == "doh":
            blocked = any(host_matches(host, rule) for rule in policy.web.doh_block)
            actual = "block" if blocked else "allow"
        else:
            decision = classify_domain(policy.web, policy.always_allow, host)
            actual = str(decision.action)
            if group == "education" and decision.source == "category_default":
                failures.append(f"{host}: education row not matched by a table rule")
        if actual != expected:
            failures.append(f"{host} ({group}): expected {expected}, got {actual}")
    assert failures == []


def test_acceptance_no_education_false_positive(env: Env) -> None:
    policy = Policy.model_validate(_get_policy(env))
    education = [r["domain"] for r in _read_test_domains() if r["group"] == "education"]
    assert len(education) == 20
    blocked = [
        host
        for host in education
        if str(classify_domain(policy.web, policy.always_allow, host).action) != "allow"
    ]
    assert blocked == []


# --------------------------------------------------------------------------- API


def test_new_child_policy_v1_has_compiled_domains_and_valid_signature(env: Env) -> None:
    policy = _get_policy(env)
    assert policy["version"] == 1
    assert verify(policy, env.public_key)
    Policy.model_validate(policy)
    domains = policy["web"]["domains"]
    assert len(domains) >= 200
    assert domains == compile_domains(policy["web"]["category_actions"], [])
    assert all(r["source"] == "default" for r in domains)
    assert policy["web"]["doh_block"] == DOH_HOSTS
    assert {r["domain"] for r in domains}.isdisjoint(DOH_HOSTS)


def test_put_category_actions_recompiles_domain_actions(env: Env) -> None:
    before = _get_policy(env)
    web = copy.deepcopy(before["web"])
    web["category_actions"]["games"] = "allow"
    web["category_actions"]["social"] = "allow"
    web["category_actions"]["entertainment"] = "block"
    new = _put_ok(env, {"web": web})
    assert new["version"] == 2
    assert verify(new, env.public_key)
    assert new["web"]["category_actions"] == web["category_actions"]
    assert new["web"]["domains"] == compile_domains(web["category_actions"], [])
    for row in new["web"]["domains"]:
        assert row["action"] == web["category_actions"][row["category"]]
    assert _get_policy(env) == new


def test_put_discards_incoming_default_rows(env: Env) -> None:
    social = _first_domain_of(Category.SOCIAL)
    web = copy.deepcopy(_get_policy(env)["web"])
    web["domains"] = [
        {
            "domain": "forged-default.example.com",
            "category": "education",
            "action": "allow",
            "subdomains": True,
            "source": "default",
        },
        {
            "domain": social,
            "category": "social",
            "action": "allow",
            "subdomains": True,
            "source": "default",
        },
    ]
    new = _put_ok(env, {"web": web})
    domains = new["web"]["domains"]
    assert all(r["domain"] != "forged-default.example.com" for r in domains)
    assert [r for r in domains if r["domain"] == social] == [
        {
            "domain": social,
            "category": "social",
            "action": "block",
            "subdomains": True,
            "source": "default",
        }
    ]
    assert domains == compile_domains(new["web"]["category_actions"], [])


@pytest.mark.parametrize("second_action", ["allow", "block"])
def test_put_duplicate_parent_domains_is_422_invalid_policy(env: Env, second_action: str) -> None:
    web = copy.deepcopy(_get_policy(env)["web"])
    web["domains"] = [
        _parent_row("dup.example.com"),
        _parent_row("dup.example.com", action=second_action),
    ]
    r = _put_policy(env, {"web": web})
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "invalid_policy"
    assert _get_policy(env)["version"] == 1
    history = env.client.get(f"/api/v1/children/{env.child_id}/policy/history")
    assert history.status_code == 200
    assert len(history.json()) == 1


def test_parent_rules_survive_edits_of_other_parts(env: Env) -> None:
    social = _first_domain_of(Category.SOCIAL)
    rules = [
        _parent_row("my-school.example.edu.vn"),
        _parent_row(social, category="social", action="allow"),
    ]
    web = copy.deepcopy(_get_policy(env)["web"])
    web["domains"] = rules
    v2 = _put_ok(env, {"web": web})
    actions = v2["web"]["category_actions"]
    assert v2["web"]["domains"] == compile_domains(actions, rules)
    assert v2["web"]["domains"][:2] == rules
    assert len([r for r in v2["web"]["domains"] if r["domain"] == social]) == 1

    time = copy.deepcopy(v2["time"])
    time["daily_quota_min"]["weekday"] = 60
    v3 = _put_ok(env, {"time": time})
    assert v3["version"] == 3
    assert v3["time"]["daily_quota_min"]["weekday"] == 60
    assert v3["web"]["domains"] == compile_domains(actions, rules)

    v4 = _put_ok(env, {"always_allow": ["school.example.edu.vn"]})
    assert v4["version"] == 4
    assert v4["web"]["domains"] == compile_domains(actions, rules)
    assert verify(v4, env.public_key)


def test_approving_unblock_site_keeps_compiled_table_with_parent_rule(env: Env) -> None:
    subject = _first_domain_of(Category.SOCIAL)
    enrolled = enroll_device(env.client, env.csrf, env.child_id)
    r = env.client.post(
        "/api/v1/requests",
        json={"kind": "unblock_site", "subject": subject},
        headers=bearer(enrolled),
    )
    assert r.status_code == 201, r.text
    request_id = r.json()["request_id"]

    r = env.client.post(
        f"/api/v1/requests/{request_id}/decision",
        json={"decision": "approved"},
        headers=csrf_headers(env.csrf),
    )
    assert r.status_code == 200, r.text

    policy = _get_policy(env)
    assert policy["version"] == 2
    assert verify(policy, env.public_key)
    rule = {
        "domain": subject,
        "category": "uncategorized",
        "action": "allow",
        "subdomains": True,
        "source": "parent",
    }
    domains = policy["web"]["domains"]
    assert domains[0] == rule
    assert [r for r in domains if r["domain"] == subject] == [rule]
    assert domains == compile_domains(policy["web"]["category_actions"], [rule])
    assert len(domains) == len(load_category_table())


# --------------------------------------------------------------------------- audit


def test_audit_policy_created_has_all_four_redacted_parts(env: Env) -> None:
    policy = _get_policy(env)
    created = _audit(env, "policy_created")
    assert len(created) == 1
    old, new = created[0]
    assert old is None
    assert set(new) == {"time", "apps", "web", "always_allow"}
    assert "domains" not in new["web"]
    assert new["web"]["parent_domains"] == []
    assert new["time"] == policy["time"]
    assert new["apps"] == policy["apps"]
    assert new["always_allow"] == policy["always_allow"]
    assert new["web"] == {**_web_without_domains(policy["web"]), "parent_domains": []}


def test_audit_policy_updated_contains_only_the_changed_part(env: Env) -> None:
    policy = _get_policy(env)
    time = copy.deepcopy(policy["time"])
    time["daily_quota_min"]["weekday"] = 60
    _put_ok(env, {"time": time})
    updated = _audit(env, "policy_updated")
    assert len(updated) == 1
    old, new = updated[0]
    assert old == {"time": policy["time"]}
    assert new == {"time": time}


def test_audit_web_change_uses_parent_domains_only(env: Env) -> None:
    policy = _get_policy(env)
    rule = _parent_row("my-school.example.edu.vn")
    web = copy.deepcopy(policy["web"])
    web["domains"] = [rule]
    _put_ok(env, {"web": web})
    updated = _audit(env, "policy_updated")
    assert len(updated) == 1
    old, new = updated[0]
    assert set(old) == {"web"}
    assert set(new) == {"web"}
    assert "domains" not in old["web"]
    assert "domains" not in new["web"]
    assert old["web"]["parent_domains"] == []
    assert new["web"]["parent_domains"] == [rule]
    assert _web_without_domains(new["web"]) == {
        **_web_without_domains(policy["web"]),
        "parent_domains": [rule],
    }


def test_audit_unchanged_policy_logs_empty_objects(env: Env) -> None:
    policy = _get_policy(env)
    new_policy = _put_ok(env, {"time": policy["time"], "web": policy["web"]})
    assert new_policy["version"] == 2
    updated = _audit(env, "policy_updated")
    assert updated == [({}, {})]


def test_audit_never_contains_default_rows(env: Env) -> None:
    policy = _get_policy(env)
    web = copy.deepcopy(policy["web"])
    web["domains"] = [_parent_row("my-school.example.edu.vn")]
    _put_ok(env, {"web": web})
    time = copy.deepcopy(policy["time"])
    time["grace_sec"] = 30
    _put_ok(env, {"time": time})

    raw_values = _all_audit_raw(env)
    assert raw_values
    for raw in raw_values:
        assert "sim-inappropriate-" not in raw
        for node in _walk(json.loads(raw)):
            if isinstance(node, dict):
                assert node.get("source") != "default"
                if "parent_domains" in node:
                    assert all(row["source"] == "parent" for row in node["parent_domains"])
                    assert "domains" not in node