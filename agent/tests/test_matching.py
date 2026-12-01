"""Offline tests for agent.core.matching (pure functions, real Pydantic models)."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from agent.core import matching
from agent.core.matching import (
    AppDecision,
    DomainDecision,
    classify_app,
    classify_domain,
    host_matches,
    is_exempt,
    normalize_host,
)
from common.models import Action, AppRules, Category, WebRules

SHA_A = "a" * 64
SHA_B = "b" * 64


# --------------------------------------------------------------------------- #
# Builders (real wire models, validated exactly as the agent receives them)
# --------------------------------------------------------------------------- #


def dom(
    domain: str,
    action: str = "block",
    source: str = "parent",
    subdomains: bool = True,
    category: str = "uncategorized",
) -> dict[str, Any]:
    return {
        "domain": domain,
        "category": category,
        "action": action,
        "subdomains": subdomains,
        "source": source,
    }


def make_web(*domains: dict[str, Any], uncategorized: str = "allow") -> WebRules:
    return WebRules.model_validate(
        {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": uncategorized,
            },
            "domains": list(domains),
            "safesearch": True,
            "doh_block": ["dns.google"],
        }
    )


def rule(
    rule_id: str,
    name: str,
    action: str = "block",
    sha256: str | None = None,
    source: str = "parent",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "name": name,
        "sha256": sha256,
        "category": "games",
        "action": action,
        "source": source,
    }


def make_apps(mode: str, *rules: dict[str, Any]) -> AppRules:
    return AppRules.model_validate({"mode": mode, "rules": list(rules)})


# --------------------------------------------------------------------------- #
# normalize_host
# --------------------------------------------------------------------------- #


def test_normalize_host_lowercases_and_strips_trailing_dot() -> None:
    assert normalize_host("YouTube.COM") == "youtube.com"
    assert normalize_host("www.youtube.com.") == "www.youtube.com"
    assert normalize_host("Www.YouTube.Com.") == "www.youtube.com"
    assert normalize_host("youtube.com") == "youtube.com"


@pytest.mark.parametrize("bad", ["", "."])
def test_normalize_host_empty_raises(bad: str) -> None:
    with pytest.raises(ValueError):
        normalize_host(bad)


def test_normalize_host_rejects_non_str() -> None:
    with pytest.raises(TypeError):
        normalize_host(None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# host_matches
# --------------------------------------------------------------------------- #


def test_host_matches_exact_and_subdomains() -> None:
    assert host_matches("youtube.com", "youtube.com") is True
    assert host_matches("www.youtube.com", "youtube.com") is True
    assert host_matches("a.b.youtube.com", "youtube.com") is True


def test_host_matches_subdomains_false_is_exact_only() -> None:
    assert host_matches("youtube.com", "youtube.com", subdomains=False) is True
    assert host_matches("www.youtube.com", "youtube.com", subdomains=False) is False


def test_host_matches_default_includes_subdomains() -> None:
    assert host_matches("m.example.com", "example.com") is True


@pytest.mark.parametrize(
    "host",
    [
        "notyoutube.com",
        "youtube.com.evil.com",
        "evil-youtube.com",
        "youtube.co",
        "com",
        "xyoutube.com",
        "youtube.comx",
    ],
)
def test_host_matches_lookalikes_do_not_match(host: str) -> None:
    assert host_matches(host, "youtube.com") is False
    assert host_matches(host, "youtube.com", subdomains=False) is False


def test_host_matches_is_case_and_trailing_dot_insensitive() -> None:
    assert host_matches("WWW.YouTube.COM.", "youtube.com") is True
    assert host_matches("www.youtube.com", "YouTube.com.") is True
    assert host_matches("YOUTUBE.COM", "youtube.com", subdomains=False) is True


def test_host_matches_parent_domain_does_not_match_child_rule() -> None:
    assert host_matches("example.com", "mail.example.com") is False


def test_host_matches_empty_inputs_raise() -> None:
    with pytest.raises(ValueError):
        host_matches("", "example.com")
    with pytest.raises(ValueError):
        host_matches("example.com", "")


# --------------------------------------------------------------------------- #
# is_exempt
# --------------------------------------------------------------------------- #


def test_is_exempt_always_allow_matches_host_and_subdomains() -> None:
    allow = ["school.example.edu.vn"]
    assert is_exempt("school.example.edu.vn", allow) is True
    assert is_exempt("portal.school.example.edu.vn", allow) is True
    assert is_exempt("SCHOOL.example.edu.vn.", allow) is True
    assert is_exempt("example.edu.vn", allow) is False
    assert is_exempt("notschool.example.edu.vn", allow) is False


def test_is_exempt_empty_always_allow_keeps_hard_exempts() -> None:
    assert matching.HARD_EXEMPT_HOSTS == ("tongdai111.vn", "moet.gov.vn")
    assert is_exempt("tongdai111.vn", []) is True
    assert is_exempt("moet.gov.vn", ()) is True
    assert is_exempt("example.com", []) is False
    assert is_exempt("example.com", ()) is False


def test_is_exempt_includes_hard_exempt_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(matching, "HARD_EXEMPT_HOSTS", ("emergency.example",))
    assert is_exempt("emergency.example", []) is True
    assert is_exempt("www.emergency.example", []) is True
    assert is_exempt("emergency.example.evil.com", []) is False
    assert is_exempt("other.example", ["other.example"]) is True  # always_allow adds, never replaces


def test_is_exempt_rejects_bare_string_always_allow() -> None:
    with pytest.raises(TypeError):
        is_exempt("example.com", "example.com")  # type: ignore[arg-type]


def test_is_exempt_empty_host_raises() -> None:
    with pytest.raises(ValueError):
        is_exempt("", ["example.com"])


# --------------------------------------------------------------------------- #
# classify_domain
# --------------------------------------------------------------------------- #


def test_always_allow_overrides_a_block_rule() -> None:
    web = make_web(dom("school.example.edu.vn", "block"))
    decision = classify_domain(web, ["school.example.edu.vn"], "portal.school.example.edu.vn")
    assert decision.action is Action.ALLOW
    assert decision.source == "exempt"
    assert decision.matched == "school.example.edu.vn"


def test_hard_exempt_overrides_a_block_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(matching, "HARD_EXEMPT_HOSTS", ("emergency.example",))
    web = make_web(dom("emergency.example", "block"))
    decision = classify_domain(web, [], "emergency.example")
    assert (decision.action, decision.source) == (Action.ALLOW, "exempt")


def test_exempt_reports_longest_matching_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(matching, "HARD_EXEMPT_HOSTS", ("example.edu.vn",))
    decision = classify_domain(make_web(), ["school.example.edu.vn"], "a.school.example.edu.vn")
    assert decision.matched == "school.example.edu.vn"


def test_rule_action_is_applied_with_rule_category() -> None:
    web = make_web(dom("youtube.com", "block", category="entertainment"))
    decision = classify_domain(web, [], "www.youtube.com")
    assert decision == DomainDecision(Action.BLOCK, Category.ENTERTAINMENT, "rule", "youtube.com")


def test_allow_rule_beats_blocking_category_default() -> None:
    web = make_web(dom("khanacademy.org", "allow", source="default", category="education"))
    decision = classify_domain(web, [], "khanacademy.org")
    assert decision == DomainDecision(Action.ALLOW, Category.EDUCATION, "rule", "khanacademy.org")


def test_subdomains_false_rule_matches_only_exact_host() -> None:
    web = make_web(dom("example.com", "block", subdomains=False), uncategorized="allow")
    assert classify_domain(web, [], "example.com").source == "rule"
    assert classify_domain(web, [], "example.com").action is Action.BLOCK
    sub = classify_domain(web, [], "www.example.com")
    assert (sub.action, sub.source, sub.matched) == (Action.ALLOW, "category_default", None)


def test_lookalike_host_does_not_inherit_the_rule() -> None:
    web = make_web(dom("youtube.com", "block"), uncategorized="allow")
    for host in ("notyoutube.com", "youtube.com.evil.com", "xyoutube.com"):
        decision = classify_domain(web, [], host)
        assert (decision.action, decision.source) == (Action.ALLOW, "category_default"), host


def test_most_specific_rule_wins_over_shorter_rule() -> None:
    web = make_web(
        dom("example.com", "block"),
        dom("mail.example.com", "allow"),
    )
    assert classify_domain(web, [], "www.example.com").action is Action.BLOCK
    assert classify_domain(web, [], "mail.example.com").action is Action.ALLOW
    assert classify_domain(web, [], "imap.mail.example.com").action is Action.ALLOW
    assert classify_domain(web, [], "imap.mail.example.com").matched == "mail.example.com"


def test_most_specific_rule_wins_regardless_of_policy_order() -> None:
    web = make_web(
        dom("mail.example.com", "allow"),
        dom("example.com", "block"),
    )
    assert classify_domain(web, [], "mail.example.com").action is Action.ALLOW
    assert classify_domain(web, [], "example.com").action is Action.BLOCK


def test_longer_default_rule_beats_shorter_parent_rule() -> None:
    web = make_web(
        dom("example.com", "block", source="parent"),
        dom("cdn.example.com", "allow", source="default"),
    )
    decision = classify_domain(web, [], "cdn.example.com")
    assert (decision.action, decision.matched) == (Action.ALLOW, "cdn.example.com")


def test_longer_rule_that_does_not_match_is_ignored() -> None:
    web = make_web(
        dom("example.com", "block"),
        dom("mail.example.com", "allow", subdomains=False),
    )
    assert classify_domain(web, [], "x.mail.example.com").action is Action.BLOCK
    assert classify_domain(web, [], "mail.example.com").action is Action.ALLOW


@pytest.mark.parametrize("order", ["parent_first", "default_first"])
def test_parent_beats_default_on_equal_specificity(order: str) -> None:
    parent = dom("example.com", "block", source="parent")
    default = dom("example.com", "allow", source="default")
    web = make_web(parent, default) if order == "parent_first" else make_web(default, parent)
    decision = classify_domain(web, [], "www.example.com")
    assert decision.action is Action.BLOCK
    assert decision.matched == "example.com"


def test_parent_allow_beats_default_block_on_equal_specificity() -> None:
    web = make_web(
        dom("example.com", "block", source="default"),
        dom("example.com", "allow", source="parent"),
    )
    assert classify_domain(web, [], "example.com").action is Action.ALLOW


def test_identical_specificity_and_source_uses_first_rule() -> None:
    web = make_web(dom("example.com", "allow"), dom("example.com", "block"))
    assert classify_domain(web, [], "example.com").action is Action.ALLOW


def test_unmatched_host_uses_uncategorized_action_allow() -> None:
    decision = classify_domain(make_web(uncategorized="allow"), [], "random.org")
    assert decision == DomainDecision(Action.ALLOW, Category.UNCATEGORIZED, "category_default", None)


def test_unmatched_host_uses_uncategorized_action_block() -> None:
    decision = classify_domain(make_web(uncategorized="block"), [], "random.org")
    assert decision == DomainDecision(Action.BLOCK, Category.UNCATEGORIZED, "category_default", None)


def test_classify_domain_normalizes_uppercase_and_trailing_dot() -> None:
    web = make_web(dom("youtube.com", "block"))
    for host in ("WWW.YOUTUBE.COM", "www.youtube.com.", "Www.YouTube.Com."):
        decision = classify_domain(web, [], host)
        assert (decision.action, decision.source) == (Action.BLOCK, "rule"), host


def test_classify_domain_empty_host_raises() -> None:
    with pytest.raises(ValueError):
        classify_domain(make_web(), [], "")


def test_classify_domain_does_not_mutate_inputs() -> None:
    web = make_web(dom("example.com", "block"), dom("a.example.com", "allow"))
    before = web.model_dump()
    always_allow = ["school.example.edu.vn"]
    classify_domain(web, always_allow, "x.a.example.com")
    classify_domain(web, always_allow, "x.school.example.edu.vn")
    assert web.model_dump() == before
    assert always_allow == ["school.example.edu.vn"]


def test_decisions_are_frozen() -> None:
    decision = classify_domain(make_web(), [], "random.org")
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.action = Action.BLOCK  # type: ignore[misc]
    app_decision = classify_app(make_apps("blocklist"), "a.exe", None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        app_decision.action = Action.BLOCK  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# classify_app
# --------------------------------------------------------------------------- #


def test_blocklist_no_match_allows() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block"))
    assert classify_app(apps, "chrome.exe", None) == AppDecision(Action.ALLOW, None, "mode_default")


def test_blocklist_empty_rules_allows_everything() -> None:
    assert classify_app(make_apps("blocklist"), "anything.exe", SHA_A) == AppDecision(
        Action.ALLOW, None, "mode_default"
    )


def test_blocklist_name_match_blocks() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block"))
    assert classify_app(apps, "game.exe", None) == AppDecision(Action.BLOCK, "a1", "name")


def test_blocklist_allow_rule_allows() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "allow"))
    assert classify_app(apps, "game.exe", None) == AppDecision(Action.ALLOW, "a1", "name")


def test_name_match_is_case_insensitive() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block"))
    assert classify_app(apps, "GAME.EXE", None).matched_rule_id == "a1"
    assert classify_app(apps, "Game.Exe", None).action is Action.BLOCK


def test_renamed_exe_is_still_matched_by_sha256() -> None:
    # game.exe copied/renamed to notepad.exe keeps its hash.
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    decision = classify_app(apps, "notepad.exe", SHA_A)
    assert decision == AppDecision(Action.BLOCK, "a1", "sha256")


def test_sha256_none_cannot_catch_the_renamed_exe() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "notepad.exe", None) == AppDecision(Action.ALLOW, None, "mode_default")


def test_different_sha256_and_different_name_does_not_match() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "notepad.exe", SHA_B) == AppDecision(Action.ALLOW, None, "mode_default")


def test_sha256_comparison_ignores_case_of_the_supplied_hash() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "notepad.exe", SHA_A.upper()).matched_by == "sha256"


def test_sha256_is_checked_before_name() -> None:
    apps = make_apps(
        "blocklist",
        rule("by_name", "game.exe", "allow"),
        rule("by_hash", "other.exe", "block", sha256=SHA_A),
    )
    decision = classify_app(apps, "game.exe", SHA_A)
    assert decision == AppDecision(Action.BLOCK, "by_hash", "sha256")


def test_name_match_applies_when_hash_is_unknown_or_unlisted() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "game.exe", None) == AppDecision(Action.BLOCK, "a1", "name")
    assert classify_app(apps, "game.exe", SHA_B) == AppDecision(Action.BLOCK, "a1", "name")


def test_rule_without_sha256_is_never_a_hash_match() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=None))
    assert classify_app(apps, "other.exe", SHA_A) == AppDecision(Action.ALLOW, None, "mode_default")


def test_first_rule_wins_among_equal_hash_matches() -> None:
    apps = make_apps(
        "blocklist",
        rule("first", "a.exe", "allow", sha256=SHA_A),
        rule("second", "b.exe", "block", sha256=SHA_A),
    )
    assert classify_app(apps, "c.exe", SHA_A).matched_rule_id == "first"


def test_allowlist_allow_rule_allows() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow"))
    assert classify_app(apps, "word.exe", None) == AppDecision(Action.ALLOW, "a1", "name")


def test_allowlist_no_match_blocks_by_mode_default() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow"))
    assert classify_app(apps, "game.exe", None) == AppDecision(Action.BLOCK, None, "mode_default")


def test_allowlist_empty_rules_blocks_everything() -> None:
    assert classify_app(make_apps("allowlist"), "word.exe", SHA_A) == AppDecision(
        Action.BLOCK, None, "mode_default"
    )


def test_allowlist_matched_block_rule_blocks_and_reports_the_rule() -> None:
    apps = make_apps("allowlist", rule("a1", "game.exe", "block"))
    assert classify_app(apps, "game.exe", None) == AppDecision(Action.BLOCK, "a1", "name")


def test_allowlist_renamed_exe_allowed_by_sha256() -> None:
    apps = make_apps("allowlist", rule("a1", "good.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "renamed.exe", SHA_A) == AppDecision(Action.ALLOW, "a1", "sha256")
    assert classify_app(apps, "renamed.exe", None) == AppDecision(Action.BLOCK, None, "mode_default")


def test_allowlist_sha256_block_rule_beats_name_allow_rule() -> None:
    apps = make_apps(
        "allowlist",
        rule("allow_name", "game.exe", "allow"),
        rule("block_hash", "other.exe", "block", sha256=SHA_A),
    )
    assert classify_app(apps, "game.exe", SHA_A) == AppDecision(Action.BLOCK, "block_hash", "sha256")


def test_classify_app_does_not_mutate_inputs() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    before = apps.model_dump()
    classify_app(apps, "notepad.exe", SHA_A)
    classify_app(apps, "GAME.EXE", None)
    assert apps.model_dump() == before


# --------------------------------------------------------------------------- #
# classify_app: CONTRACT 7e (pinned allow rules vs. impostors reusing the name)
# --------------------------------------------------------------------------- #


def test_allowlist_pinned_allow_rule_same_name_different_hash_blocks() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "word.exe", SHA_B) == AppDecision(Action.BLOCK, None, "mode_default")


def test_allowlist_pinned_allow_rule_supplied_hash_case_is_ignored() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "WORD.EXE", SHA_A.upper()) == AppDecision(Action.ALLOW, "a1", "sha256")
    assert classify_app(apps, "word.exe", SHA_B.upper()) == AppDecision(Action.BLOCK, None, "mode_default")


def test_allowlist_pinned_allow_rule_unknown_hash_allows_by_name() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "word.exe", None) == AppDecision(Action.ALLOW, "a1", "name")


def test_allowlist_unpinned_allow_rule_ignores_supplied_hash() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=None))
    assert classify_app(apps, "word.exe", SHA_B) == AppDecision(Action.ALLOW, "a1", "name")


def test_allowlist_pinned_allow_rule_same_hash_other_file_name_allows_by_sha256() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "renamed.exe", SHA_A) == AppDecision(Action.ALLOW, "a1", "sha256")


def test_blocklist_pinned_block_rule_same_name_different_hash_still_blocks() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "game.exe", SHA_B) == AppDecision(Action.BLOCK, "a1", "name")


def test_allowlist_pinned_block_rule_same_name_different_hash_still_blocks_by_rule() -> None:
    apps = make_apps("allowlist", rule("a1", "game.exe", "block", sha256=SHA_A))
    assert classify_app(apps, "game.exe", SHA_B) == AppDecision(Action.BLOCK, "a1", "name")


def test_blocklist_pinned_allow_rule_different_hash_is_skipped_default_allow() -> None:
    apps = make_apps("blocklist", rule("a1", "game.exe", "allow", sha256=SHA_A))
    assert classify_app(apps, "game.exe", SHA_B) == AppDecision(Action.ALLOW, None, "mode_default")


def test_skipped_allow_rule_falls_through_to_later_name_match() -> None:
    apps = make_apps(
        "blocklist",
        rule("pinned_allow", "game.exe", "allow", sha256=SHA_A),
        rule("block_any", "game.exe", "block"),
    )
    assert classify_app(apps, "game.exe", SHA_B) == AppDecision(Action.BLOCK, "block_any", "name")
    # The impostor skip does not apply to the genuine file.
    assert classify_app(apps, "game.exe", SHA_A) == AppDecision(Action.ALLOW, "pinned_allow", "sha256")


def test_allowlist_skipped_pinned_rule_then_later_allow_rule_matches() -> None:
    apps = make_apps(
        "allowlist",
        rule("pinned", "word.exe", "allow", sha256=SHA_A),
        rule("generic", "word.exe", "allow", sha256=None),
    )
    assert classify_app(apps, "word.exe", SHA_B) == AppDecision(Action.ALLOW, "generic", "name")


def test_impostor_rule_skipping_does_not_mutate_inputs() -> None:
    apps = make_apps("allowlist", rule("a1", "word.exe", "allow", sha256=SHA_A))
    before = apps.model_dump()
    classify_app(apps, "word.exe", SHA_B)
    assert apps.model_dump() == before