"""Pure app/domain matching against a validated Policy (CONTRACT sections 3, 7 and 7e).

No I/O, no clock, inputs are never mutated. Hosts and rule domains are compared
after ``normalize_host`` (lowercase, one trailing dot removed); a rule domain
matches the host itself and, if ``subdomains`` is true, any of its subdomains.
Matching is always on whole DNS labels, so ``notyoutube.com`` never matches
``youtube.com``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from common.models import Action, AppRule, AppRules, Category, DomainRule, WebRules

__all__ = [
    "HARD_EXEMPT_HOSTS",
    "AppDecision",
    "DomainDecision",
    "classify_app",
    "classify_domain",
    "host_matches",
    "is_exempt",
    "normalize_host",
]

# Hosts that are always allowed (school portal, 111, emergency). Filled in later
# by the commander; policy.always_allow can only ADD to this list. Read at call
# time so tests can substitute it.
HARD_EXEMPT_HOSTS: tuple[str, ...] = ("tongdai111.vn", "moet.gov.vn")


def normalize_host(host: str) -> str:
    """Lowercase ``host`` and strip one trailing dot. Raises ``ValueError`` if empty."""
    if not isinstance(host, str):
        raise TypeError("host must be a str")
    value = host.lower().removesuffix(".")
    if not value:
        raise ValueError("host must not be empty")
    return value


def host_matches(host: str, rule_domain: str, subdomains: bool = True) -> bool:
    """True if ``host`` equals ``rule_domain`` or (when ``subdomains``) is a subdomain of it."""
    h = normalize_host(host)
    r = normalize_host(rule_domain)
    if h == r:
        return True
    return subdomains and h.endswith("." + r)


def _best_exempt_entry(host: str, always_allow: Sequence[str]) -> str | None:
    if isinstance(always_allow, str):
        raise TypeError("always_allow must be a sequence of hostnames, not a str")
    best: str | None = None
    for entry in (*HARD_EXEMPT_HOSTS, *always_allow):
        if host_matches(host, entry, True):
            normalized = normalize_host(entry)
            if best is None or len(normalized) > len(best):
                best = normalized
    return best


def is_exempt(host: str, always_allow: Sequence[str]) -> bool:
    """True if ``host`` matches HARD_EXEMPT_HOSTS or ``always_allow`` (host + subdomains)."""
    return _best_exempt_entry(normalize_host(host), always_allow) is not None


@dataclass(frozen=True)
class DomainDecision:
    action: Action
    category: Category
    source: Literal["exempt", "rule", "category_default"]
    matched: str | None


def classify_domain(policy_web: WebRules, always_allow: Sequence[str], host: str) -> DomainDecision:
    """Decide allow/block for ``host``.

    Order: (a) exempt -> allow; (b) most specific matching DomainRule (longest
    rule domain; tie -> source "parent" over "default"; remaining tie -> first in
    policy order); (c) ``category_actions["uncategorized"]``.
    """
    normalized = normalize_host(host)

    exempt_entry = _best_exempt_entry(normalized, always_allow)
    if exempt_entry is not None:
        return DomainDecision(Action.ALLOW, Category.UNCATEGORIZED, "exempt", exempt_entry)

    best: DomainRule | None = None
    best_key: tuple[int, int] = (-1, -1)
    for rule in policy_web.domains:
        if not host_matches(normalized, rule.domain, rule.subdomains):
            continue
        key = (len(rule.domain), 1 if rule.source == "parent" else 0)
        if key > best_key:
            best, best_key = rule, key
    if best is not None:
        return DomainDecision(best.action, best.category, "rule", best.domain)

    return DomainDecision(
        policy_web.category_actions[Category.UNCATEGORIZED],
        Category.UNCATEGORIZED,
        "category_default",
        None,
    )


@dataclass(frozen=True)
class AppDecision:
    action: Action
    matched_rule_id: str | None
    matched_by: Literal["sha256", "name", "mode_default"]


def _find_app_rule(
    apps: AppRules, exe_name: str, sha256: str | None
) -> tuple[AppRule, Literal["sha256", "name"]] | None:
    if sha256 is not None:
        wanted = sha256.lower()
        for rule in apps.rules:
            if rule.sha256 is not None and rule.sha256 == wanted:
                return rule, "sha256"
    name = exe_name.lower()
    wanted_hash = sha256.lower() if sha256 is not None else None
    for rule in apps.rules:
        if rule.name.lower() != name:
            continue
        # CONTRACT 7e: an allow rule pinned to a hash does not vouch for a file
        # that reuses its name but has a known, different hash. Block rules
        # always match by name; an unknown observed hash allows the name match.
        if (
            rule.action is Action.ALLOW
            and rule.sha256 is not None
            and wanted_hash is not None
            and rule.sha256 != wanted_hash
        ):
            continue
        return rule, "name"
    return None


def classify_app(apps: AppRules, exe_name: str, sha256: str | None) -> AppDecision:
    """Decide allow/block for an executable.

    Match order: sha256 (any rule with that hash, whatever the exe name), then
    case-insensitive name. A name match is skipped for a rule whose action is
    allow when the rule has a sha256 and the supplied sha256 is known and
    different (CONTRACT 7e); block rules always match by name, and later name
    matches are still tried. blocklist: matched rule's action, no match -> allow.
    allowlist: matched rule with action allow -> allow, anything else -> block.
    """
    found = _find_app_rule(apps, exe_name, sha256)
    if found is None:
        default = Action.ALLOW if apps.mode == "blocklist" else Action.BLOCK
        return AppDecision(default, None, "mode_default")
    rule, matched_by = found
    if apps.mode == "blocklist":
        return AppDecision(rule.action, rule.rule_id, matched_by)
    action = Action.ALLOW if rule.action is Action.ALLOW else Action.BLOCK
    return AppDecision(action, rule.rule_id, matched_by)