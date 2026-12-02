"""agent/core/dns_filter.py

Pure, deterministic DNS domain classification, SafeSearch/DoH handling,
policy evaluation, and per-domain event throttling.
Contains zero network/socket I/O and zero OS-specific imports.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

from agent.core.domains import is_ip_literal, is_noise_host, registrable_domain, safesearch_target
from agent.core.matching import HARD_EXEMPT_HOSTS
from common.models import Action, Category, DomainRule, EventType, Policy

__all__ = [
    "DNS_BLOCK_EVENT_THROTTLE_MS",
    "ALWAYS_BLOCKED_DOH_HOSTS",
    "DnsAction",
    "DnsDecision",
    "DnsFilter",
    "DnsEventThrottler",
    "normalize_domain",
    "matches_domain",
    "extract_host_from_url",
    "evaluate_dns_query",
]

DNS_BLOCK_EVENT_THROTTLE_MS = 60_000
ALWAYS_BLOCKED_DOH_HOSTS: tuple[str, ...] = ("use-application-dns.net",)

DnsAction = Literal["allow", "block", "nxdomain", "safesearch"]


@dataclass(frozen=True)
class DnsDecision:
    allowed: bool
    action: DnsAction
    reason: str
    category: str | None
    matched_rule: str | None
    emit_event: bool
    event_type: str | None
    event_subject: str | None
    safesearch_cname: str | None = None
    rule_source: str | None = None


def normalize_domain(domain: str) -> str:
    """Normalize a domain/hostname to lowercase ASCII without leading/trailing dots.

    Handles Unicode domains deterministically via IDNA (punycode) encoding with
    a safe lowercase fallback if a label is non-IDNA-compliant (e.g. `_` service labels).
    """
    cleaned = domain.strip().strip(".")
    if not cleaned:
        return ""

    labels: list[str] = []
    for raw_label in cleaned.split("."):
        part = raw_label.strip()
        if not part:
            continue
        try:
            ascii_label = part.encode("idna").decode("ascii").lower()
        except UnicodeError:
            ascii_label = part.lower()
        labels.append(ascii_label)

    return ".".join(labels)


def matches_domain(domain: str, pattern: str) -> bool:
    """Return True if normalized `domain` matches `pattern` (exact or subdomain).

    - `sub.example.com` matches `example.com` and `*.example.com`.
    - `example.com` matches `example.com` and `*.example.com`.
    - `notexample.com` does NOT match `example.com` or `*.example.com`.
    """
    norm_domain = normalize_domain(domain)
    raw_pattern = pattern.strip()
    if not norm_domain or not raw_pattern:
        return False

    if raw_pattern.startswith("*."):
        base = normalize_domain(raw_pattern[2:])
    else:
        base = normalize_domain(raw_pattern)

    if not base:
        return False

    return norm_domain == base or norm_domain.endswith("." + base)


def extract_host_from_url(server_url: str | None) -> str | None:
    """Extract and normalize the hostname from a configured server URL, if valid."""
    if not server_url:
        return None
    raw = server_url.strip()
    if not raw:
        return None
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = parsed.hostname
    if not host:
        return None
    norm = normalize_domain(host)
    if not norm or is_ip_literal(norm):
        return None
    return norm


def _event_subject_for(norm_domain: str) -> str | None:
    """Return the eTLD+1 event subject per CONTRACT §2, or None for noise/IP hosts."""
    if not norm_domain or is_ip_literal(norm_domain) or is_noise_host(norm_domain):
        return None
    return registrable_domain(norm_domain)


def _iter_ancestors(norm_domain: str) -> tuple[str, ...]:
    """Yield `norm_domain` followed by each parent suffix from most to least specific."""
    if not norm_domain:
        return ()
    parts = norm_domain.split(".")
    return tuple(".".join(parts[i:]) for i in range(len(parts)))


class DnsFilter:
    """Pure policy evaluator for DNS queries with indexed domain rule lookup."""

    def __init__(
        self,
        policy: Policy | None,
        *,
        server_host: str | None = None,
        extra_exempt_hosts: Iterable[str] = (),
        domain_categories: Mapping[str, str | Category] | None = None,
    ) -> None:
        self._policy = policy

        exempt_set: set[str] = {normalize_domain(h) for h in HARD_EXEMPT_HOSTS if h}
        if server_host:
            norm_srv = normalize_domain(server_host)
            if norm_srv:
                exempt_set.add(norm_srv)
        for h in extra_exempt_hosts:
            norm_h = normalize_domain(h)
            if norm_h:
                exempt_set.add(norm_h)
        if policy is not None:
            for h in policy.always_allow:
                norm_h = normalize_domain(h)
                if norm_h:
                    exempt_set.add(norm_h)
        exempt_set.discard("")
        self._exempt_hosts: frozenset[str] = frozenset(exempt_set)

        # Indexed domain rule tables for O(label depth) lookup (200+ rules per policy).
        self._exact_rules: dict[str, DomainRule] = {}
        self._suffix_rules: dict[str, DomainRule] = {}
        self._doh_hosts: frozenset[str] = frozenset(
            normalize_domain(h) for h in ALWAYS_BLOCKED_DOH_HOSTS if h
        )
        self._category_map: dict[str, Category] = {}

        if domain_categories:
            for dom, cat in domain_categories.items():
                norm_dom = normalize_domain(dom)
                if norm_dom:
                    self._category_map[norm_dom] = (
                        cat if isinstance(cat, Category) else Category(str(cat))
                    )

        if policy is not None:
            for rule in policy.web.domains:
                norm_dom = normalize_domain(rule.domain)
                if not norm_dom:
                    continue
                if rule.subdomains:
                    # Preserve first-seen precedence if duplicate domains ever exist
                    self._suffix_rules.setdefault(norm_dom, rule)
                else:
                    self._exact_rules.setdefault(norm_dom, rule)

            doh_set = set(self._doh_hosts)
            for h in policy.web.doh_block:
                norm_h = normalize_domain(h)
                if norm_h:
                    doh_set.add(norm_h)
            self._doh_hosts = frozenset(doh_set)

    @property
    def policy(self) -> Policy | None:
        return self._policy

    def _match_exempt(self, norm_domain: str) -> str | None:
        for candidate in _iter_ancestors(norm_domain):
            if candidate in self._exempt_hosts:
                return candidate
        return None

    def _match_doh(self, norm_domain: str) -> str | None:
        for candidate in _iter_ancestors(norm_domain):
            if candidate in self._doh_hosts:
                return candidate
        return None

    def _match_domain_rule(self, norm_domain: str) -> DomainRule | None:
        exact = self._exact_rules.get(norm_domain)
        if exact is not None:
            return exact
        for candidate in _iter_ancestors(norm_domain):
            rule = self._suffix_rules.get(candidate)
            if rule is not None:
                return rule
        return None

    def _match_category_hook(self, norm_domain: str) -> tuple[str, Category] | None:
        if not self._category_map:
            return None
        for candidate in _iter_ancestors(norm_domain):
            cat = self._category_map.get(candidate)
            if cat is not None:
                return candidate, cat
        return None

    def _rule_is_active(self, rule: DomainRule, now_ms: int | None) -> bool:
        """Check optional time-bounded attributes if attached to a rule object."""
        if now_ms is None:
            return True
        starts_at = getattr(rule, "starts_at", None)
        if isinstance(starts_at, int) and now_ms < starts_at:
            return False
        expires_at = getattr(rule, "expires_at", None)
        if isinstance(expires_at, int) and now_ms >= expires_at:
            return False
        return True

    def evaluate(
        self,
        qname: str,
        qtype: int = 1,
        *,
        is_locked: bool = False,
        now_ms: int | None = None,
    ) -> DnsDecision:
        """Evaluate a DNS query against exemptions, policy rules, SafeSearch, DoH, and lock state."""
        del qtype  # Policy classification is domain-based; wire builders handle qtype specifics.
        norm = normalize_domain(qname)
        subject = _event_subject_for(norm)

        if not norm:
            return DnsDecision(
                allowed=True,
                action="allow",
                reason="empty_qname",
                category=None,
                matched_rule=None,
                emit_event=False,
                event_type=None,
                event_subject=None,
            )

        # 1. Always-allow / hard-exempt list (never blocked even when locked)
        exempt_match = self._match_exempt(norm)
        if exempt_match is not None:
            return DnsDecision(
                allowed=True,
                action="allow",
                reason="always_allow",
                category=None,
                matched_rule=exempt_match,
                emit_event=False,
                event_type=None,
                event_subject=subject,
                rule_source="exempt",
            )

        # Lock state enforcement (AGENT_SPEC §4.4):
        # While LOCKED, answer NXDOMAIN for everything except exempt hosts.
        if is_locked:
            return DnsDecision(
                allowed=False,
                action="nxdomain",
                reason="device_locked",
                category=None,
                matched_rule=None,
                emit_event=False,
                event_type=None,
                event_subject=subject,
            )

        policy = self._policy
        if policy is None:
            return DnsDecision(
                allowed=True,
                action="allow",
                reason="no_policy",
                category=None,
                matched_rule=None,
                emit_event=False,
                event_type=None,
                event_subject=subject,
            )

        # DoH canary & configured DoH provider blocks -> NXDOMAIN
        doh_match = self._match_doh(norm)
        if doh_match is not None:
            return DnsDecision(
                allowed=False,
                action="nxdomain",
                reason="doh_block",
                category=None,
                matched_rule=doh_match,
                emit_event=subject is not None,
                event_type=EventType.BLOCKED_DOMAIN.value if subject is not None else None,
                event_subject=subject,
                rule_source="default",
            )

        # 2. Explicit domain rules (compiled parent + default table in policy.web.domains)
        rule = self._match_domain_rule(norm)
        if rule is not None and self._rule_is_active(rule, now_ms):
            cat_value = rule.category.value
            source_value = str(rule.source)
            if rule.action is Action.BLOCK:
                return DnsDecision(
                    allowed=False,
                    action="block",
                    reason=f"domain_rule:{cat_value}",
                    category=cat_value,
                    matched_rule=rule.domain,
                    emit_event=subject is not None,
                    event_type=EventType.BLOCKED_DOMAIN.value if subject is not None else None,
                    event_subject=subject,
                    rule_source=source_value,
                )
            return self._allow_decision(
                norm=norm,
                subject=subject,
                reason=f"domain_rule:{cat_value}",
                category=cat_value,
                matched_rule=rule.domain,
                rule_source=source_value,
            )

        # 3. Optional external/built-in domain-to-category hook -> category_actions
        cat_hook = self._match_category_hook(norm)
        if cat_hook is not None:
            matched_cat_domain, category = cat_hook
            cat_action = policy.web.category_actions.get(category, Action.ALLOW)
            cat_value = category.value
            if cat_action is Action.BLOCK:
                return DnsDecision(
                    allowed=False,
                    action="block",
                    reason=f"category:{cat_value}",
                    category=cat_value,
                    matched_rule=matched_cat_domain,
                    emit_event=subject is not None,
                    event_type=EventType.BLOCKED_DOMAIN.value if subject is not None else None,
                    event_subject=subject,
                    rule_source="default",
                )
            return self._allow_decision(
                norm=norm,
                subject=subject,
                reason=f"category:{cat_value}",
                category=cat_value,
                matched_rule=matched_cat_domain,
                rule_source="default",
            )

        # 5. Default action when unmatched -> category_actions["uncategorized"]
        uncat = Category.UNCATEGORIZED
        uncat_action = policy.web.category_actions.get(uncat, Action.ALLOW)
        if uncat_action is Action.BLOCK:
            return DnsDecision(
                allowed=False,
                action="block",
                reason="category:uncategorized",
                category=uncat.value,
                matched_rule=None,
                emit_event=subject is not None,
                event_type=EventType.BLOCKED_DOMAIN.value if subject is not None else None,
                event_subject=subject,
                rule_source="default",
            )

        return self._allow_decision(
            norm=norm,
            subject=subject,
            reason="category:uncategorized",
            category=uncat.value,
            matched_rule=None,
            rule_source="default",
        )

    def _allow_decision(
        self,
        *,
        norm: str,
        subject: str | None,
        reason: str,
        category: str,
        matched_rule: str | None,
        rule_source: str,
    ) -> DnsDecision:
        policy = self._policy
        cname = safesearch_target(norm) if (policy is not None and policy.web.safesearch) else None
        if cname is not None:
            return DnsDecision(
                allowed=True,
                action="safesearch",
                reason=reason,
                category=category,
                matched_rule=matched_rule,
                emit_event=subject is not None,
                event_type=EventType.DOMAIN_QUERY.value if subject is not None else None,
                event_subject=subject,
                safesearch_cname=cname,
                rule_source=rule_source,
            )
        return DnsDecision(
            allowed=True,
            action="allow",
            reason=reason,
            category=category,
            matched_rule=matched_rule,
            emit_event=subject is not None,
            event_type=EventType.DOMAIN_QUERY.value if subject is not None else None,
            event_subject=subject,
            rule_source=rule_source,
        )


def evaluate_dns_query(
    qname: str,
    qtype: int,
    policy: Policy | None,
    *,
    is_locked: bool = False,
    now_ms: int | None = None,
    server_host: str | None = None,
    extra_exempt_hosts: Sequence[str] = (),
    domain_categories: Mapping[str, str | Category] | None = None,
) -> DnsDecision:
    """Stateless convenience wrapper around `DnsFilter.evaluate`."""
    flt = DnsFilter(
        policy,
        server_host=server_host,
        extra_exempt_hosts=extra_exempt_hosts,
        domain_categories=domain_categories,
    )
    return flt.evaluate(qname, qtype, is_locked=is_locked, now_ms=now_ms)


class DnsEventThrottler:
    """Per-(event_type, subject) event throttler enforcing the 60 s emission cap."""

    def __init__(self, window_ms: int = DNS_BLOCK_EVENT_THROTTLE_MS) -> None:
        if window_ms <= 0:
            raise ValueError("window_ms must be positive")
        self._window_ms = window_ms
        self._last_emitted: dict[tuple[str, str], int] = {}

    @property
    def window_ms(self) -> int:
        return self._window_ms

    def should_emit(
        self,
        subject: str | None,
        now_ms: int,
        *,
        event_type: str = EventType.BLOCKED_DOMAIN.value,
    ) -> bool:
        """Return True and record timestamp if `subject` has not emitted within `window_ms`."""
        if not subject:
            return False
        norm_subject = normalize_domain(subject)
        if not norm_subject:
            return False

        key = (event_type, norm_subject)
        last = self._last_emitted.get(key)
        if last is not None and (now_ms - last) < self._window_ms:
            return False

        self._last_emitted[key] = now_ms
        return True

    def prune(self, now_ms: int) -> int:
        """Remove expired throttle entries older than `window_ms`."""
        expired = [
            key
            for key, ts in self._last_emitted.items()
            if (now_ms - ts) >= self._window_ms
        ]
        for key in expired:
            del self._last_emitted[key]
        return len(expired)

    def clear(self) -> None:
        """Clear all recorded throttle timestamps."""
        self._last_emitted.clear()