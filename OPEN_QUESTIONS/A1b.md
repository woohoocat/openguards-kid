
# OPEN QUESTIONS

1. **Clock / FakeClock not available.** `SURFACE.txt` lists no `agent.*` module, so
   `agent.core.clock.Clock` and `FakeClock` are unseen and I did not guess their API.
   All helpers take `ts_ms` explicitly, so no clock is needed and the tests use none.
   Rule 9 asks for FakeClock in tests; send the signature if you want it wired in.
   Also assumed: `agent/__init__.py`, `agent/core/__init__.py` and `agent/tests/__init__.py`
   already exist (not in OUTPUT).
2. **`DomainDecision.category` for an exempt host.** CONTRACT does not say. I return
   `Category.UNCATEGORIZED`, even when a DomainRule for the host exists.
3. **`DomainDecision.matched` for an exempt host.** I return the longest matching exempt
   entry (normalized), from `HARD_EXEMPT_HOSTS` or `always_allow`.
4. **Rule tie-break beyond "longest, then parent".** Two matching rules with the same domain
   length and the same source: the first in policy order wins. "Longest" means longest
   `rule.domain` string; a rule with `subdomains=false` is only a candidate for the exact host.
5. **`classify_app` ambiguities.**

   - Several rules matching the same hash, or the same name: the first in rule order wins.
   - A rule's own `sha256` is NOT required for a name match. An exe named like a rule but with a
     different hash still matches by name. This is the literal reading, but in allowlist mode an
     impostor sharing an allowed name is allowed. Should a hash mismatch veto a name match?
   - The supplied `sha256` is lowercased before comparison; rule hashes are used as stored.
6. **`normalize_host`.** Removes exactly one trailing dot, lowercases with `str.lower()`, does not
   strip whitespace or convert IDN/punycode, raises `TypeError` for non-str and `ValueError` for
   empty. CONTRACT section 7 says strings are never transformed after signing; this only
   normalizes the lookup input and rule domains for comparison, never the policy data.
7. **`ms_until_schedule_block` wording.** The task text says "starting from the current slot
   boundary logic below" but no such logic follows. I read it as: 0 if the current slot is
   blocked, else the distance to the start of the next blocked slot (a slot boundary, or the DST
   transition instant that brings it). The look-ahead covers 7 days, excluding exactly +7 days.
   The stepping assumes the UTC offset is constant within a 30-minute slot. A transition that
   falls mid-slot (not present in current tzdata for common zones) could report the block late.
8. **`next_local_midnight_ms` when 00:00 does not exist** (for example America/Havana, 2026-03-08).
   Returns the first instant of that day (the transition instant), not an error.
9. **Input validation not specified by CONTRACT.** Non-int `ts_ms` raises `TypeError`; a malformed
   schedule (not 7 rows of 48 "0"/"1") raises `ValueError`; an unknown timezone propagates
   `zoneinfo.ZoneInfoNotFoundError`. `is_exempt` raises `TypeError` for a bare string
   `always_allow`, which would otherwise be iterated per character.
10. **Verification gap.** pydantic and pytest are not installable offline here. The 107 test cases
    ran against a minimal stand-in for `common.models` and a tiny pytest shim, so the logic is
    checked but the real-model path is not. Run `pytest agent/tests` from the repo root, with
    `tzdata` installed on Windows.
11. **Version drift.** The `models.py` docstring says CONTRACT v1.0 while `CONTRACT.md` is v1.4.
    I changed nothing and used the field names from `models.py` exactly.
