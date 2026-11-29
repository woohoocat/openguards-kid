
# OPEN QUESTIONS

1. **Clock / FakeClock still not visible.** `SURFACE_1.txt` has no `agent.*` entry and
   AGENT_SPEC says clock.py is "done" but it was not attached. Neither new module needs a
   clock (`now_ms` is a parameter), so the tests use no FakeClock. Send the `Clock`/`FakeClock`
   signatures if rule 9 should be met literally.
2. **CONTRACT v1.5 section 7e is not implemented in `matching.py`.** The `classify_app` I wrote
   in the previous turn follows v1.4. 7e adds: a name match is ignored for an ALLOW rule whose
   `sha256` is set when the observed hash is known and different; block rules always match by
   name; an unknown hash allows the name match. That also settles my earlier question about
   impostors in allowlist mode. I did not edit `matching.py` (rule 1: no edits to other files).
   Please schedule a follow-up that updates `classify_app` and its tests.
3. **Category validation is strict.** `count`, `group_sec` and `from_dict` accept only the six
   `Category` values (or the enum member). The task says "plain strings"; I read CONTRACT section 1
   (closed enum) as limiting them. If other keys must be allowed, the check is `usage._category_key`.
4. **`add_grant` validation.** `minutes` must be an int in 1..120 (CONTRACT section 4); a bool or
   float raises `TypeError`, a bad range or empty `command_id` raises `ValueError`.
5. **Drained grants are kept.** A fully consumed grant stays in `grants` (`ms_left == 0`) so a
   replayed `command_id` returns it unchanged; `drop_expired_grants` and `roll_day` remove it.
   Idempotency after removal (or after midnight) rests on `handled_commands` (AGENT_SPEC section 7).
6. **`roll_day`.** Raises `ValueError` if `day_key` is not `YYYY-MM-DD`. Expired grants are dropped
   only when the day actually changes (not on a same-day call).
7. **Partial pool draw.** When `base_blocked` and the pool is short, only the counted part goes to
   `group_ms`; the shortfall is dropped, as specified ("the caller will lock").
8. **`from_dict` is strict.** Exact key sets only (missing or extra keys are errors), non-negative
   non-bool ints, no duplicate grant `command_id`, `day_key` of `YYYY-MM-DD`.
9. **Store units mismatch.** AGENT_SPEC section 3 persists `usage.seconds` and `grants.seconds_left`
   in whole seconds, while this state is in ms. Round-tripping through the store loses up to
   999 ms per counter or grant per save/restore. If exactness matters, the store layer should
   persist ms (or use `to_dict` JSON).
10. **`registrable_domain` choices beyond the spec.** Hosts whose last label is all digits
    (for example `"01.02.03.04"`, which `ipaddress` rejects) and hosts with an empty label
    (`"a..b.com"`) return `None`. An empty host raises `ValueError` (from `normalize_host`);
    the same holds for `is_noise_host` and `safesearch_target`.
11. **`www.google.<cctld>`.** Interpreted as a two-letter label (`de`, `fr`) or `com.xx` / `co.xx`
    (`com.vn`, `co.uk`). Any such pair is accepted, whether or not it is a real ccTLD. Bare
    `google.<cctld>` (no `www.`) returns `None`, following the literal table.
12. **Verification gap.** pydantic and pytest are not installable offline here. The 374 test cases
    in all four files ran against a minimal stand-in for `common.models` and a tiny pytest shim.
    Please run `pytest agent/tests` from the repo root with the real packages.
