
# OPEN QUESTIONS

1. **No section 15 in AGENT_SPEC.** The task says "sections 4.1-4.4 and 15", but the
   AGENT_SPEC.md I have ends at section 14. I implemented 4.1-4.4, the API and the algorithm
   exactly as written in the task. If section 15 exists, please send the updated spec.
2. **Clock / FakeClock still not visible.** `SURFACE_1.txt` has no `agent.*` entry. `tick` needs no
   clock (time arrives through `Observation`), so the tests use a `Rig` and no FakeClock.
3. **Counting uses the state at the START of the tick (as specified).** Consequences:

   - a manual lock set between two ticks still lets that next tick count once;
   - on the first tick of a new day (after midnight) the tick's own second is counted on the new day;
   - on the tick that leaves GRACE or LOCKED (for example after add_time) nothing is counted.
4. **add_time re-arm.** `Evaluator.add_time` clears today's `warned` entries only when a NEW grant was
   created; a repeated `command_id` (replay) re-arms nothing. Your text says "clear today's warned
   entries" unconditionally. Say so if you want the literal behavior.
5. **Drained grants are dropped every tick.** Step 1 calls `drop_expired_grants`, which also removes
   grants with `ms_left <= 0`. A later `add_time` with the same `command_id` would then create a new
   grant. Idempotency must come from `handled_commands` (AGENT_SPEC section 7).
6. **Grace timing.** The tick that enters GRACE does not deduct its delta; later GRACE ticks deduct
   `mono_delta_ms` (even if the session is idle or locked), so `grace_sec` = 60 means LOCKED 60 one-second
   ticks after GRACE started. A tick with `mono_delta_ms == 0` does not advance grace.
7. **Warnings include the schedule and the pool.** The thresholds compare `effective_rem` (base limit
   plus pool, inclusive `<=`), so a schedule closing in 5 minutes or an add_time pool also produces
   `quota_warning` events, as the algorithm states. `limit_reason` is set whenever the base is blocked,
   even when the pool keeps the state ALLOWED/WARNING.
8. **Group budget of 0 minutes** blocks the category immediately (`0 >= 0`); an absent category is
   unlimited (CONTRACT section 3). `group_blocked` is informational only: the "budget" block of apps and
   its events belong to a later module.
9. **Validation I added.** A negative or non-int `mono_delta_ms` / `idle_sec` raises `ValueError`.
   The 5 s per-tick cap on the delta (AGENT_SPEC section 4) is the caller's job; the evaluator does not cap.
   An unknown `foreground_category` raises `ValueError` (from `UsageState`).
10. **`from_dict` consistency rules.** The state must match its fields: LOCKED needs a lock_reason in
    manual/schedule/quota (`clock_rollback` is rejected); GRACE needs `grace_ms_left > 0` and a
    schedule/quota `grace_reason`; any other state needs both cleared. `warned` minutes must be 10/5/1.
    A snapshot taken right after `set_manual_lock(False)` (still LOCKED(manual)) is valid.
11. **`matching.py` still lacks CONTRACT v1.5 section 7e** (from the previous turn); not touched here.
12. **Verification gap.** pydantic and pytest are not installable offline here. The 459 test cases of all
    modules ran against a minimal stand-in for `common.models` and a tiny pytest shim. The only test
    that depends on the real model rules is `test_pending_events_are_valid_contract_events`.
