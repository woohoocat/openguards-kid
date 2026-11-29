
# OPEN QUESTIONS — clock.py / clock_guard.py

1. **Contract version.** The task says CONTRACT v1.3, but the attached file is v1.4. Nothing here
   depends on the differences. Please confirm that v1.4 is intended.
2. **Package files.** `agent/__init__.py`, `agent/core/__init__.py` and `agent/tests/__init__.py`
   are not listed under OUTPUT and not in SURFACE.txt. I did not create them (rule 1).
   Do they already exist? Without them, plain `pytest` (not `python -m pytest`) may fail to
   import `agent.*` from the repo root, depending on pytest config. `common/tests/__init__.py`
   exists, so I assume `__init__.py` files are the repo convention.
3. **Rule 6 threshold (my reading, needs confirmation).** Read literally, rule 6 compares
   `wall_now` with the snapshot's `last_trusted - tolerance` only. I compare against the trusted
   clock continued by monotonic time (snapshot value + elapsed mono since construction), which is
   the same thing at elapsed = 0. Reason: with the fixed threshold, a user who rolled back after
   a reboot could partly restore the clock to the old snapshot value and escape the rollback
   state, getting free time equal to the elapsed mono time. Any restore that is
   outside tolerance on the first check is handled identically in both readings.
   The strict-literal variant is a small change if you want it.
4. **Staircase drift inside tolerance.** Rule 3 re-baselines to `wall_now` even when
   `wall_now < trusted_ms` (up to `tolerance_ms` behind). `trusted_ms` stays flat meanwhile
   (rule 5). Repeatedly setting the clock back by just under the tolerance on every check could
   stall trusted time by up to 5 s per check. Re-baselining to `max(wall_now, trusted)` would
   close this, but it deviates from rule 3. Implemented literally.
5. **Mono going backwards inside one guard.** Not specified. I treat it as a reboot: the
   reference is re-anchored to `(trusted_ms, mono_now)`, same as a restore.
6. **Snapshot key names and the stored reference.** The contract names no keys. I chose
   `trusted_ms`, `ref_wall_ms`, `ref_mono_ms`. The reference values are stored (per rule 6)
   but ignored on restore, because the monotonic origin may have changed. Please confirm the
   key names with whoever persists the snapshot. A malformed snapshot raises `ValueError`.
7. **`rolled_back` is not persisted.** A restored guard starts with `rolled_back = False`, so
   `rollback_started` fires on the first check after restart if the clock is still rolled back.
   This looks intended, but please confirm that the caller should log `locked(clock_rollback)` again.
8. **Test environment.** pytest was not installable in my sandbox (no network). I ran all 37
   test cases with a minimal stand-in runner (parametrize and raises only). Please run
   `pytest agent/tests/test_clock_guard.py` from the repo root.
9. **Output format.** Rule 10(b) says "OPEN QUESTIONS in md file format". Rule 1 forbids extra
   files, so this is delivered as a markdown block, not a saved file.
