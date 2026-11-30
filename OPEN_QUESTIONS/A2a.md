
# OPEN QUESTIONS: A2a (agent/core/store.py)

1. **`FakeClock` is not used in the store tests.** `agent/core/clock.py` has since been attached and `FakeClock` exists. The store never reads time (every timestamp is a parameter), so `test_store.py` still uses plain ints. Say so if you want it wired in anyway.
2. **Tokens.** AGENT_SPEC section 3 lists separate `access_token`, `refresh_token` and `*_expires_at` kv rows. I followed the task text instead: one `"tokens"` row holding the base64 of the protected JSON.
3. **Ports.** AGENT_SPEC section 2 also lists `ActivitySource`, `Enforcer` and `DnsHost`. OUTPUT names only `Protector` and `NullProtector`, so only those are in `ports.py`.
4. **`queue_result` on an existing id.** I used literal `INSERT OR REPLACE`, so a replaced id moves to the end of the order (a test pins this). If you meant "replaced ids keep their original position", switch to an upsert.
5. **`drop_batch` counter.** `batches_dropped` increments only when at least one row was deleted. An unknown id returns 0 and is not counted.
6. **Queue cap with only frozen rows.** If the cap is reached and every row is frozen, the new event is dropped and `enqueue_event` returns False without touching the invalid counter. This can only happen when the cap is below the frozen batch size.
7. **Silent "None" on unreadable data.** `load_tokens` (unprotect or JSON failure), `load_engine_state` and `load_clock_guard` (invalid JSON or wrong shape) return `None` instead of raising. Is that acceptable, or should the caller see an error?
8. **Extra check in `load_policy`.** It also discards the cache when the `version` column differs from `body["version"]`, so a column-only edit cannot change what `policy_version()` reports. This goes beyond requirement 5.
9. **`next_batch` failure modes.** It raises `RuntimeError` when rows exist but no identity does, and a `ValidationError` if a stored row no longer validates (for example a hand-edited DB). I did not delete such rows, because that would change a frozen batch's membership.
10. **Nested transactions.** An inner `transaction()` joins the outer one with no savepoint. If the outer block catches an inner exception and carries on, the inner writes are committed with it.
11. **Physical deletion.** `purge_local_data` and `clear_all` use plain `DELETE`; they do not set `secure_delete` or run `VACUUM`, so deleted content can remain in free pages or the WAL until overwritten. Should PRIVACY.md say so, or should I add the pragma?
12. **CONTRACT version.** AGENT_SPEC says it is subordinate to CONTRACT v1.4, but the attached CONTRACT is v1.6. I found no change affecting the store.
13. **Tests were not executed.** The sandbox has no network, so pydantic and cryptography could not be installed.
