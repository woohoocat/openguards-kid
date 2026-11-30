
# OPEN QUESTIONS

1. **Tests were not run with real pytest/pydantic.** Neither is installed here and there is no
   network. I ran the whole file under a stub harness: 74 passed, 2 failed (`test_batch_limit_matches_the_contract_model`
   and `test_equal_policy_version_replaces`, both need the real pydantic models, both unrelated to
   this change). Please run `pytest agent/tests/test_store.py` from the repo root.
2. **secure_delete default differs by build.** This sandbox's SQLite already defaults to
   `secure_delete=1`, so `test_every_connection_has_secure_delete_on` also passes on the OLD store.py
   here. It does fail when the pragma is set to OFF (verified). On a stock Windows Python build the
   default is 0 and it will fail on the old code too.
3. **Checkpoint failures are silent.** `wal_checkpoint(TRUNCATE)` reports "busy" in its result row
   instead of raising when a reader blocks it, and I also swallow `sqlite3.Error`. In both cases the
   purge looks successful but a stale copy may stay on disk. No retry. A retry on the next outermost
   transaction exit would be a small follow-up; I did not add it ("nothing else changes").
4. **Other deletions are only half-physical.** `clear_policy()` (called when `load_policy` discards a
   bad cache), `ack_batch`, `drop_batch`, `prune_handled`, `clear_results` and queue-cap eviction now
   overwrite with secure_delete, but do not checkpoint. Per my experiment the old page in the main
   file survives until the next checkpoint. Out of scope per the task.
5. **Files moved aside by `open_or_reset`** (`agent.db.corrupt-<ms>` plus -wal/-shm) keep the old data
   forever. Nothing erases them. Possible privacy gap for PRIVACY.md.
6. **Purge inside a caller's own transaction.** If a caller wraps `purge_local_data()` in
   `transaction()` and later rolls back, the checkpoint request is cancelled (correct, nothing was
   deleted). If the caller never exits the transaction, no checkpoint happens.
7. **SURFACE_1.txt not updated.** Public signatures are unchanged. I added a private method
   `Store._run_deferred_checkpoint` and a private attribute `_checkpoint_pending`; the surface file
   does not list private Store methods like `_rollback`, so I left it alone.
8. **Tests touch `Store._conn`** (trace callback, PRAGMA, in_transaction, one proxy swap). The existing
   tests already patch `Store._init_db`, so I treated private access as accepted. There is no public
   hook for "which SQL ran".
9. **No FakeClock** is used: store.py never reads a clock and all times are passed in (kept the
   existing note in the module docstring), which sits uneasily with prompt rule 9.
10. **Windows not verified.** The tests read the DB and -wal files with `read_bytes()` while the Store
    holds them open. That works on Linux; I could not check Windows sharing semantics here.
11. **Line endings.** The attached files use CRLF; the files above are LF. Normalise via git if needed.
12. **AGENT_SPEC §3 still lists** `usage`, `grants`, `warned` tables and separate `access_token` /
    `refresh_token` kv rows. The code and later amendments replace them. I followed the code and §18.
