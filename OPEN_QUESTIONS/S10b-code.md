
1. **SQLite savepoints (not edited, `db.py` was not attached).**
   * SURFACE says `make_engine` sets WAL and foreign keys on each connection.
   * It does not show whether the pysqlite transaction workaround is present.
   * By default pysqlite does not emit `BEGIN` before the first DML statement and mishandles `SAVEPOINT`, so `begin_nested()` can behave unsafely.
   * The documented fix is a `connect` listener that sets `isolation_level = None` and a `begin` listener that emits `BEGIN`.
   * Please confirm `db.py` does this, or let me handle it in a separate task.
2. **Concurrent heartbeats on SQLite.** Under WAL, the loser of a race may get `OperationalError` (`database is locked` or a busy snapshot) instead of `IntegrityError`. 7S2 and the task name only `IntegrityError`, so I catch only that. Say if `OperationalError` should be swallowed too.
3. **`SettingsDep` import.** SURFACE does not list the alias, but `deps.py` signatures use `SettingsDep`, so I import it from `app.deps`.
4. **Refactor to keep the signature.** To write `policy_reissued` without changing `create_policy_version`, the old body became the private `_issue_policy_version` with a `reissue` flag. The public function is a thin wrapper with the same signature and docstring.
5. **Default rows removed before recompile.** `_unchanged_parts` drops `source: "default"` rows before the recompile. SURFACE does not say whether `compile_domains` already discards them. This is the most literal reading of "unchanged parts, `web.domains` recompiled".
6. **Existing databases.** Per 7S6, an existing dev database still has the old FK on `created_by` and must be recreated, or `"system"` inserts will fail with foreign keys on.
