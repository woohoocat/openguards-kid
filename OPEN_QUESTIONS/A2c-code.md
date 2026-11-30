
1. **Identity is read once at boot.** R2 reads as if `store.load_identity()` is evaluated on every call. I cache it at construction, so enrolling or clearing the store later needs a new `Runtime`. `revoked` is read live from the store on every call.
2. **Rollback with no held policy.** I still queue the `clock_rollback` notice and persist the guard snapshot, but write no event, since R5 suppresses events without a policy.
3. **Rollback persistence failure.** `ClockGuard` reports `rollback_started` only once. If the store write fails, the exception propagates from the calling method and the event is not retried.
4. **Operations not covered by R2 when revoked but enrolled.** I let `results_sent`, `ack_batch`, `drop_batch`, `queue_size`, `load_tokens`, `save_tokens`, `mark_sync_ok` and `record_child_ack` work when enrolled. They return or do nothing only when not enrolled. `flush` and `next_batch` require active, as specified.
5. **Tick failure scope.** R6 restores the evaluator only on a persist failure. I also restore it if `evaluator.tick` itself raises, and I drain notices only after a successful tick. A failed tick therefore loses no notices.
6. **Previous-tick key.** `_last_key` (the `(state, lock_reason)` pair) resets to `None` on ticks where the evaluator isn't called, such as no policy or not active. The first evaluator tick after that always persists.
7. **Guard snapshot in `handle_command`.** It is saved last in the transaction, after `purge_local_data`, so a purge can't drop it. In the purge path, events are not written, as specified.
8. **Post-commit pruning.** `handler.prune` and `store.prune_handled` are not wrapped in a try block. A failure there raises after the command is already committed, and the result is already queued.
9. **Notice kinds.** SURFACE truncates the `Notice` docstring. I used `Notice(kind="clock_rollback")` and `Notice(kind="revoked")` with `reason` and `value` as `None`, exactly as written in R4 and R11.
10. **`child_ack()` when not enrolled.** It follows R12 literally and reads `store.get_json("child_ack")` even when not enrolled. It only returns something if an earlier enrolled session wrote it.
