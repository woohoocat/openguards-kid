
# OPEN QUESTIONS

1. **Clock / FakeClock not attached.** Rule 9 asks for FakeClock in tests, but `agent/core/clock.py` was not
   provided, so its signature is unknown. `CommandHandler.handle` takes `trusted_ms` as a plain int, so the
   tests inject integer milliseconds and import no clock. Should the tests use FakeClock anyway?
2. **`server/tools/fake_agent.py` not attached.** I mirrored FakeAgent from the task text, AGENT_SPEC §7/§15/§16
   and CONTRACT §4/§7, not from its source.
3. **Where the attached modules live.** I assumed `models.py` is `common/models.py`, `signing.py` is
   `common/signing.py`, and `usage.py`, `evaluator.py` and `timecalc.py` are in `agent/core/`. Only their
   internal import lines indicate this.
4. **`lock_now` event conflict.** AGENT_SPEC §7.4 and CONTRACT §4 say applying `lock_now` records
   `locked(manual)`. The task and AGENT_SPEC §15 say the handler emits no event and the evaluator emits it on
   its next tick. I followed the task and §15.
5. **`device_id` comparison.** I read "raw['device_id'] != own device_id" literally. A command signed with an
   uppercase `device_id` is ignored even though `Command` would normalize it. `command_id` is recorded in the
   normalized lowercase form from the validated model, and `handled` keys must be lowercase UUIDv4.
6. **Purge scope.** AGENT_SPEC §3 also deletes policy, events, pending results and yesterday's usage on purge.
   `Evaluator.purge_local` only clears grants and warned, and `purge=True` signals the caller to do the rest.
7. **Atomicity.** `handle` mutates the evaluator in place before recording. The caller must persist
   `evaluator.to_dict()`, `handler.to_dict()`, the pending result and the event rows in one transaction, as
   AGENT_SPEC §7.5 requires. If the process dies between the mutation and the persist, the command is applied
   again on redelivery.
8. **Re-queue on duplicate.** The handler only returns the stored status; re-queueing the result is left to the
   caller, as the task says.
9. **Handled statuses.** A stored status is only `applied` or `expired`. A `rejected` status is never produced
   here, since invalid commands are ignored and never reported.
10. **Tests not executed.** The sandbox has no `pydantic` or network, so the tests were reviewed by reading
    against the attached modules but never run.
