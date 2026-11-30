
# OPEN QUESTIONS: A2b (agent/core/server_clock.py, agent/core/api.py)

1. **`app/config.py` was not attached.** `settings.access_ttl_sec` is used in the real-server tests only because the prompt names it, and `settings.signing_public_key_b64u` because `test_e2e.py` and `helpers.py` use it. If the attribute name differs, those tests fail with `AttributeError`.
2. **Import path for the real-server tests.** `tests.helpers` and `app.*` need `server/` on `sys.path`, and `agent/tests` and `server/tests` are both packages named `tests`. I cannot add a conftest or config (rule 1). The real-server fixtures use `pytest.importorskip`, so without that setup they skip (with a reason) instead of failing. That also means a CI misconfiguration would hide them as skips.
3. **No `Date` header from Starlette `TestClient`.** I assumed (could not verify) that the in-process server sends no `Date` header, so in the real-server tests `ServerClock` never observes anything and the client falls back to the `FakeClock` wall time. Header handling itself is covered with `MockTransport` tests.
4. **`heartbeat(quota_used_sec=None / locked=None)`.** `HeartbeatRequest` requires an int and a strict bool, so `None` is sent as `0` and `False`. The other option is to raise.
5. **Transport errors.** I catch `httpx.RequestError` (a superset of `TransportError` and `TimeoutException`, including for example `DecodingError`) and map it to `ServerUnavailable`. The exception chain is dropped (`from None`) so URLs in httpx messages cannot leak into logs.
6. **`Retry-After`.** Only the integer-seconds form is parsed. The HTTP-date form gives `retry_after_sec = None`.
7. **401 and unexpected statuses.**
   - A 401 on `/enroll` is a plain `ApiError`, because there is no token to refresh.
   - A 2xx status other than the expected one (for example 204) becomes `ServerUnavailable`.
   - Any other non-2xx status below 500 (including 3xx) becomes `ApiError`.
8. **`enroll` validation failures.** A bad signature, a policy that fails `Policy.model_validate`, and a `child_id` mismatch all raise `SignatureError`, as the prompt says. `FakeAgent` used `ProtocolError` for the last two. A structurally malformed enrollment JSON raises `ServerUnavailable`.
9. **`get_policy` returns the RAW dict.** It does not verify it and does not check the version. The caller (store, sync worker) verifies against the stored server key and rejects a lower version. The prompt did not ask `ApiClient` to do it.
10. **Local enum checks.** `post_request` validates `kind` against `RequestKind` and `list_requests` validates `status` against `RequestStatus`, raising `ValueError` before any request. `post_events` sends the batch exactly as given, with no local validation.
11. **`ServerClock` edge cases.** `now_ms()` never decreases, so an older `Date` header, or `mono_ms` going backwards after a reboot, makes the estimate hold at its high-water mark until the monotonic clock catches up or a later `Date` arrives. The `Date` header has one-second resolution, so the estimate lags by up to 1 s.
12. **`refresh()` called directly always performs the HTTP call.** The "second thread sees fresh tokens and skips" logic applies only to the automatic paths (proactive refresh and refresh-after-401). The proactive threshold is `access_expires_at - margin <= estimate` (inclusive).
13. **Logging levels.** Status lines are `DEBUG` (`METHOD /path -> status`). Transport failures are `WARNING` with the exception class name only.
14. **Extra files.** You asked for the OPEN QUESTIONS as MD files, so these two `.md` files exist in addition to the four OUTPUT files. That departs from rule 1 ("only the files listed under OUTPUT"). Say if you would rather drop them.
15. **Tests were not executed.** The sandbox has no network (pydantic, httpx and cryptography could not be installed), so everything was checked by reading only.
