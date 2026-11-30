# OpenGuard Kids — AGENT_SPEC v1.8 (agent design, subordinate to CONTRACT v1.6)
# OpenGuard Kids — AGENT_SPEC v1.0 (agent design, subordinate to CONTRACT v1.4)

Priority: spec docx > CONTRACT.md > this file > SURFACE.txt. This file never changes a CONTRACT rule; where it adds behaviour, it says "Decision". The executable reference of the sync protocol is `server/tools/fake_agent.py`: the real agent behaves identically unless a section below says otherwise.

## 1. Architecture

- Pure core (`agent/core/`, stdlib + pydantic + httpx + `common.*`, NO Windows imports) and thin Windows adapters (`agent/win/`, pywin32/psutil). Core talks to the OS only through ports (Protocols) in `agent/core/ports.py`. Every core module is testable with fakes and `FakeClock`.
- Processes: (a) Service `OpenGuardKids` (LocalSystem, win32serviceutil) hosts the engine loop, sync client, DNS proxy, IPC server; (b) Tray (child's session, no admin) is UI only: icon, toasts, remaining-time window, request buttons, opens the child web page.
- Repo layout: `agent/core/` (clock, clock_guard, timecalc, matching, domains, usage, evaluator, commands, store, sync), `agent/win/` (adapters), `agent/service/` (service skeleton, main), `agent/tray/`, `agent/installer/`, `agent/tests/`.
- Time: all logic receives an injected `Clock`. Policy decisions use `ClockGuard.trusted_ms` (never raw wall time). Durations are measured with monotonic deltas.

## 2. Ports (agent/core/ports.py)

- `Protector`: `protect(data: bytes) -> bytes`, `unprotect(blob: bytes) -> bytes`. Production = DPAPI machine scope; tests = identity. Used for access/refresh tokens in the store.
- `ActivitySource`: `idle_sec() -> int`, `session() -> SessionInfo(active: bool, workstation_locked: bool)`, `foreground() -> ForegroundApp | None` (exe_name lowercase, pid, path), `processes() -> list[ProcInfo]` (pid, exe_name, path, user_is_child: bool), `sha256_of(path) -> str | None` (cached by path+mtime+size).
- `Enforcer`: `lock_workstation()`, `kill(pid) -> bool`, `notify(notice: Notice)` (goes to the tray over IPC).
- `DnsHost`: set/restore system DNS to 127.0.0.1 (A4).
- HTTP/WS use httpx and websockets directly (testable against the real server app in-process).

## 3. Local store (agent/core/store.py, stdlib sqlite3, WAL)

File: `%ProgramData%\OpenGuardKids\agent.db` (ACL: SYSTEM and Administrators write, Users read-only; A3). Tests use `:memory:`.

Tables:

- `kv(key TEXT PRIMARY KEY, value TEXT NOT NULL)`: `device_id`, `child_id`, `server_url`, `server_public_key`, `access_token` and `refresh_token` (Protector blob, base64), `access_expires_at`, `refresh_expires_at`, `manual_lock` ("0"/"1"), `clock_guard` (JSON of `ClockGuard.snapshot()`), `last_sync_ok_at`.
- `policy(id INTEGER PRIMARY KEY CHECK(id=1), version INT, body_json TEXT, received_at INT)`: the EXACT raw signed dict as received. It is re-verified at every load; a failing cache is discarded.
- `events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, type TEXT, subject TEXT NULL, duration_sec INT, policy_id INT, batch_id TEXT NULL)`: the queue. `device_id` and `child_id` are added from `kv` at send time. Batch freezing: a batch = all rows with the same non-null `batch_id`, ordered by `seq`; assigning `batch_id` to up to 500 rows IS the freeze; rows are deleted only on ack (200, including `duplicate: true`). 409/422 for a frozen batch: delete its rows from the queue and log (matches FakeAgent). Cap 50 000 rows: drop oldest rows with `batch_id IS NULL`.
- `handled_commands(command_id TEXT PRIMARY KEY, status TEXT, expires_at INT)`: persisted before the result is queued. Prune rows whose `expires_at` is more than 1 day in the past.
- `pending_results(command_id TEXT PRIMARY KEY, status TEXT)`: sent with the next heartbeat and on WS; removed only after a successful heartbeat that carried them.
- `usage(day_key TEXT, scope TEXT, seconds INT, PRIMARY KEY(day_key, scope))`: `scope` = `total` or `group:<category>`. Keep today and yesterday only.
- `grants(command_id TEXT PRIMARY KEY, seconds_left INT, expires_at INT)`: the add_time bonus pool (see 4.3).
- `warned(day_key TEXT, minutes INT, PRIMARY KEY(day_key, minutes))`.

Decision (purge_data): delete `policy`, `events`, `pending_results` except the one for the purge command itself, `grants`, `warned`, yesterday's `usage`. KEEP identity (`kv`), `handled_commands`, `manual_lock`, `clock_guard`, today's `usage` totals (needed to enforce today's quota; contains no per-app data; PRIVACY.md must say so). After purge the agent immediately calls `GET /policy` (policies stay on the server); until that succeeds it enforces nothing except the exempt list and shows "not connected".

Boot: load identity (absent = not enrolled = do nothing, show nothing but the tray "needs pairing"), load and re-verify policy, restore guard, restore `manual_lock` (locks immediately). Corrupt DB: rename aside, treat as not enrolled.

## 4. Enforcement engine (agent/core/evaluator.py)

Tick every 1 s. Inputs: trusted_ms, mono delta (capped at 5 s per tick, so sleep/resume never counts), policy, usage, grants, manual_lock, observation (idle, session, foreground).

### 4.1 Time counting

Count the tick's mono delta into `usage` only if: session active AND workstation not locked AND idle_sec < `idle_timeout_sec` AND state is not LOCKED/GRACE-expired. Increment `total` and `group:<category of the foreground app's matching AppRule, else uncategorized>`. Flush to SQLite every 10 s and on every state change and on stop. Day rollover by `day_key(trusted_ms, policy.timezone)`.

### 4.2 Base limits

- `quota_rem = daily_quota_sec(...) - usage.total`
- `sched_rem` = `ms_until_schedule_block(...)` in seconds (None = unlimited; 0 = currently blocked)
- `base_rem = min(quota_rem, sched_rem)`; base is blocked when `base_rem <= 0`.

### 4.3 add_time (Decision)

A grant is a pool of seconds that expires at local midnight. Time counted while the base is blocked is drawn from the pool (and not from the quota); time counted while the base is allowed only reduces the quota. `effective_rem = max(base_rem, 0) + pool_left`. The pool is consumed oldest grant first. `lock_now` (manual lock) beats the pool.

### 4.4 States

ALLOWED, WARNING (allowed, a warning threshold crossed, informational), GRACE, LOCKED(reason ∈ manual, schedule, quota).

- manual_lock set: LOCKED(manual) immediately (no grace).
- else `effective_rem <= 0`: first GRACE for `grace_sec` (tray countdown "save your work"; time in grace is not counted), then LOCKED(reason = schedule if sched_rem was the binding limit else quota).
- add_time received in GRACE or LOCKED(schedule|quota) with pool > 0: back to ALLOWED. `unlock` clears only `manual_lock`; if a limit still applies the state then follows rules above.
- Warnings: for each m in `warn_before_min` (10, 5, 1): when `effective_rem <= m*60`, once per (day_key, m) via `warned`, emit `quota_warning` with `duration_sec = m*60`; if several thresholds are crossed at once emit only the smallest. add_time clears today's `warned` rows. Notice `warning` goes to the tray.
- Entering LOCKED emits ONE `locked` event (subject = reason). LOCKED action: call `lock_workstation()` whenever the session is unlocked, at most once every 5 s. When the child unlocks, the tray shows an explanation window (reason, who set it, "Ask for more time" button). This never blocks OS emergency calls (no overlay, no network cut for the exempt list).
- While LOCKED, the DNS proxy answers NXDOMAIN for everything except exempt hosts.

### 4.4b Clock rollback (Decision)

`ClockGuard` reports `rollback_started`: emit ONE `locked` event with subject `clock_rollback` per episode and a tray notice. The machine is NOT locked: all decisions use `trusted_ms`, so changing the clock gains nothing and a wrong clock does not punish the child.

### 4.5 Group budgets (NICE-TO-HAVE, F1)

`group_budget_min[category]`: when `usage[group:category] >= budget`, apps whose rule category is that category are treated as blocked (reason `budget`), not a global lock. No warnings for budgets in v1. Web categories have no time budget in v1.

### 4.6 Policy expiry and connectivity

After `expires_at` (trusted time) the agent keeps enforcing the last valid policy and sets `policy_stale`. `connected = (now - last_sync_ok_at) < 180 s and not policy_stale`. When not connected the tray shows a banner "Not connected to your parent" (PRIVACY section 5). A newer verified policy replaces the cache atomically; a lower version is rejected (as FakeAgent).

## 5. Applications (A3 uses `matching.classify_app`)

Every 2 s: for each process with `user_is_child` and not protected: decision = `classify_app(apps, exe, sha256)`; hash a new (path, mtime, size) before deciding (worker thread, decision waits at most 2 s, then falls back to name only). Block = `kill(pid)` + notice `blocked_app` (reason, rule source parent/default, rule name) + event `blocked_app`. Protected (never killed): anything in `%SystemRoot%`, session 0, `explorer.exe`, the agent's own binaries, and in allowlist mode additionally every process not owned by the child's user. Re-launch loops are throttled: one `blocked_app` event per exe per 60 s, one notice per exe per 10 s.

Sessions (events): app_start when an exe becomes the foreground app; app_stop when foreground changes, the workstation locks, or idle reaches `idle_timeout_sec`; `duration_sec` = counted foreground seconds of the session. Ignored subjects: explorer.exe, lockapp.exe, searchhost.exe, shellexperiencehost.exe, the agent's own exes.

## 6. Web / DNS (A4)

UDP 127.0.0.1:53 (TCP fallback optional), upstream = the adapter's original DNS saved at start (restored on stop and on service crash recovery). Per query: `classify_domain(policy.web, policy.always_allow, host)`:

- exempt: forward, no event.
- allow: forward (apply SafeSearch mapping first when `safesearch`: google -> forcesafesearch.google.com, bing -> strict.bing.com, duckduckgo -> safe.duckduckgo.com, youtube -> restrictmoderate.youtube.com, as CNAME answers); event `domain_query`.
- block: answer A 0.0.0.0 / AAAA :: (Decision: no fake network error, plus a tray notice "blocked: reason + who set the rule"); event `blocked_domain`.
- `doh_block` hosts (host and subdomains): NXDOMAIN, and always NXDOMAIN for `use-application-dns.net`.
- Event subject = registrable domain via `agent/core/domains.py` `registrable_domain(host)` (built-in multi-label suffix table incl. com.vn, edu.vn, gov.vn, net.vn, org.vn, ac.vn, co.uk, com.au; no PSL dependency). Throttle: one `domain_query` or `blocked_domain` per subject per 60 s. A small built-in noise suffix list (arpa, local, localhost, windows update hosts) emits nothing.
- A watchdog re-applies the system DNS if it was changed.

## 7. Commands (agent/core/commands.py)

Behaviour is FakeAgent's `_verified_command` / `_handle_command`, with persistence:

1. Verify the RAW dict (`verify`), validate with `Command.model_validate`, `device_id == own`; otherwise ignore silently (never report).
2. Already in `handled_commands`: do not apply; re-queue the stored result.
3. `expires_at <= trusted_ms`: record `expired`.
4. Else apply: `lock_now` -> `manual_lock=1`, event `locked(manual)`; `unlock` -> clear `manual_lock` only; `add_time` -> grant of `minutes*60` s expiring at local midnight, event `override_granted("add_time", minutes*60)`; `purge_data` -> section 3.
5. Write `handled_commands` and `pending_results` in ONE transaction together with the state change and the event row, then ack over WS if connected.
   Commands are time-checked with `trusted_ms`, not wall time. Priority: manual_lock > grants > base limits (section 4).

## 8. Sync client (A2, modelled on FakeAgent)

- Heartbeat every 60 s with `quota_used_sec = usage.total`, `locked`, `agent_version`, pending results. If `latest_policy_version > held` fetch `GET /policy` and verify. Flush events in the same cycle (batches of up to 500), and early when 50+ events are queued.
- WS client thread (`websockets.sync`): reconnect with backoff 1, 2, 4 ... 30 s; `policy_changed` triggers an immediate fetch; `command` is handled at once and acked. WS is best-effort; heartbeat is the reliable path. Target: policy applied within 60 s, urgent commands within 5 s.
- Offline: keep counting and enforcing, queue events, retry with backoff capped at 60 s.
- Tokens: refresh like FakeAgent; persist via Protector. `device_revoked` (401): Decision: the agent stops enforcing and collecting, restores DNS, tray notice "this PC was removed by your parent", keeps the service idle (PRIVACY section 3: withdrawal of consent stops collection).
- Certificate pinning: `SyncClient(pinned_cert_sha256: str | None)`; when set, the leaf certificate DER SHA-256 must match or the connection is refused. TLS itself is configured in round 2.

## 9. IPC (named pipe `\\.\pipe\OpenGuardKids`)

Service = server, tray = client. Newline-delimited UTF-8 JSON, field `v: 1`. Pipe ACL: SYSTEM full, interactive users read/write. Core defines the codec and message dataclasses (A5 provides the pipe adapter); everything is testable over an in-memory transport.

- tray -> service: `hello {v, pid}`, `ping` (every 15 s), `get_status`, `send_request {kind, subject?}` (service calls `POST /requests` and emits `unlock_request`), `get_requests`, `open_child_page`.
- service -> tray: `status {state, reason, effective_rem_sec, grace_rem_sec, pool_left_sec, quota_used_sec, quota_total_sec, connected, policy_stale, policy_version}` on change and every 10 s; `notice {id, kind, reason_code, source, subject?, ts}` with kind in warning, locked, unlocked, blocked_app, blocked_domain, request_decided, not_connected, clock_rollback, revoked. Texts live in the tray (Vietnamese); the service sends codes only. `source` in parent, default, system supports NT4 "who set this rule".

Tray liveness (F5, Decision): when a child session is active and no tray ping arrived for 90 s, the service tries to launch the tray in that session (up to 3 times, every 30 s); if it still cannot run, the service enters STOPPED_NO_TRAY: stops enforcement, collection and the DNS proxy, restores DNS, writes a Windows Event Log entry, and retries every 5 minutes. It resumes when a tray connects. The agent never runs hidden.

## 10. Event emission summary (CONTRACT section 2)

app_start / app_stop: section 5. domain_query / blocked_domain: section 6 (60 s throttle). blocked_app: section 5. quota_warning: 4.4. locked: entering LOCKED (manual, schedule, quota) and clock rollback episodes (4.4b). unlock_request: when the child sends a request. override_granted: add_time applied. Every event gets `policy_id` of the held policy at emission time; with no policy (after purge) events are suppressed. Event rows are written in the same transaction as the state change they describe.

## 11. Service skeleton (A3)

Name `OpenGuardKids`, visible in services.msc, automatic start, recovery actions restart x3 (`sc failure`), logs in `%ProgramData%\OpenGuardKids\logs` (no URLs, no content). The child's account is not an administrator. `python -m agent.service.main --console` runs the same engine without SCM for development.

## 12. Test strategy

Core: pytest, FakeClock, fake ports, `:memory:` store. Sync: integration tests against the real server app in-process (`from tests.helpers import make_client, ...`, `app.*` allowed in those tests only). Windows adapters: manual checklist `docs/AGENT_MANUAL_TESTS.md` (written later) mapped to the spec acceptance criteria (quota 3 min, 5 s lock, +/-30 s per hour, rename notepad.exe, DNS block >= 95 percent of 50 domains and 0 false positives on 20 education domains, 3 h clock rollback).

## 13. Prompt order

A1a clock, clock_guard (done) | A1b timecalc, matching (done) | A1c domains.py + usage.py | A1d evaluator.py (state machine, warnings, grace, grants) | A1e commands.py | A2a store.py | A2b sync client + ws worker | S9 categories (server, parallel) | A3 Windows adapters + service | A4 dns_proxy | A5 tray, IPC adapter, installer.

## 14. Amendments (v1.1)

- ClockGuard snapshot keys: trusted_ms, ref_wall_ms, ref_mono_ms (stored in kv key clock_guard). A restored guard starts with rolled_back False; the engine emits locked(clock_rollback) again if the rollback persists after a restart.
- Mono going backwards inside one guard is treated as a reboot (re-anchor at trusted_ms).
- App matching follows CONTRACT 7e (allow rules are vetoed by a known, different hash).

## 15. Amendments (v1.2)

- Persistence: tables usage, grants, warned and kv key manual_lock are replaced by ONE kv key engine_state = JSON of Evaluator.to_dict() (state, lock_reason, manual_lock, grace, warned, usage in exact ms). Purge keeps today's totals and group counters (enforcement counters, no per-app data); PRIVACY.md gets one sentence about it.
- kv key timezone: the timezone of the last accepted policy; used by commands (add_time) while no policy is held (after purge).
- The Evaluator emits the locked event (on entering LOCKED and whenever lock_reason changes, including manual); command handling never emits locked itself.
- Releasing a manual lock while a limit is exhausted goes straight to LOCKED(limit) without grace.

## 16. Amendments (v1.3)

- Revocation: HTTP 401 device_revoked (from any call, including /token/refresh after CONTRACT 7f) = stop enforcing and collecting, restore DNS, tray notice. HTTP 401 invalid_token from /token/refresh (refresh token expired after 30 days offline, or unknown) = keep enforcing the last policy, show not connected and "needs pairing again"; the agent never disables itself because of it. HTTP 429 on /enroll = back off.
- ServerClock: every HTTP response with a Date header sets server_ms and mono_at; server_now_ms = server_ms + (mono_now - mono_at). CommandHandler.handle receives server_now_ms as trusted_ms when known (command expiry), otherwise ClockGuard time. Policy expiry display uses the same value.
- Every event is validated with Event.model_validate BEFORE it enters the queue; an invalid event is dropped and logged. A frozen batch rejected with 409 or 422 is dropped and logged (as FakeAgent).
- Boot check: sha256 of the current MachineGuid must equal the stored fingerprint, else the agent behaves as not enrolled.
- The server re-issues the policy automatically (CONTRACT 7f); the agent needs no change.

## 17. Amendments (v1.4)

- Runner rules: cap mono_delta_ms at 5000 per tick before Evaluator.tick. Applying a command = ONE store.transaction() that writes engine_state (Evaluator.to_dict), record_handled, queue_result and the event rows. Purge executor order: evaluator.purge_local(), save engine_state, store.purge_local_data(keep_result_for=command_id), then fetch the policy.
- Certificate pinning is NOT in the ApiClient constructor; it is a round-2 custom httpx transport (TLS is configured there). Section 8 "SyncClient(pinned_cert_sha256)" is superseded.
- ApiClient returns heartbeat commands RAW (unvalidated dicts): a forged command must reach CommandHandler, which ignores it silently, and must not make the whole heartbeat fail.
- A2 split: A2a store, A2b api + server_clock, A2c sync worker (SyncWorker), A2d ws_client.

## 18. Amendments (v1.5)

- Store: tokens are ONE kv row "tokens" (base64 of the protected JSON). Identity present but tokens unreadable = "needs pairing again": the worker keeps enforcing the last policy, never wipes anything.
- ApiClient.get_policy returns the RAW dict; the sync worker verifies it against the stored public key and rejects a lower version.
- PRIVACY: purge and unpair use secure_delete plus a WAL checkpoint (A2a-fix).

## 19. Amendments (v1.6)

- A2 is renumbered: A2c runtime.py (state owner: evaluator, guard, store, command execution), A2d sync_worker.py (heartbeat cycle, event flush, token states), A2e ws_client.py.
- Command time: handle() gets server time estimated from ServerClock (fallback: guard time) for expiry AND for add_time's local midnight.

## 21. Amendments (v1.8)

- HARD_EXEMPT_HOSTS = (tongdai111.vn, moet.gov.vn). School portal per child via always_allow. The DNS proxy also always exempts the host of identity.server_url / config.json server_url. DNS rule lookup is indexed by domain (the policy now carries 200+ rows).
- ApiClient.heartbeat raises ValueError for None; Runtime.heartbeat_info always supplies real values (quota_used_sec = today's total seconds, locked = state LOCKED).
- Child acknowledgement is LOCAL ONLY: kv key child_ack = {"ts": int, "notice_version": str}, written by the service on IPC message child_ack; survives purge, removed by clear_all/unpair; enforcement never depends on it; never sent to the server.
- Pinning (supersedes section 8 and 17): SHA-256 of the SubjectPublicKeyInfo of the leaf certificate (64 hex lowercase), a list of pins, plus a trusted CA file, all from %ProgramData%\OpenGuardKids\config.json (keys server_url, ca_file, pins) written by the installer; never fetched from the server; websockets use the same ssl context. The installer imports the CA into the machine trust store so the browser can open the child page.
- Offline policy: N = 30 days (policy TTL). Fail-closed means the last valid restrictions stay; the agent never reverts to allow-all and never hard-locks because of disconnection; banner after 3 minutes without sync, stronger notice after policy expiry; exemptions stay active.
- open_child_page: tray -> IPC open_child_page -> service POST /child-view/ticket -> {url, expires_at} -> tray opens the browser. Offline: the service answers error offline and the tray shows a local summary from the cached policy and usage.
