# OpenGuard Kids — CONTRACT v1.7 (single source of truth)

Changes only via the commander: bump version, list affected files.

## 0. Non-negotiables

- Metadata only. NEVER store or transmit: full URLs, window titles, keystrokes, screenshots, message/email/document content.
- No hidden mode, no third-party data sinks.
- Stack: Python 3.11+, Pydantic v2, SQLAlchemy 2.x (typed DeclarativeBase), SQLite (WAL, foreign_keys=ON), `cryptography` (Ed25519). Agent targets Windows 10/11.

## 1. Conventions

- Names: snake_case everywhere (JSON, DB, Python). Enum values: lowercase snake_case strings.
- Timestamps: int, Unix epoch MILLISECONDS, UTC. Fields named `ts` or `*_at`. Never ISO strings, never floats.
- Durations: int seconds (`*_sec`); policy quotas in minutes (`*_min`).
- IDs: UUIDv4 lowercase hyphenated string for parent_id, child_id, device_id, command_id, batch_id, request_id. `policy_id`: int (global autoincrement). Policy `version`: int, per child, starts at 1.
- Domain subject/rules: lowercase, no trailing dot, registrable domain (eTLD+1), e.g. `youtube.com`, `hcmus.edu.vn`. A rule with `subdomains: true` matches the domain and all its subdomains.
- App subject: lowercase executable file name, no path, e.g. `chrome.exe`.
- Error body (all APIs): `{"error": {"code": "snake_case", "message": "..."}}`.
- Closed enums:
  - EventType: app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted
  - Category: education, entertainment, social, games, inappropriate, uncategorized
  - Action: allow, block
  - CommandType: lock_now, unlock, add_time, purge_data
  - CommandStatus: pending, delivered, applied, rejected, expired
  - RequestKind: more_time, unblock_site
  - RequestStatus: pending, approved, denied
  - Role (parent accounts): parent, admin   (child-view is not an account: it is a read-only session opened from a device ticket, see 7S3)
  - LockReason: manual, schedule, quota, clock_rollback

## 2. Event — EXACTLY these 7 fields, extras forbidden

ts:int, device_id:uuid, child_id:uuid, type:EventType, subject:str|null, duration_sec:int>=0, policy_id:int

| type             | subject                                                | duration_sec                              |
| ---------------- | ------------------------------------------------------ | ----------------------------------------- |
| app_start        | exe name (required)                                    | 0                                         |
| app_stop         | exe name (required)                                    | foreground seconds of the session         |
| domain_query     | eTLD+1 (required)                                      | 0                                         |
| blocked_app      | exe name (required)                                    | 0                                         |
| blocked_domain   | eTLD+1 (required)                                      | 0                                         |
| quota_warning    | null                                                   | seconds remaining at warning (600/300/60) |
| locked           | a LockReason value (required)                          | 0                                         |
| unlock_request   | null = asks more time; else exe name/domain to unblock | 0                                         |
| override_granted | "add_time"                                             | granted seconds                           |

### EventBatch (agent → server)

`{ "batch_id": uuid, "events": [Event, ... 1..500] }`

- device_id is taken from the access token; every event.device_id must equal it, else 422.
- Idempotency: server stores batch_id + content_hash (sha256 hex of canonical_bytes(events)).
  Same id + same hash → 200 `{"accepted": n, "duplicate": true}`, no write.
  Same id + different hash → 409 `batch_conflict`.
- Agent must keep a batch's membership frozen until acknowledged.

## 3. Policy (signed, immutable once issued)

```json
{
  "policy_id": 4021, "version": 17, "child_id": "<uuid>",
  "issued_at": 1795000000000, "expires_at": 1795604800000,
  "timezone": "Asia/Ho_Chi_Minh",
  "time": {
    "daily_quota_min": {"weekday": 90, "weekend": 120},
    "schedule": ["<48 chars of 0/1>", "... 7 strings total"],
    "group_budget_min": {"games": 45},
    "warn_before_min": [10, 5, 1], "grace_sec": 60, "idle_timeout_sec": 300
  },
  "apps": {"mode": "blocklist",
           "rules": [{"rule_id": "a1", "name": "game.exe", "sha256": null,
                      "category": "games", "action": "block", "source": "parent"}]},
  "web": {"category_actions": {"education": "allow", "entertainment": "allow", "social": "block",
                               "games": "block", "inappropriate": "block", "uncategorized": "allow"},
          "domains": [{"domain": "example.com", "category": "education", "action": "allow",
                       "subdomains": true, "source": "default"}],
          "safesearch": true, "doh_block": ["dns.google"]},
  "always_allow": ["school.example.edu.vn"],
  "signature": "<base64url>"
}
```

- schedule: 7 strings, index 0 = Monday; char i = local-time slot [i*30, i*30+30) minutes; "1" = allowed. Local time = `timezone` of the policy, never the Windows timezone. Weekend = Sat+Sun.
- daily_quota_min values 0..1440. group_budget_min: absent category = unlimited. sha256: null or 64 lowercase hex. source ∈ {parent, default}.
- apps.mode ∈ {blocklist, allowlist}. App match: sha256 first, then name.
- web.category_actions must contain all 6 categories. `domains` is the full compiled table (server merges categories.csv into it). Unmatched domain → category_actions["uncategorized"].
- `always_allow` only ADDS to the hard-coded exempt list inside the agent (school portal, 111, emergency) — it can never remove from it. The exact hard-coded hosts are fixed in 7S5.
- After `expires_at` the agent keeps enforcing the last valid policy and tells the child it is not connected to the parent.
- Agent rejects: bad signature, version lower than the one held.

## 4. Command (signed)

`{command_id, device_id, type:CommandType, params:object, issued_at, expires_at, issued_by:parent_id, signature}`

- params: add_time → `{"minutes": int 1..120}`; all other types → `{}`.
- Agent priority: lock_now > add_time > schedule/quota. `unlock` only clears a manual lock. add_time grants N minutes from receipt regardless of quota/schedule and expires at local midnight.
- Lifecycle: pending → delivered → applied | rejected | expired. Agent never applies the same command_id twice or after expires_at.
- Agent records: add_time → event override_granted; lock_now → event locked(subject=manual); clock rollback → event locked(subject=clock_rollback).

## 5. Signing

- Ed25519. Server holds the private key; agent receives the public key at enrollment. Applies to Policy and Command.
- canonical_bytes(obj) = `json.dumps(obj_without_top_level_"signature", sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`. Floats are forbidden anywhere (raise ValueError).
- Keys and signatures are base64url WITHOUT padding.

## 6. Heartbeat (every 60 s)

- Request: `{policy_version:int (0 if none), quota_used_sec:int, locked:bool, agent_version:str, command_results:[{command_id, status: applied|rejected|expired}]}`
- Response: `{latest_policy_version:int, commands:[Command]}`

## 7. Amendments (v1.1)

- Domain fields: syntax-only validation (no Public Suffix List). `domains[].domain` is a registrable domain by server convention; `always_allow` and `doh_block` are plain hostnames. All three match the host itself and all its subdomains.
- warn_before_min: every item must be in {10, 5, 1}, no duplicates. quota_warning.duration_sec = minutes * 60.
- Signed objects: the agent verifies the RAW received dict, never a re-serialized model. The server stores policy/command body_json as the exact signed text and serves it verbatim. Strings are never transformed (no case or Unicode normalization) after signing.
- batch_content_hash is computed by the server over to_wire(validated events), never over raw request text.
- unlock_request.subject: an exe name or a domain; either syntax is accepted.
- Added allowed dependency: tzdata (needed by zoneinfo on Windows).

## 7b. Amendments (v1.2)

- Added allowed deps: fastapi, uvicorn, httpx, argon2-cffi, websockets.
- First policy: when a child is created the server creates policy version 1 (default for age_group). The enrollment response carries the current signed policy, so an agent never emits events without a real policy_id. Event with unknown policy_id → 422 `unknown_policy_id`.
- Ownership: children.parent_id is authoritative; every parent-side check joins through it. devices.parent_id is a denormalised copy set at enrollment. Non-owned or missing resources → 404 `not_found` (never 403).
- Emails are stripped + lowercased by the service layer. ORM classes: PolicyRow, EventRow, CommandRow, others as in tables.py.
- age_group: only "6_11" is allowed in v1.
- Default policy (6_11): quota weekday 90 / weekend 120 min; schedule every day allowed 07:00–21:00 (slots 14..41 → "0"*14+"1"*28+"0"*6); group_budget_min {"games":45}; warn [10,5,1]; grace 60; idle 300; apps blocklist with no rules; category_actions: education allow, entertainment allow, social block, games block, inappropriate block, uncategorized allow; safesearch true; doh_block [dns.google, cloudflare-dns.com, mozilla.cloudflare-dns.com, dns.quad9.net, doh.opendns.com]; web.domains [] until the category table exists (Step 4; superseded by 7S1, the table now exists); always_allow []; expires_at = issued_at + 30 days (automatic re-issue: see 7S2).
- policy_id is DB-assigned and is part of the signed body: insert the row, flush to get policy_id, build + sign the body, then store body_json.
- Command TTL (expires_at - issued_at): 10 minutes, except purge_data = 7 days (never re-issued).
- domain_query: the agent emits at most one per subject per 60 s; blocked domains emit blocked_domain instead; exempt domains emit no event.
- fingerprint_hash = lowercase sha256 hex of the Windows MachineGuid, computed on the agent.
- Child-data purge = in ONE transaction delete events, ingested_batches, child_requests, commands (of that child's devices), keep children/devices/policies/audit_log, write one audit row `child_data_purged` (actor, ip), then issue purge_data to every non-revoked device. Requires password re-entry.
- Consent is recorded as audit_log actions: `consent_pairing_code_created` (parent creates a pairing code), `device_enrolled`.
- Retention proposals in PRIVACY.md are accepted.



## 7c. Amendments (v1.3)

- "Verbatim" (§7) = values are never transformed after signing. Re-serializing whitespace/key order is irrelevant because verification uses canonical_bytes on the parsed dict, so endpoints and WS may return parsed dicts (policy_dict, command_dict).
- Run from repo root: `uvicorn app.main:create_app --factory --app-dir server`. Tests build the app with Settings(cookie_secure=False). Every router/WS gets DB sessions via deps.get_db or request.app.state.session_factory (never app.db.get_session).
- Commands: TTL per §7b. A parent may POST only lock_now, unlock, add_time (purge_data only via the purge endpoint). Revoked device → 409 `device_revoked`.
  "Outstanding" = status in {pending, delivered} and expires_at > now. Heartbeat and WS connect both deliver every outstanding command (pending→delivered + delivered_at; delivered ones are re-sent until acked). Outstanding commands past expires_at become `expired` lazily.
  Results (heartbeat.command_results or WS ack) only update commands of THAT device in pending/delivered state; unknown or terminal ids are ignored. `applied` sets applied_at.
  WS: one live connection per device (a new one replaces the old; old closed with code 1000). On connect the server first sends outstanding commands. Pushes (`command`, `policy_changed`) are best-effort; heartbeat is the reliable path. POST /devices/{id}/commands always answers status "pending".
- Heartbeat: quota_used_sec, locked, agent_version are accepted but not persisted in v1 (persisted from step D1, see 7S4). It updates devices.last_seen_at and last_policy_version_seen.
- Events, check order: (1) hash = batch_content_hash([to_wire(e) for e in batch.events]); (2) batch_id already stored: other device or different hash → 409 `batch_conflict`, same → 200 {accepted:n, duplicate:true}; (3) every event.device_id == token device (422 `device_id_mismatch`), event.child_id == device's child (422 `child_id_mismatch`), policy_id exists AND belongs to that child (422 `unknown_policy_id`); (4) insert all events + the ingested_batches row in ONE transaction. Any failure stores nothing.
- Child requests: more_time requires subject null; unblock_site requires subject (an exe name if it ends with ".exe", else a domain; same syntax rules as §1, else 422). Decision only on pending requests (else 409 `already_decided`). approved more_time → add_time command (minutes default 15, 1..120) to the requesting device. approved unblock_site → new policy version: domain → replace-or-add DomainRule {domain, category "uncategorized", action "allow", subdomains true, source "parent"}; exe in blocklist mode → remove rules with that name; in allowlist mode → add AppRule {rule_id new uuid4, name, sha256 null, category "uncategorized", action "allow", source "parent"}. denied → status only. Both set decided_at, decided_by, response_note and write audit "request_decided". Device GET /requests lists the requests of the device's child.
- PUT policy body: any non-empty subset of {time, apps, web, always_allow}; invalid → 422 `invalid_policy`. After a new policy version the server sends {"type":"policy_changed","version":n} to every non-revoked device of the child (best-effort).
- Purge: POST /children/{child_id}/purge {password}; wrong password → 401 `invalid_credentials` + audit "purge_denied"; procedure per §7b.
- Retention values come from PRIVACY.md; run via `python -m app.jobs.retention` (scheduled externally); function `run_retention(session, now_ms) -> dict[str, int]`.

## 7d. Amendments (v1.4)

- Two rows of the §8 table were truncated by a pipe character; the forms below are authoritative (never put a pipe inside a table cell).
  - POST /requests/{request_id}/decision [S]: body {decision, note?, minutes?}. decision is the string "approved" or "denied"; note is a string of at most 500 chars, stored in response_note; minutes is an int 1..120, default 15. Response: the updated request row.
  - WS /ws [D]: server to agent {"type":"command","command":Command} or {"type":"policy_changed","version":n}; agent to server {"type":"ack","command_id":..,"status":S} where S is one of applied, rejected, expired. A rejected handshake gets HTTP 403 (close code 1008).
- Request validation errors are 422 `validation_error`. List endpoints (policy history, requests, device commands) are newest first.
- Events, §7c step (3) is three passes over the whole batch, in this order: device_id, child_id, policy_id. Ints above 2**63-1 are rejected: 422 `validation_error` (ts, duration_sec) or `unknown_policy_id` (policy_id).
- Retention (as coded): audit_log 12 months = 365 days; strict `<` boundaries; ingested_batches aged by received_at; an old policy version is deleted only if no event references it AND a newer version is more than 90 days old; a device revoked more than 30 days ago is deleted together with its dependents (events, batches, commands, requests, refresh tokens) even before their own period.
- Purge: 200 {events, ingested_batches, child_requests, commands} = deleted row counts. A second purge deletes earlier, unapplied purge_data commands.
- Real agent MUST (the FakeAgent is the executable spec): persist handled command_ids across restarts; silently ignore commands with a bad signature (never report them rejected); freeze batch membership until acked; reject a policy version lower than the held one; verify the policy signature at enrollment.
- Tests import the helpers as `tests.helpers`.

## 7e. Amendments (v1.5)

- App match (§3 "sha256 first, then name"), clarified: a rule matches by sha256 when the file hash equals rule.sha256, otherwise by name. EXCEPTION: a name match is ignored for a rule whose action is allow when rule.sha256 is set and the observed file hash is known and different (blocks an impostor reusing an allowed name). Block rules always match by name. Unknown observed hash (not computed yet) allows the name match.

## 7f. Amendments (v1.6)

- POST /token/refresh: a revoked refresh token or a revoked device answers 401 `device_revoked`; an unknown or expired token still answers 401 `invalid_token`. A revoked token or device wins over expiry.
- Automatic policy re-issue: when the latest policy of a child has less than 7 days left, the server issues a new version with unchanged content, audit action `policy_reissued` (actor_type system), and does NOT send policy_changed (see 7S2). Triggered from the heartbeat handler.
- web.domains is always recompiled by the server: default category table plus the parent's own rules (source parent overrides the default for the same domain) on every new policy version.

## 8. HTTP/WebSocket API v1 (base /api/v1, JSON only, errors per §1)

Auth kinds: [S] parent session cookie `ogk_session` (HttpOnly, Secure, SameSite=Lax, 12 h) + header `X-CSRF-Token` on every POST/PUT/DELETE (missing/bad → 403 `csrf_failed`); [D] device `Authorization: Bearer <access_token>`; [-] none.
Tokens: session = opaque 32-byte base64url, DB stores sha256 hex. csrf_token = base64url(HMAC-SHA256(token_secret, raw_session_token)). access_token = `b64u(json{"d":device_id,"exp":ms})` + "." + `b64u(HMAC-SHA256(token_secret, first_part))`, 15 min, stateless; each request also checks devices.revoked_at (revoked → 401 `device_revoked`; bad/expired → 401 `invalid_token`). refresh_token = opaque 32-byte, DB stores sha256 hex, 30 days sliding, NO rotation; revoked on device revoke. Pairing code = 8 chars from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, stored as sha256 of the uppercase code, single use, 10 min. Passwords ≥10 chars (else 422 `weak_password`), Argon2id. 5 failed logins → locked 15 min (423 `account_locked`). Rate limit → 429 `rate_limited`.

| Method + path                           | Auth                     | Request → Response                                                                                                                                                                                |
| --------------------------------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| POST /auth/register                     | -                        | {email,password} → 201 {parent_id}; dup → 409 `email_taken`                                                                                                                                    |
| POST /auth/login                        | -                        | {email,password} → 200 {parent_id,role,csrf_token} + cookie; bad → 401 `invalid_credentials`                                                                                                   |
| POST /auth/logout                       | S                        | → 204                                                                                                                                                                                             |
| GET /auth/me                            | S                        | → {parent_id,email,role,csrf_token}                                                                                                                                                               |
| POST /children                          | S                        | {display_name,age_group?="6_11"} → 201 {child_id}; creates policy v1                                                                                                                              |
| GET /children                           | S                        | → [{child_id,display_name,age_group,devices:[{device_id,device_name,last_seen_at,revoked}]}]                                                                                                      |
| POST /children/{child_id}/pairing-codes | S                        | → 201 {code,expires_at} (shown once)                                                                                                                                                              |
| DELETE /devices/{device_id}             | S                        | → 204; sets revoked_at, revokes its refresh tokens                                                                                                                                                |
| GET /children/{child_id}/policy         | S                        | → signed Policy (latest)                                                                                                                                                                          |
| PUT /children/{child_id}/policy         | S                        | {time,apps,web,always_allow} → 201 signed Policy (version+1)                                                                                                                                      |
| GET /children/{child_id}/policy/history | S                        | → [{version,policy_id,created_at,created_by}]                                                                                                                                                     |
| POST /devices/{device_id}/commands      | S                        | {type,params} → 201 {command_id,status:"pending"} (also pushed over WS)                                                                                                                           |
| GET /devices/{device_id}/commands       | S                        | → [{command_id,type,status,issued_at,applied_at}]                                                                                                                                                 |
| GET /children/{child_id}/requests       | S                        | ?status= → [child_requests rows]                                                                                                                                                                  |
| POST /requests/{request_id}/decision    | S | {decision,note?,minutes?} → 200 updated request row (exact fields in §7d) |
| POST /children/{child_id}/purge         | S                        | {password} → 200 (see §7b purge)                                                                                                                                                                 |
| POST /enroll                            | -                        | {code,fingerprint_hash,device_name} → 201 {device_id,child_id,access_token,access_expires_at,refresh_token,refresh_expires_at,server_public_key,policy}; bad code → 400 `invalid_pairing_code` |
| POST /token/refresh                     | -                        | {refresh_token} → {access_token,access_expires_at,refresh_expires_at}; revoked → 401 `device_revoked`, unknown or expired → 401 `invalid_token`                                                                                               |
| POST /heartbeat                         | D                        | §6 request → §6 response; updates last_seen_at / last_policy_version_seen, marks returned commands `delivered`, applies command_results                                                       |
| GET /policy                             | D                        | → signed Policy (latest for the device's child)                                                                                                                                                   |
| POST /events                            | D                        | EventBatch → 200 {accepted,duplicate} (§2 rules)                                                                                                                                                 |
| POST /requests                          | D                        | {kind,subject?} → 201 {request_id}                                                                                                                                                                |
| GET /requests                           | D                        | ?status= → the child's own requests incl. status, response_note                                                                                                                                   |
| POST /child-view/ticket                 | D                        | → 201 {url,expires_at}; one-time ticket, 60 s (see 7S3)                                                                                                                                           |
| WS /ws | D (Authorization header) | server pushes command or policy_changed messages; agent sends ack messages (exact shapes in §7d) |

Reports and changelog endpoints are defined later (dashboard step). The child-view ticket endpoint is defined in 7S3.


## 7S1. Amendments (v1.7, server track): category table and domain compile

- Table file: `common/data/categories.csv`, UTF-8, LF, header `domain,category,subdomains`. `domain` follows §1 (lowercase registrable domain), `category` is a Category value, `subdomains` is the literal `true` or `false`. At least 200 rows, no duplicate domain, all 6 categories used. The table is public data and contains no personal data.
- Group `inappropriate` contains ONLY simulated names `sim-inappropriate-01.test` to `sim-inappropriate-20.test` (reserved `.test` TLD). No real adult, gambling or violent domain may ever appear in the repository, not even as test data.
- Group `education` includes `tongdai111.vn` and `moet.gov.vn` (see 7S5).
- Compile (`server/app/services/categories.py`, function `compile_domains(category_actions, parent_rows)`): one row per table entry with `source: "default"` and `action = category_actions[category]`; rows with `source: "parent"` are kept verbatim and replace the default row of the same domain string. Output order: parent rows in their given order, then default rows sorted by domain. `category_actions` must contain all 6 categories (else ValueError).
- The compile runs on EVERY new policy version: version 1 at child creation, parent edits, request approvals and automatic re-issue (7S2). Any `web.domains` row with `source: "default"` that arrives from a parent request is discarded silently; duplicate parent domains are rejected with 422 `invalid_policy`.
- Audit: `policy_created` and `policy_updated` store in `old_value_json` and `new_value_json` only the top-level parts that changed (time, apps, web, always_allow). Inside `web`, `domains` is replaced by `parent_domains` (rows with source parent only). Default rows are never written to `audit_log`.
- Test data: `testdata/test_domains.csv`, header `domain,group,expected_action`, exactly 60 rows: education 20 (allow), entertainment 10 (allow), social 8 (block), games 7 (block), doh 5 (block), simulated 10 (block). The 5 doh rows are the `doh_block` hosts of §7b and are not in the table. Acceptance: 0 false positives on the 20 education rows, every expected-block row is blocked. The spec docx F2 mentions a set of 50 while its appendix lists 60: the 60 rows are the superset.
- Size: a policy body now carries more than 200 `web.domains` rows (about 20 to 30 KB). Wire shape is unchanged.

## 7S2. Amendments (v1.7, server track): automatic policy re-issue

- Trigger: inside the heartbeat handler, before the response is built, when the latest policy of the device's child has `expires_at - now < 7 days` (this includes an already expired policy). Threshold constant `REISSUE_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000`.
- Effect: a new version with unchanged parts (time, apps, web, always_allow; `web.domains` is recompiled per 7S1), new `policy_id`, `version + 1`, `issued_at = now`, `expires_at = now + 30 days`, signed as usual. `created_by = "system"`.
- Audit: action `policy_reissued`, actor_type `system`, actor_id `system`, same target as `policy_updated`. The child changelog (D2) lists only `policy_created` and `policy_updated`, never `policy_reissued`.
- No WebSocket push and no `policy_changed` message for a re-issue (this replaces the second bullet of 7f). The heartbeat that triggers it already returns the new `latest_policy_version`; other devices of the child see it at their next heartbeat and call GET /policy.
- Concurrency: the condition is re-checked inside the same transaction; a unique-version `IntegrityError` caused by a concurrent heartbeat is caught, the savepoint is rolled back and the heartbeat continues without error.
- `GET /children/{child_id}/policy/history` lists re-issued versions with `created_by: "system"`.

## 7S3. Amendments (v1.7, server track): child-view ticket and session

- `POST /child-view/ticket` [D]: no body. 201 `{"url": "<https url>", "expires_at": int}` (ms, now + 60 000). The url is built from the server setting `public_base_url` and contains the one-time ticket.
- The ticket is stateless (HMAC, contains child_id, device_id, exp, nonce) and single use: used nonces are kept in memory until expiry. No database table is added.
- Opening the url consumes the ticket, sets the cookie `ogk_child_view` (HttpOnly, Secure, SameSite=Lax, 30 minutes, signed with `token_secret`, same stateless style as the access token) and redirects to the child page. Each request with the cookie re-checks `devices.revoked_at` (revoked: the session is refused).
- Scope of the session: read-only data of that one child (own events summary, own requests, changelog of the policy shown to the child). It never reaches parent endpoints and is not a Role.
- The child's changelog shows the `audit_log` entries `policy_created` and `policy_updated` of that child's policy: time, who (actor type and display label), old and new values AND the IP address (until it is set to null after 90 days). This follows spec docx F4, which lists the IP in the log and lets the child view it.
- The child page offers the same reports as the parent dashboard (daily and weekly usage, top 10 apps, top 10 domains, blocked counts, requests), scoped to the child. Exact endpoint shapes are added with step D1/D2.

## 7S4. Amendments (v1.7, server track): heartbeat persistence

- From step D1 the server persists on the device row the values of the last heartbeat: `devices.quota_used_sec` (int or null), `devices.locked` (bool or null), `devices.agent_version` (str or null). All nullable; development databases are recreated.
- The agent always sends real values: `quota_used_sec` = seconds counted today (reset at local midnight of the policy `timezone`), `locked` = LOCKED state, `agent_version` = version string. The agent raises ValueError instead of sending None.
- "Today" in every report and on the dashboard means the local day in the policy `timezone`, the same day boundary the agent uses for its quota.

## 7S5. Amendments (v1.7, coordination with the agent track)

- Hard-coded exempt hosts in the agent (cannot be removed by any policy): `tongdai111.vn` (national child protection hotline 111 website) and `moet.gov.vn` (Ministry of Education and Training). Emergency phone numbers are not domains: the agent never touches telephone calls. A school portal is entered by the parent in `always_allow` (dashboard field "school portal"), so it can be edited by the parent; reports must say so.
- Transport: the server runs with TLS 1.2+ (self-signed CA allowed in the lab). The agent pins the SHA-256 of the SubjectPublicKeyInfo of the leaf certificate (64 lowercase hex), a list of pins is allowed, and trusts the given CA file. The agent reads `server_url`, `ca_file`, `pins` from its local `config.json` written by the installer and NEVER takes them from the server. Before opening a ticket url (7S3) the tray checks that its host equals the host of `server_url`.
- Offline: after `expires_at` (30 days without a new policy) the agent keeps every restriction, shows a stronger "not connected" notice, and never switches to allow-all. 30 days is a notification threshold, not a change of enforcement.
- The agent keeps the child's own acknowledgement (children from age 7) locally only (`kv["child_ack"]`); the server records only the parent's consent (`consent_pairing_code_created`, `device_enrolled`).

## 7S6. Amendments (v1.8, server track): system-issued versions and policy audit details

- `policies.created_by` has no foreign key to `parents`: it holds a parent_id or the literal `system` (7S2). Type and nullability are unchanged; development databases are recreated.
- Audit of `policy_created` / `policy_updated` (clarifies 7S1): for version 1 `old_value_json` is null and the new value holds all four parts. If no part changed, old and new are both `{}`. Parts are compared after replacing `web.domains` with `web.parent_domains`.
- `policy_reissued` has no old or new value.

## 7S7. Amendments (v1.9, server track): reports and heartbeat fields

- An approved unblock_site that replaces a parent domain rule keeps that rule's position.
- Heartbeat (7S4): every heartbeat stores `quota_used_sec`, `locked`, `agent_version` on the device row. The child-data purge sets `quota_used_sec` and `locked` to null.
- `GET /children/{child_id}/reports/summary` [S], query `period` = `day` (default) or `week`, `date` = `YYYY-MM-DD` (default: today). Days are local days in the timezone of the latest policy. `week` = the 7 days ending on `date`. Bad value: 422 `validation_error`.
- Response keys: `child_id`, `timezone`, `period`, `from_date`, `to_date`, `days`, `top_apps`, `top_domains`, `blocked`, `devices`.
  - `days`: one `{date, usage_sec}` per day, oldest first, zero days included. `usage_sec` = sum of `app_stop.duration_sec` over all devices of the child, by the local day of `ts`.
  - `top_apps`: at most 10 `{subject, duration_sec}` from app_stop in the range, largest first, ties by subject; zero totals omitted.
  - `top_domains`: at most 10 `{subject, count}` = number of domain_query events, largest first, ties by subject.
  - `blocked`: `{apps, domains}` = number of blocked_app and blocked_domain events.
  - `devices`: non-revoked devices, `{device_id, device_name, last_seen_at, quota_used_sec, locked, agent_version}`; `quota_used_sec` is null unless `last_seen_at` falls on the current local day.
- `GET /children/{child_id}/reports/requests` [S], query `limit` 1..100 (default 20), `offset` >= 0 (default 0). Response `{items, total, limit, offset}`, items shaped like the request rows of §7d, newest first.
- Known limitations: app time is foreground time and may differ from the quota counter; domain counts are throttled to one per 60 s per domain.

## 7S8. Amendments (v1.10, server track): child-view endpoints (details of 7S3)

- Setting `public_base_url` (default `https://localhost:8000`, from the environment like the other settings). Ticket url = `public_base_url` (no trailing slash) + `/api/v1/child-view/open?ticket=<ticket>`.
- Ticket and cookie are `b64u(json).b64u(HMAC-SHA256(token_secret, purpose + first_part))`. purpose is `ogk-child-ticket:` or `ogk-child-session:`, so neither can be used as the other or as an access token.
- `GET /child-view/open?ticket=` [-]: consumes the ticket, sets `ogk_child_view` (Path=/, Max-Age 1800, HttpOnly, SameSite=Lax, Secure per `cookie_secure`), answers 303 to `/child` (served in D5) with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Bad, expired or used ticket: 401 `invalid_ticket`.
- Child session endpoints, GET only. Missing, bad or expired cookie: 401 `invalid_session`. Revoked or deleted device: 401 `device_revoked`.
  - `/child-view/me` → `{display_name, timezone}`
  - `/child-view/reports/summary`: parameters and shape of 7S7, but each `devices` item holds only `device_name`, `last_seen_at`, `quota_used_sec`, `locked`.
  - `/child-view/reports/requests`: as 7S7.
  - `/child-view/policy` → `{version, issued_at, timezone, time, apps, category_actions, safesearch, parent_domains, always_allow}` of the latest policy.
  - `/child-view/changelog`, `limit` 1..100 (default 20), `offset` >= 0 → `{items, total, limit, offset}`, newest first. Items: `{ts, actor_type, actor_label, action, ip, old, new}`; only `policy_created` and `policy_updated` of that child. `actor_label` is `Phụ huynh` or `Hệ thống`. No actor_id, no email. `ip` is null after retention.
- Known limitation: used ticket nonces live in one process's memory; after a restart an unexpired ticket (at most 60 s) could be used again.

## 7S9. Amendments (v1.11, server track): parent dashboard

- Added allowed dependency: jinja2.
- Pages are served by the same FastAPI app, without the `/api/v1` prefix. Code in `server/app/web/`, templates in `dashboard/templates/`, static files in `dashboard/static/` served at `/static`.
- Pages are rendered by Jinja2 and use HTMX for partial updates. Writes go through the existing JSON API with the `X-CSRF-Token` header (token from GET /auth/me). No new write endpoints.
- No third-party requests: no CDN, no external fonts or images. HTMX is a local file `dashboard/static/htmx.min.js`.
- Every HTML response has `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`. No inline script or style.
- A parent page without a valid session answers 303 to `/login`.
- Pairing codes can be created in the dashboard only after the parent ticks a consent box (PRIVACY section 3, step 2).
- Pages must be usable on a phone browser. UI text is Vietnamese.

## 7S10. Amendments (v1.12, server track): parent audit log page

- `GET /audit?page=N` (page >= 1, default 1, 50 rows per page, newest first by ts then id). Parent session only; read only.
- A row belongs to a parent when ANY of these holds:
  - actor_type is `parent` and actor_id is the parent_id;
  - target_type is `parent` and target_id is the parent_id;
  - target_type is `child` and target_id is one of the parent's children;
  - target_type is `device` and target_id is a device of one of those children;
  - target_type is `policy` and target_id is the policy_id (as text) of a policy of one of those children.
- Rows with target_id `unknown` (failed login with an unknown email) belong to nobody.
- Shown per row: time, actor type label, action, target type, IP (may be empty), old and new values.
- Known limitation: a `device_enrolled` row disappears from the page after its revoked device is deleted by retention (the row stays in the table).

## 7S11. Amendments (v1.13, server track): child pages

- Pages: `GET /child` (query `period` = day or week, default day), `GET /child/rules`, `GET /child/changes?page=N`. Templates in `dashboard/templates/child/`.
- They use ONLY the child session cookie of 7S3 (never the parent session) and are read only. The same device checks as the child endpoints apply.
- Without a valid session (or revoked device): status 401 with a friendly HTML page that says to open the page again from the tray icon. No redirect to the parent login.
- Same security headers and restrictions as 7S9. Child pages show no parent navigation.
- Simple Vietnamese addressed to the child, with locally drawn illustrations (inline SVG, original, no external images).