# OpenGuard Kids — CONTRACT v1.4 (single source of truth)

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
  - Role (parent accounts): parent, admin   (child-view is a device-token scope, not an account)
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
- `always_allow` only ADDS to the hard-coded exempt list inside the agent (school portal, 111, emergency) — it can never remove from it.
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
- Default policy (6_11): quota weekday 90 / weekend 120 min; schedule every day allowed 07:00–21:00 (slots 14..41 → "0"*14+"1"*28+"0"*6); group_budget_min {"games":45}; warn [10,5,1]; grace 60; idle 300; apps blocklist with no rules; category_actions: education allow, entertainment allow, social block, games block, inappropriate block, uncategorized allow; safesearch true; doh_block [dns.google, cloudflare-dns.com, mozilla.cloudflare-dns.com, dns.quad9.net, doh.opendns.com]; web.domains [] until the category table exists (Step 4); always_allow []; expires_at = issued_at + 30 days (automatic re-issue is deferred).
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
- Heartbeat: quota_used_sec, locked, agent_version are accepted but not persisted in v1. It updates devices.last_seen_at and last_policy_version_seen.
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
| POST /requests/{request_id}/decision    | S                        | {decision,note?,minutes?} → 200 updated request row (exact fields in §7d)                                                                                                                        |
| POST /children/{child_id}/purge         | S                        | {password} → 200 (see §7b purge)                                                                                                                                                                 |
| POST /enroll                            | -                        | {code,fingerprint_hash,device_name} → 201 {device_id,child_id,access_token,access_expires_at,refresh_token,refresh_expires_at,server_public_key,policy}; bad code → 400 `invalid_pairing_code` |
| POST /token/refresh                     | -                        | {refresh_token} → {access_token,access_expires_at,refresh_expires_at}; bad → 401 `invalid_token`                                                                                               |
| POST /heartbeat                         | D                        | §6 request → §6 response; updates last_seen_at / last_policy_version_seen, marks returned commands `delivered`, applies command_results                                                       |
| GET /policy                             | D                        | → signed Policy (latest for the device's child)                                                                                                                                                   |
| POST /events                            | D                        | EventBatch → 200 {accepted,duplicate} (§2 rules)                                                                                                                                                 |
| POST /requests                          | D                        | {kind,subject?} → 201 {request_id}                                                                                                                                                                |
| GET /requests                           | D                        | ?status= → the child's own requests incl. status, response_note                                                                                                                                   |
| WS /ws                                  | D (Authorization header) | server pushes command or policy_changed messages; agent sends ack messages (exact shapes in §7d)                                                                                                  |

Reports and changelog endpoints are defined later (dashboard step

# OpenGuard Kids — CONTRACT v1.4 (single source of truth)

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
  - Role (parent accounts): parent, admin   (child-view is a device-token scope, not an account)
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
- `always_allow` only ADDS to the hard-coded exempt list inside the agent (school portal, 111, emergency) — it can never remove from it.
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
- Default policy (6_11): quota weekday 90 / weekend 120 min; schedule every day allowed 07:00–21:00 (slots 14..41 → "0"*14+"1"*28+"0"*6); group_budget_min {"games":45}; warn [10,5,1]; grace 60; idle 300; apps blocklist with no rules; category_actions: education allow, entertainment allow, social block, games block, inappropriate block, uncategorized allow; safesearch true; doh_block [dns.google, cloudflare-dns.com, mozilla.cloudflare-dns.com, dns.quad9.net, doh.opendns.com]; web.domains [] until the category table exists (Step 4); always_allow []; expires_at = issued_at + 30 days (automatic re-issue is deferred).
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
- Heartbeat: quota_used_sec, locked, agent_version are accepted but not persisted in v1. It updates devices.last_seen_at and last_policy_version_seen.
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
| POST /requests/{request_id}/decision    | S                        | {decision,note?,minutes?} → 200 updated request row (exact fields in §7d)                                                                                                                        |
| POST /children/{child_id}/purge         | S                        | {password} → 200 (see §7b purge)                                                                                                                                                                 |
| POST /enroll                            | -                        | {code,fingerprint_hash,device_name} → 201 {device_id,child_id,access_token,access_expires_at,refresh_token,refresh_expires_at,server_public_key,policy}; bad code → 400 `invalid_pairing_code` |
| POST /token/refresh                     | -                        | {refresh_token} → {access_token,access_expires_at,refresh_expires_at}; bad → 401 `invalid_token`                                                                                               |
| POST /heartbeat                         | D                        | §6 request → §6 response; updates last_seen_at / last_policy_version_seen, marks returned commands `delivered`, applies command_results                                                       |
| GET /policy                             | D                        | → signed Policy (latest for the device's child)                                                                                                                                                   |
| POST /events                            | D                        | EventBatch → 200 {accepted,duplicate} (§2 rules)                                                                                                                                                 |
| POST /requests                          | D                        | {kind,subject?} → 201 {request_id}                                                                                                                                                                |
| GET /requests                           | D                        | ?status= → the child's own requests incl. status, response_note                                                                                                                                   |
| WS /ws                                  | D (Authorization header) | server pushes command or policy_changed messages; agent sends ack messages (exact shapes in §7d)                                                                                                  |

Reports and changelog endpoints are defined later (dashboard step

# OpenGuard Kids — CONTRACT v1.0 (single source of truth, FROZEN)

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
  - Role (parent accounts): parent, admin   (child-view is a device-token scope, not an account)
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
- `always_allow` only ADDS to the hard-coded exempt list inside the agent (school portal, 111, emergency) — it can never remove from it.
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
- Response: `{latest_policy_version:int, commands:[Command]}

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
- Default policy (6_11): quota weekday 90 / weekend 120 min; schedule every day allowed 07:00–21:00 (slots 14..41 → "0"*14+"1"*28+"0"*6); group_budget_min {"games":45}; warn [10,5,1]; grace 60; idle 300; apps blocklist with no rules; category_actions: education allow, entertainment allow, social block, games block, inappropriate block, uncategorized allow; safesearch true; doh_block [dns.google, cloudflare-dns.com, mozilla.cloudflare-dns.com, dns.quad9.net, doh.opendns.com]; web.domains [] until the category table exists (Step 4); always_allow []; expires_at = issued_at + 30 days (automatic re-issue is deferred).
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
- Heartbeat: quota_used_sec, locked, agent_version are accepted but not persisted in v1. It updates devices.last_seen_at and last_policy_version_seen.
- Events, check order: (1) hash = batch_content_hash([to_wire(e) for e in batch.events]); (2) batch_id already stored: other device or different hash → 409 `batch_conflict`, same → 200 {accepted:n, duplicate:true}; (3) every event.device_id == token device (422 `device_id_mismatch`), event.child_id == device's child (422 `child_id_mismatch`), policy_id exists AND belongs to that child (422 `unknown_policy_id`); (4) insert all events + the ingested_batches row in ONE transaction. Any failure stores nothing.
- Child requests: more_time requires subject null; unblock_site requires subject (an exe name if it ends with ".exe", else a domain; same syntax rules as §1, else 422). Decision only on pending requests (else 409 `already_decided`). approved more_time → add_time command (minutes default 15, 1..120) to the requesting device. approved unblock_site → new policy version: domain → replace-or-add DomainRule {domain, category "uncategorized", action "allow", subdomains true, source "parent"}; exe in blocklist mode → remove rules with that name; in allowlist mode → add AppRule {rule_id new uuid4, name, sha256 null, category "uncategorized", action "allow", source "parent"}. denied → status only. Both set decided_at, decided_by, response_note and write audit "request_decided". Device GET /requests lists the requests of the device's child.
- PUT policy body: any non-empty subset of {time, apps, web, always_allow}; invalid → 422 `invalid_policy`. After a new policy version the server sends {"type":"policy_changed","version":n} to every non-revoked device of the child (best-effort).
- Purge: POST /children/{child_id}/purge {password}; wrong password → 401 `invalid_credentials` + audit "purge_denied"; procedure per §7b.
- Retention values come from PRIVACY.md; run via `python -m app.jobs.retention` (scheduled externally); function `run_retention(session, now_ms) -> dict[str, int]`.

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
| POST /requests/{request_id}/decision    | S                        | {decision:"approved"                                                                                                                                                                               |
| POST /children/{child_id}/purge         | S                        | {password} → 200 (see §7b purge)                                                                                                                                                                 |
| POST /enroll                            | -                        | {code,fingerprint_hash,device_name} → 201 {device_id,child_id,access_token,access_expires_at,refresh_token,refresh_expires_at,server_public_key,policy}; bad code → 400 `invalid_pairing_code` |
| POST /token/refresh                     | -                        | {refresh_token} → {access_token,access_expires_at,refresh_expires_at}; bad → 401 `invalid_token`                                                                                               |
| POST /heartbeat                         | D                        | §6 request → §6 response; updates last_seen_at / last_policy_version_seen, marks returned commands `delivered`, applies command_results                                                       |
| GET /policy                             | D                        | → signed Policy (latest for the device's child)                                                                                                                                                   |
| POST /events                            | D                        | EventBatch → 200 {accepted,duplicate} (§2 rules)                                                                                                                                                 |
| POST /requests                          | D                        | {kind,subject?} → 201 {request_id}                                                                                                                                                                |
| GET /requests                           | D                        | ?status= → the child's own requests incl. status, response_note                                                                                                                                   |
| WS /ws                                  | D (Authorization header) | server→agent `{"type":"command","command":Command}` or `{"type":"policy_changed","version":n}`; agent→server `{"type":"ack","command_id":..,"status":"applied                                |

Reports and changelog endpoints are defined later (dashboard step).
