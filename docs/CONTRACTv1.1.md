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
