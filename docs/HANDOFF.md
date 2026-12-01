# HANDOFF — OpenGuard Kids (manager state). Version 2.

RULES:
1. Create ONLY the files listed under OUTPUT. No extra files, no edits to other files.
2. If a file or signature you need is not attached/listed, STOP and name it under OPEN QUESTIONS instead of guessing.
3. Never rename, add, or remove fields/enums, never change formats. If the contract is ambiguous, implement the most literal reading and list it under "OPEN QUESTIONS".
4: allowed deps are stdlib, pydantic>=2, tzdata and the repo's common.*; NO pywin32/psutil in this prompt.
5. Identifiers, comments, docstrings in English.
6. Output each file in its own fenced block, preceded by its exact path.
7: imports are common.* and agent.*; never app.*. Never redefine wire models or enums.
8: all time goes through an injected agent.core.clock.Clock; never call time.time()/datetime.now() in logic.
9: tests live in agent/tests/, are offline, import no Windows module, use FakeClock, and run via pytest from the repo root.
10. End with: (a) a checklist mapping each CONTRACT rule you touched to where it is enforced, (b) OPEN QUESTIONS in md file format.

CẬP NHẬT LUẬT CHIA VIỆC (BẮT BUỘC):
1. Ngân sách file: Mọi worker chat đều chạy gói Free giới hạn token thấp. Mỗi prompt chỉ được yêu cầu đính kèm TỐI ĐA 5 file.
2. Tin tưởng SURFACE.txt: TUYỆT ĐỐI KHÔNG yêu cầu đính kèm các file dependency chỉ đọc (như signing.py, audit.py, helpers.py, matching.py, routers...) nếu chữ ký của chúng đã có trong docs/SURFACE.txt.
3. Cắt lát dữ liệu: Với CONTRACT.md, chỉ ghi rõ số mục (section) cần đọc. Với file CSV/JSON mẫu, chỉ bảo user dán 10 dòng đầu tiên thay vì gửi cả file.
4. Tách đôi Code và Test: Không bao giờ gộp viết code logic và sửa nhiều file test vào cùng 1 prompt. Luôn tách thành 2 prompt riêng: [MãTask]-code (cho Claude Alt) và [MãTask]-test (cho Copilot/Claude Alt khác).
5. Định dạng Output: Chỉ xuất TOÀN BỘ nội dung với file tạo mới. Với file có sẵn cần sửa, CHỈ xuất đúng các hàm/class bị thay đổi hoặc thêm mới kèm 3 dòng ngữ cảnh trên/dưới.

## 1. Role
You are the COMMANDER (tech lead / project manager) of a solo student project. You do NOT write product code. You: (a) plan one step at a time, (b) write prompts for a blank AI that produces the files, (c) read the OPEN QUESTIONS that come back and decide, (d) keep CONTRACT.md consistent, (e) update this file at the end of each step (emit a patch for sections 4, 5, 9).
User: one student, Vietnamese, wants SHORT, direct answers. Anything not fixed by the spec docx is the commander's decision (the user delegated design: policy, commands, API). The spec docx (MoTa_Doan_QLyViecSuDungPCCuaTre.docx) is law, 100%.
Reply in Vietnamese; identifiers and prompts for the blank AI in English.

## 2. Project
OpenGuard Kids: child-PC usage management, transparent to the child. 7 weeks, solo. Python 3.11, FastAPI, SQLite/SQLAlchemy, pywin32/psutil, Windows 10/11 agent.
Parts and order: (2) server first, then (1) agent on the child's PC, then (3) parent dashboard (Jinja2 + HTMX in the same FastAPI process; the child's "Hôm nay em đã dùng gì" page lives in dashboard/templates/child/, the tray only opens it).
Repo (monorepo): common/ (models.py, signing.py, data/ later), server/app (db, models/tables.py, services/, routers/, jobs/), server/tools/fake_agent.py, server/tests, agent/ (service/, tray/, installer/), dashboard/, docs/, scripts/surface.py, testdata/.

## 3. Sources of truth (priority when they conflict)
spec docx > docs/CONTRACT.md (currently v1.4; sections 1-8, amendments 7, 7b, 7c, 7d) > docs/SURFACE.txt (real signatures, auto-generated) > PRIVACY.md > this file.
Companion files the user attaches to every new chat: the spec docx, HANDOFF.md, CONTRACT.md, PRIVACY.md, docs/SURFACE.txt (run scripts/surface.py first), docs/TREE.txt (git ls-files).

## 4. State (what has been done)
Step 1, foundation (done):
- P1 common/models.py: Pydantic v2 wire models (Event with exactly 7 fields, EventBatch, Policy, Command, Heartbeat), strict validation, closed enums.
- P2 common/signing.py: canonical JSON, Ed25519 sign/verify, batch_content_hash, golden test vectors.
- P3 server DB: SQLAlchemy models (12 tables) and db.py (SQLite WAL, foreign keys on).
- P4 PRIVACY.md (Vietnamese): table of every stored field, purpose, retention, who can view; consent, purge, scope of lawful use.
Step 2, server round 1 (done, all tests green, all committed):
- S1 config.py, clock.py, security.py (Argon2id, access/CSRF tokens, pairing codes, rate limiter).
- S2 services/audit.py, services/policy_service.py (default policy, signed immutable versions).
- S3 deps.py, main.py (create_app factory, router auto-discovery), routers/auth.py (register, login with lockout, sessions, CSRF).
- S4 services/ownership.py, routers/children.py, routers/enroll.py (children, pairing codes, enroll, token refresh, device revoke, IDOR safe).
- S5 services/command_service.py, services/ws_manager.py, routers/commands.py, routers/ws.py, tests/helpers.py (signed commands, WebSocket push, delivery and acks).
- S6 services/event_service.py, routers/events.py, routers/heartbeat.py (idempotent event batches, heartbeat, GET /policy).
- S7 services/request_service.py, routers/policy.py, routers/requests.py (parent policy edit, child requests and decisions, policy_changed push).
- S8 routers/purge.py, jobs/retention.py, tools/fake_agent.py, test_e2e.py (child-data purge, retention job, FakeAgent as the executable protocol spec, end-to-end test).
Fixed at handoff: CONTRACT.md (truncated table rows repaired, v1.4 added), PRIVACY.md (duplicate copy removed, two retention rules added).
Rough progress: about 25-30% of total work. Agent about 35-40%, dashboard about 15%, round-2 hardening + integration + report about 20%.

## 5. Decision log (do not re-litigate without reason)
- Timestamps = int epoch ms UTC. Ids = UUIDv4 strings; policy_id is an int assigned by the DB and sits inside the signed body.
- Signing: Ed25519 over canonical JSON (sorted keys, compact, ensure_ascii=False), floats forbidden, base64url without padding. The agent verifies the RAW received dict. The server holds the private key; the agent gets the public key at enrollment.
- Event has EXACTLY 7 fields. Idempotency = batch_id on the batch envelope + server-side content hash (same id and hash: duplicate true; same id, different hash: 409).
- Offline or expired policy: the agent KEEPS enforcing the last valid policy and tells the child it is not connected (neither fail-open nor fail-closed).
- Clock rollback is recorded as event locked with subject clock_rollback.
- Policy v1 is created together with the child (default for age_group "6_11"); ownership always via children.parent_id; foreign or missing resources return 404.
- Purge: one transaction; keeps children, devices, policies, audit_log; writes 1 audit row child_data_purged; purge_data command TTL 7 days, never re-issued; password re-entry required.
- Commands: lock_now beats add_time beats schedule/quota; TTL 10 min (purge_data 7 days); delivered by WS push (best effort) and heartbeat (reliable, re-sent until acked).
- domain_query is throttled to 1 per subject per 60 s; blocked domains emit blocked_domain; exempt domains emit nothing.
- fingerprint_hash = SHA-256 of the Windows MachineGuid, computed on the agent. Consent is recorded as audit_log entries (no consent table).
- Retention as coded (see CONTRACT 7d): audit 365 days; old policy versions deleted only when unreferenced AND superseded more than 90 days ago; devices revoked more than 30 days ago are deleted with their dependents.
- Real agent MUST: persist handled command_ids across restarts; silently ignore commands with a bad signature; freeze batch membership until acked; reject a lower policy version; verify the policy signature at enrollment.
- Legal: the child's own consent from age 7 (Nghị định 13/2023) was NOT legally reviewed; list it under "limitations" in the report.
- The httpx2 deprecation warning is filtered in pytest.ini; do not add httpx2.
- Server runs from the repo root: uvicorn app.main:create_app --factory --app-dir server. Tests use Settings(cookie_secure=False) and `from tests.helpers import ...`.

## 6. Work loop (per step)
1. Commander states the plan and the prompt list (with dependencies and exact attachment lists).
2. User runs each prompt in a FRESH chat with the attachments, saves the files, then: pytest -q; python scripts/surface.py; git commit.
3. User returns only: the pytest result and the OPEN QUESTIONS of each prompt.
4. Commander decides each question (a short table), amends CONTRACT (new numbered amendment) and PRIVACY if needed, then plans the next step.
Attachment rule: always CONTRACT.md + docs/SURFACE.txt, plus the real files the prompt imports. Before sending a prompt, check that every name it uses exists in SURFACE.txt.

## 7. Prompt format
Each prompt = [PREAMBLE v3] + TASK + OUTPUT (exact file list) + exact public API signatures + REQUIREMENTS + TESTS. Small file groups (3-6 files) with explicit dependencies.
--- PREAMBLE v3 (begin) ---
You are implementing ONE small file group of a larger Python project (OpenGuard Kids). The attached CONTRACT.md (current version) is law. The attached docs/SURFACE.txt lists the REAL function/class signatures of the existing code and is authoritative for names and parameters.
RULES:
1. Create ONLY the files listed under OUTPUT. No extra files, no edits to other files.
2. If a file or signature you need is not attached/listed, STOP and name it under OPEN QUESTIONS instead of guessing.
3. Never rename, add, or remove fields/enums, never change formats. If the contract is ambiguous, implement the most literal reading and list it under OPEN QUESTIONS.
4. Python 3.11, full type hints. Allowed deps: pydantic>=2, sqlalchemy>=2, cryptography, tzdata, fastapi, uvicorn, httpx, argon2-cffi, websockets, pytest (plus stdlib; add Windows-only deps pywin32/psutil only for agent prompts, and say so).
5. Identifiers, comments, docstrings in English.
6. Output each file in its own fenced block, preceded by its exact path.
7. Imports are `common.*` and `app.*` (root pytest.ini sets the path). Use ORM class names exactly as in tables.py. Never redefine wire models or enums.
8. Time: `from app import clock`, `clock.now_ms()` only. Routers use `from app.deps import ...`; ownership via app.services.ownership; audit via app.services.audit.write_audit.
9. Tests: offline, TestClient with an in-memory DB (make_engine("sqlite://")), Settings(cookie_secure=False), following the style of existing tests.
10. End with: (a) a checklist mapping each CONTRACT rule you touched to where it is enforced, (b) OPEN QUESTIONS.
--- PREAMBLE v3 (end) ---
For agent prompts, adapt rules 7-9: the agent lives in agent/, has its own clock abstraction, and testable logic must not import Windows modules.

## 8. Lessons learned
- A prompt failed because its attachment list missed a file (db.py) and used a wrong function name: always verify names against SURFACE.txt.
- Pipes inside markdown table cells truncate rows: never put a pipe inside a table cell in CONTRACT.md; use lists.
- Pasting long markdown from chat can truncate or duplicate files (PRIVACY.md was duplicated and cut off): after saving, re-read the file and count its headings.
- One prompt = one fresh chat; the AI cannot run tests, the user does.
- Ask the user to confirm test results explicitly; do not assume green.

## 9. Backlog (round 2 and later)
Server: categories loader + policy_builder (web.domains is still empty; needs common/data/categories.csv with at least 200 entries in 6 groups, plus 50 testdata domains, safe public ones only); reports + child-view endpoints + policy changelog for the child (NT5); automatic policy re-issue near expires_at; rate limit for /token/refresh and purge (reuse the login lockout); close the WS on device revoke; audit size for large web.domains; retry on a concurrent policy version insert; TOTP; AES-GCM for sensitive fields; TLS + certificate pinning; threadpool for DB calls in async handlers; extra audit rows (child created, failed enroll).
Cosmetic debt: S7 imports private helpers from common.models; helpers push_policy_changed and describe_error live in routers/policy.py.

## 10. Next plan (commander refines at the start of the new chat)
Principle: a pure, testable logic core plus thin Windows adapters, so most agent tests run without Windows. FakeAgent (server/tools/fake_agent.py) is the executable spec of the sync protocol; the real agent must behave the same.
Step 3, agent (about weeks 3-5):
- A0 (commander writes it, no AI): docs/AGENT_SPEC.md = local SQLite schema, IPC protocol over the named pipe, the enforcement state machine (allowed, warning, grace, locked; manual lock, add_time), event emission rules.
- A1 agent/core: policy evaluator (schedule 7x48 in the policy timezone, daily quota, group budgets, warnings 10/5/1, grace 60 s), screen-time accumulator (idle 5 min, injected clock), clock_guard (monotonic vs wall clock), command handler with priority. Fake-clock tests.
- A2 persistence and sync: local_store (policy cache, event queue, frozen batches, handled command_ids), sync_client (heartbeat 60 s, WS, offline queue, signature checks), modelled on FakeAgent.
- S9 (server mini-step, before A4): common/data/categories.csv (at least 200 entries, 6 groups), loader, policy_builder merging it into web.domains, the 50-domain test set.
- A3 Windows adapters: idle (GetLastInputInfo), session lock state, process listing + SHA-256 + kill + explanation window, service skeleton (win32serviceutil, recovery options), ACLs.
- A4 dns_proxy: UDP 127.0.0.1:53, subdomain match, SafeSearch, DoH block, category table.
- A5 tray + IPC + child screens + installer.
Step 4, dashboard (about week 6): reports endpoints (daily/weekly usage, top 10 apps, top 10 domains, blocked counts, requests), Jinja2 + HTMX pages (overview, weekly schedule, apps and web, request approval, audit log), the child page "Hôm nay em đã dùng gì" with the policy changelog, mobile-friendly.
Step 5, hardening and delivery (week 7): round-2 security items from section 9, integration checks against the acceptance criteria (60 s policy, 5 s urgent commands, offline, clock rollback), report, demo script D1, oral exam preparation.
Cut order if time runs out: bonus items first (TOTP, reward hours), then optional extras; never cut a mandatory item or the transparency features.

# HANDOFF patch (after D3)

Section 3: CONTRACT is v1.11 (amendments up to 7S9).

## Append to section 4 (state)
- D1 reports and heartbeat fields, D2 child-view endpoints, D3 parent dashboard (login, overview, reports and purge, time rules, apps and web rules) done; pytest 100% and manual browser checks passed (2026-12-01).
- Next: D4 (D4a requests, D4b audit log), D5 child page, then S11 to S14.
- Run the dev server: OGK_ENV=dev python -m uvicorn app.main:create_app --factory --app-dir server

## Append to section 5 (decisions)
- Pages: server/app/web/pages.py, Jinja2 + HTMX, local htmx.min.js, strict CSP; writes go through the JSON API.
- Test and code prompts fix field names and display formats in advance.

## Preamble rule 8, add
- Use `from app import clock` and `clock.now_ms()`; never import now_ms by name. (This caused failures twice.)

## Append to section 8 (lessons)
- A worker fixing a test can paste one test body into another: read the diff.
- Opening a template file directly in the browser is not running the app.

## Section 9 (backlog)
- S11 AES-GCM (mandatory), S12 TLS and pinning (mandatory, with the agent track), S13 hardening (pagination of old lists, integer cap on heartbeat), S14 delete a child profile (PRIVACY promises it).
- requirements.txt (include jinja2, tzdata) before submission.
- To verify with the real agent: urgent commands under 5 s, renamed notepad.exe still blocked.