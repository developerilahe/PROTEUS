# CP5.4 — Implementation Readiness Report

**Date:** 2026-11-24 (updated with design resolution)  
**Decision:** **B — CP5.4 DESIGN RESOLVED WITH DOCUMENTED CONDITIONS**  
**Mode:** Readiness/design resolution only. No implementation, no tests modified, no migrations, no Neon writes, no app/frontend/config changes.

## 1. Repository baseline

- **Repo/branch/HEAD:** `C:\Users\hm\PROTEUS`, `main`, `bc245cd`
- **Worktree:** dirty/untracked pre-existing changes preserved; no commit/push/reset/stash/amend.
- **Alembic head (repo):** `0008_cp53_quota_admission`
- **Relevant migrations present:** `0006_ai_usage_quotas_rate_limits.py` (creates `ai_idempotency_records`, cleanup function, RLS/grants), `0007_cp52_ledger_rls_isolation.py`, `0008_cp53_quota_admission.py`
- **Current runtime DB baseline:** Neon dev PG18/Alembic 0008 (authoritative dev), local PG16 preserved for recovery.

## 2. CP5.3 closure confirmation

- Owner explicitly approved CP5.3 formal closure with accepted limitations F-001, F-002, C-003, C-004 (2026-11-24).
- Independent review: **B — CP5.3 ACCEPTED WITH DOCUMENTED LIMITATIONS** (`CP5_3_INDEPENDENT_ACCEPTANCE_REVIEW.md`).
- Formal closure: **CP5.3 — FORMALLY CLOSED WITH ACCEPTED LIMITATIONS** (`CP5_3_FORMAL_CLOSURE_REPORT.md`).
- Evidence: `tests/test_cp53_quotas.py` 75 passed, 0 failed on disposable PG16 (recorded; not re-run in this readiness task).

## 3. Authoritative CP5.4 specification references

Primary: `docs/architecture/CP5_IMPLEMENTATION_SPEC.md`

| Ref | Topic | Readiness note |
|---|---|---|
| §30 CP5.4 | Checkpoint scope, dependencies (CP5.3), tasks, acceptance, tests, security, rollback, DoD | Depends on CP5.3; 20-case matrix on real PG16; fresh tx retries; success only after COMMIT |
| §3.9 | `ai_idempotency_records` schema, no FK to `ai_usage_events`, TTL/key policy, optional key in MVP | Table exists in 0006; key optional; no response replay |
| §3.9.1 | Atomic reservation algorithm, strict expiry, canonical T1-T6 predicate, behavior contract, lock order, invariants, 20-case matrix | Core implementation contract; must be textually identical predicate in reservation/cleanup |
| §3.9.2 | Cleanup safety, race analysis, SKIP LOCKED not sufficient | Cleanup function exists in 0006; must be verified against canonical predicate/lock order |
| §27.3 | Bounded retries / fresh complete transactions | G10; each retry fresh complete tx |
| §11 | Key lifecycle in API | CP5.4 task includes key lifecycle in API; CP5.6/7 carry frontend/contract details |
| G8-G10 | Acceptance gates | G8 all 20 cases on real PG16 + reservation-before-event/no-FK; G9 active never reused, only T1-T6 reusable, N1-N6 preserved, missing quarantined; G10 bounded retries (<=3), fresh complete tx, success only after COMMIT, stale results never reused |

Cross-cutting: §5.3.1 state model, §10 definer/RLS, §27 admission tx, §14 tests, §31 gates.

## 4. Existing code and schema inventory

| Component | Current state | CP5.4 gap evidence |
|---|---|---|
| `ai_idempotency_records` table | Present in 0006: id, org_id, user_id, idempotency_key_hash char(64), request_id uuid, previous_request_id uuid null, created_at, expires_at; unique(org,user,hash); checks; indexes expires_at/request_id; no FK to ai_usage_events | Schema largely matches §3.9. Missing: reservation function/DB procedure implementing 3.9.1; column/index/constraint review against spec needed. |
| Idempotency cleanup definer | Present in 0006: `cleanup_ai_idempotency_records(p_org_id,p_batch)` SECURITY DEFINER, proteus_maint-only, batch 1..100, strict expiry, T1-T6 predicate, SKIP LOCKED, tenant-scoped. Grants to proteus_maint/proteus_cp5_idempotency_fn_owner. | Predicate appears aligned with T1-T6 text; must be audited for exact textual/semantic parity with 3.9.1 canonical predicate and lock-order/race expectations. |
| RLS/policies | 0006 enables+forces RLS on `ai_idempotency_records`; app select/insert/update policies scoped by org/user; idemp cleanup fn-owner policies; app DELETE revoked. | Reservation path will need appropriate definer/app privileges; 3.9.1 algorithm requires row locks and atomic insert/update - likely SECURITY DEFINER or carefully scoped app-accessible function. |
| App AI endpoints | `app.py` has `/api/ai/explain-domain`, `/api/ai/assistant`; catches QuotaExceeded/AccountingError/AiAnalystError; uses `get_ai_ledger`. No `Idempotency-Key` header parsing/validation. | Need key lifecycle: optional key, format validation 8-128 printable ASCII, hash, org/user scope, 400 on invalid, new logical submission new key/retry same key semantics per API contract. |
| `persistence/ai_deps.py` | Builds `UsageLedger`, commits auth tx before provider I/O. | Must integrate idempotency reservation before admission/provider I/O per §27.1 ordering. |
| `persistence/ai_usage.py` | Admission/reservation/finalization logic; no idempotency awareness. | Must wire idempotency reservation outcome; prevent quota/provider side effects when reserved!=true; handle conflict/preserve outcomes. |
| `db/models.py` | `AiIdempotencyRecord` model present. | May need minor model alignment only if schema changes; avoid unnecessary change. |
| Tests | `tests/test_cp53_quotas.py` exists; no CP5.4 idempotency test file found. | Need full G8 20-case matrix + concurrency/race/cleanup tests on real PG16. |

## 5. Requirement-to-code matrix

| Requirement | Spec | Existing code/schema | Status | Gap / action |
|---|---|---|---|---|
| Optional Idempotency-Key; invalid format 400 before reservation | §3.9, §12 | None in app/ai_deps | Missing | Parse/validate header; 400 for bad format/length; accept absent key as new logical request |
| SHA-256 hash, scoped by org/user, raw key never stored | §3.9 | Column `idempotency_key_hash` exists | Partial | Implement hashing/normalization; never log/store raw key |
| Atomic reservation, no app-level SELECT-then-INSERT | §3.9.1 | No reservation function/logic | Missing | Implement 3.9.1 as DB definer or transactional SQL with exact behavior |
| Strict expiry `expires_at < clock_timestamp()`; equality active conflict | §3.9.1 | Cleanup uses strict `<`; reservation missing | Partial | Reservation must enforce same rule |
| Canonical T1-T6 predicate identical in reservation and cleanup | §3.9.1, 3.9.2 | Cleanup has T1-T6-like predicate | Needs audit | Verify text/semantic parity; add shared test/assertion |
| N1-N6 preserved; missing event quarantined | §3.9.1, G9 | Cleanup preserves by omission | Partial | Reservation must return preserve_unresolved/preserve_missing_event; no reuse |
| `reserved=true` only on authoritative RETURNING row | §3.9.1 | Missing | Missing | Enforce in caller; fail closed otherwise |
| No admission/quota/attempt/provider call unless reserved==true | §3.9.1 invariants | Missing integration | Missing | Gate ledger.admit/start_attempt/provider path |
| Lock order idempotency row then usage event | §3.9.1 concurrency | Cleanup locks idempotency row; joins event | Needs audit | Reservation must follow compatible order; reconciliation/cleanup interactions tested |
| 20-case matrix on real PG16 | G8 | No tests | Missing | Add disposable PG16 concurrency tests |
| Bounded retries (<=3), fresh complete tx, success only after COMMIT | G10, §27.3 | Some retry logic exists in admission; idempotency retries unspecified | Needs audit/implementation | Ensure reservation/admission retries follow spec; no stale result reuse |
| Reservation-before-event ordering, no FK errors | §3.9, G8 | Table has no request_id FK by design | Partial | Confirm admission flow creates/reserves before event insert as spec requires |
| Cleanup/reservation race safety | §3.9.2 | Cleanup exists | Needs audit | Verify SKIP LOCKED + predicate + lock order; tests for case 19/20 |
| 409 conflict for active/unresolved; no replay | §3.9.1 contract | None | Missing | Map outcomes to HTTP 409/503/400 as appropriate; preserve `{"detail":"..."}` |
| Tenant isolation/RLS/FORCE RLS | §10, §3.9.1 | Table RLS exists | Partial | Verify reservation definer grants/policies/search_path/tenant context |
| Observability/metrics | §30/ops | Not inspected deeply | Unknown | Add idempotency conflict/reuse/preserve metrics with no sensitive key material |

## 6. Missing functionality

1. **Idempotency key API contract:** optional header, format validation, 400 before reservation, no raw key persistence/logging.
2. **Reservation implementation:** atomic 3.9.1 algorithm (insert winner, conflict re-read, classify, strict expiry, independent T1-T6 check, atomic replacement, fail-closed).
3. **Ledger/app integration:** idempotency reservation before quota admission/provider I/O; map outcomes to 409/conflict or preserved-unresolved errors; ensure no side effects on reserved!=true.
4. **Response/replay semantics:** spec says "AI output is never stored; duplicates never replay responses" and 409 conflict on active - confirm exact client contract for completed duplicates within TTL (409 with stable detail, no body replay).
5. **Cleanup parity audit:** ensure 0006 cleanup function exactly matches canonical T1-T6 predicate and lock-order expectations.
6. **Definer/privilege review:** if new reservation definer added, apply least-privilege, search_path, REVOKE/GRANT, role ownership pattern.
7. **Tests:** G8 20-case matrix, G9/G10, API contract, concurrency/races, cleanup race, reconciliation/finalization race.

## 7. Concurrency/failure scenario matrix

| # | Scenario | Required behavior (spec) | Existing behavior | Missing | DB effects | Quota effects | Provider-call effects | Required tests |
|---|---|---|---|---|---|---|---|---|
| 1 | First request, new key | Reserve, proceed admission | No key handling | Reservation + integration | Insert idempotency row | Only after reserved+admission | Only after reserved+admission | API+DB happy path |
| 2 | Identical retry after successful completion | Active within TTL: 409 conflict, no replay; expired T1-T6 may reserve new logical request | None | Full 3.9.1 | Lock/read/update as per case | No extra charge on conflict; new charge only on eligible reuse admission | No provider on conflict | TTL active/expired T1 cases |
| 3 | Concurrent identical requests | One winner reserved, loser 409/conflict | None | Atomic insert/race handling | Unique conflict + re-read classify | Loser none | Loser none | 2-way and N-way race |
| 4 | Same key, different request content | Spec scopes by org/user/key hash; payload fingerprint not in 3.9 schema - must follow approved spec (key identifies logical submission; different content with same key should be conflict/rejected per client contract) | None | Clarify/implement per spec | No reuse | None | None | Contract test; owner/spec confirmation if ambiguous |
| 5 | Retry while first in progress | Active/unresolved -> 409 conflict/preserve, no second provider call | None | Classification | No reuse | None | None | In-progress pending/provider-unknown tests |
| 6 | Quota exhaustion | Quota denied after reservation/admission rules as specified; no provider call | CP5.3 handles | Integrate with idempotency state | Reservation/event state consistent | Charge/deny per CP5.3 semantics | None | Exhaustion with key |
| 7 | Provider timeout | T2 finalized failed/timeout reusable after strict expiry | CP5.2 accounting exists | Idempotency classification integration | Event finalized T2 | Retained per CP5.3 | No duplicate while unresolved | T2 reuse case |
| 8 | Provider failure (http/malformed) | T2 reusable after strict expiry | CP5.2 exists | Integration | T2 row | Retained | None while unresolved | T2 cases |
| 9 | Crash before provider I/O | N3/N4 or T6 depending state; unresolved preserved; abandoned_pre_provider T6 only when finalized per rules | Partial (CP5.2 reconciliation) | Ensure idempotency preserves unresolved | No unsafe reuse | No double charge | No second call while unresolved | Crash-sim/fault injection |
| 10 | Crash after provider I/O begins | N1/N2/N4 preserved until reconciled/finalized; never reusable while unresolved | CP5.2 reconciliation exists | Idempotency preserve | No reuse | No extra charge | No second call | unknown/outcome-incomplete cases |
| 11 | DB tx rollback | Fail closed; no admission/provider/quota side effects | Partial | Ensure reservation/admission atomicity | Rollback | None | None | tx failure injection |
| 12 | Cross-org key reuse | Key scoped by org/user unique; different org is different scope | Schema supports | Verify no cross-tenant leakage | Separate rows | Independent | Independent | RLS/cross-org tests |
| 13 | Cross-user key reuse | Different user in same org different scope | Schema supports | Verify | Separate rows | Independent per user/day limits | Independent | same-org different-user test |
| 14 | Expired idempotency record | Reusable only if T1-T6 and strict expiry; else preserve/quarantine | Cleanup partial | Reservation logic | Update/delete per rules | New admission on reuse | New provider call only on eligible reuse | T1-T6/N1-N6/missing |
| 15 | Unauthorized org access | 403/404 per existing authz; no idempotency leak | Auth deps exist | Ensure key lookup tenant-scoped before any action | No cross-tenant read/write | None | None | authz matrix |

## 8. Database migration assessment

**Preliminary assessment: migration likely required (pending detailed design review), but not certain.**

Evidence:
- `0006` already creates `ai_idempotency_records`, indexes, checks, RLS policies, `cleanup_ai_idempotency_records` definer, and grants. This satisfies much of §3.9/3.9.2 baseline.
- §3.9.1 requires an atomic reservation algorithm with specific lock order/behavior. 0006 has no `reserve_ai_idempotency`/equivalent function. Implementing as a SECURITY DEFINER DB function would require a new forward migration (new revision depending on 0008 or later approved head).
- Cleanup function in 0006 should be audited against the final canonical T1-T6 predicate and lock-order/race expectations; if divergence is found, a forward migration may be needed to replace it safely.
- Any new definer needs role ownership, search_path pinning, REVOKE ALL FROM PUBLIC, minimal GRANTs, RLS/FORCE RLS compatibility, and downgrade story.

**If migration needed (proposed, not created):**
- Revision: `0009_cp54_idempotency` (name TBD), down_revision `0008_cp53_quota_admission`.
- Changes: add reservation definer (and/or helper), adjust grants/policies as needed, possibly replace cleanup function for exact predicate parity; no destructive table rewrite expected.
- RLS/FORCE: keep enabled+forced on `ai_idempotency_records` and `ai_usage_events`.
- Privileges: least-privilege execute grants; no PUBLIC execute; no app direct counter/event bypass.
- Rollback: downgrade drops/reverts new function; emergency feature flag off per §30 (accepted only as emergency, documented duplicate risk).
- Tests: fresh install to head, upgrade 0008->0009, downgrade smoke only in disposable DB; no Neon.

**No migration created/applied.**

## 9. Security requirements

- Tenant isolation: idempotency keys scoped by `(organization_id, user_id, idempotency_key_hash)`; all reads/writes tenant-bound; uniform 404/403 behavior per existing policy.
- No raw idempotency key stored, logged, or returned.
- `reserved!=true` => no admission, no quota increment, no attempt insert, no provider call.
- Definers: SECURITY DEFINER only where necessary; pinned `search_path`; REVOKE ALL FROM PUBLIC; exact EXECUTE grants; owner role NOLOGIN/NOBYPASSRLS.
- RLS/FORCE RLS preserved on idempotency and AI usage tables.
- Fail closed on SQL/tx errors.
- 409 responses must not replay AI output or leak sensitive data.
- Preserve CP5.3 invariants (admission before provider I/O, 429, marker-before-I/O, tenant authz).

## 10. Testing and acceptance plan

All on disposable PostgreSQL 16 (real PG, not SQLite). No real AI provider calls. No destructive tests against Neon.

| Gate | Objective | Pass criteria |
|---|---|---|
| G8 | 20-case §3.9.1 matrix on real PG16 | All 20 cases pass; concurrent insert/reuse/expiry equality/cleanup race/event-transition race covered; reservation-before-event ordering no FK errors |
| G9 | Active keys never reused; only T1-T6 reusable; N1-N6 preserved; missing quarantined | Tests prove each class; no unsafe reuse |
| G10 | Bounded retries <=3, fresh complete tx; success only after COMMIT; stale results never reused | Fault injection confirms retry bounds and commit-only success |
| API contract | Optional key, 8-128 printable ASCII, 400 invalid, 409 conflict, no replay | Contract tests for header validation and response shapes |
| Security | Tenant isolation, no raw key leakage, no side effects on fail-closed | RLS/role/authz tests pass |
| Regression | CP5.1-CP5.3 unaffected | CP5.1/2/3/PG regressions pass on disposable DB |

Suggested suites: `tests/test_cp54_idempotency.py` (new, authorized later), targeted app API tests, migration upgrade test, existing CP5 regressions.

## 11. Implementation work breakdown

1. **Spec confirmation pass:** confirm 3.9.1/3.9.2/G8-G10 exact text against current code and 0006 cleanup parity; record any ambiguity for owner decision.
2. **Migration (if needed):** add reservation definer and any required grants/policies; audit/replace cleanup for exact predicate parity. Disposable PG16 upgrade/downgrade smoke.
3. **Key handling:** parse/validate `Idempotency-Key`; hash SHA-256; reject invalid format with 400 before reservation; pass through request context.
4. **Reservation service:** call DB reservation atomically; map outcomes (`reserved/conflict_active/preserve_unresolved/preserve_missing_event/fail-closed`) to domain errors.
5. **Ledger integration:** reserve before admission; on reserved!=true raise mapped error with no quota/provider/attempt side effects; ensure request_id/idempotency row linkage follows no-FK ordering.
6. **API integration:** add 409 conflict mapping; preserve detail shape; include no replay; keep auth/CSRF/org scoping.
7. **Observability:** counters/logs for reserved/conflict/preserved/fail-closed; never log raw key.
8. **Tests:** 20-case matrix, races, cleanup/reconciliation races, API contracts, authz/RLS, regressions.
9. **Docs/review:** update reports/trackers only after owner-authorized implementation and evidence.

## 12. Risks and blockers

| Risk | Severity | Mitigation |
|---|---|---|
| Reservation/cleanup predicate drift | HIGH | Shared predicate text/test; audit 0006 cleanup before implementation |
| Lock-order deadlock with reconciliation/finalization | HIGH | Compatible lock order, bounded retry on 40001/40P01, race tests |
| Wrong side effects on conflict/fail-closed | HIGH | Gate all admission/provider paths on authoritative reserved==true |
| Key format/contract ambiguity (different payload same key) | MEDIUM | Confirm against approved spec/owner before coding |
| Migration/privilege drift on Neon | MEDIUM | Disposable rehearsal first; no Neon writes without authorization |
| CP5.3 invariants regression | MEDIUM | Run CP5.1-3 regressions in same env |

**Blockers:** none material if owner authorizes CP5.4 and confirms open spec clarifications; C-003/C-004/F-001 remain nonblocking accepted limitations.

## 13. Design resolution (2026-11-24)

Resolved in `docs/architecture/CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md`:

1. **Same key, different payload:** Key identity is `(org,user,key_hash)` with no payload fingerprint in schema/spec. Reusing the same key for a different payload violates "new logical submission must use a new key" (§3.9/§12). **Resolved (spec-compatible clarification):** treat as same idempotency key; return 409 conflict/no side effects while active/unresolved; never silently create a new logical request. No payload-comparison disclosure. Owner confirmation recommended only if a different contract is desired.
2. **Completed duplicate within TTL:** Spec-explicit: active/unexpired T1-T6 => 409, no replay, no provider call, no quota charge (§3.9.1 table/behavior contract, §5.4). **Resolved.**
3. **Reservation definer location:** **Resolved (recommended):** PostgreSQL SECURITY DEFINER reservation function in a forward migration, matching 3.9.1 pseudocode and CP5 definer pattern; app-managed SQL not recommended.
4. **Cleanup function parity:** 0006 cleanup appears aligned with T1-T6 predicate/strict expiry/SKIP LOCKED; **audit required** before implementation. If semantic drift found, replace in forward migration. **Resolved as condition, not blocker.**

## 14. Remaining blockers / conditions

- No implementation authorization.
- Migration needed (recommended): forward `0009_cp54_idempotency` (TBD) depending on 0008 for reservation definer; cleanup parity fix only if audit finds drift.
- Open confirmation (non-blocking, conservative default documented): same-key different-payload treated as 409 conflict.
- G8-G10 tests and CP5.1-3 regressions must pass on disposable PG16 before acceptance.

## 15. Recommended implementation sequence

1. Obtain explicit owner authorization for CP5.4 implementation (and separate Neon migration authorization if deploying to Neon).
2. Audit 0006 idempotency schema/cleanup/grants against 3.9/3.9.1/3.9.2; confirm cleanup predicate parity.
3. Create forward migration for reservation definer (+ parity fix only if needed); disposable PG16 upgrade/downgrade smoke.
4. Implement Idempotency-Key validation/hash/context + reservation service/outcome mapping.
5. Integrate reservation before `UsageLedger.admit()`/provider path; enforce authoritative `reserved==true` gate; preserve CP5.3 invariants.
6. Add G8 20-case matrix, G9/G10, API/authz/RLS/race/regression tests on real disposable PG16.
7. Run CP5.1-3 + PG regressions; prepare independent review.

## 16. Explicit owner authorization required

- **Required:** separate explicit owner authorization to begin CP5.4 implementation.
- **Required before Neon:** separate authorization for any Neon migration/schema deployment.
- **Not authorized by this report:** CP5.4 code changes, migrations, tests changes, Neon writes, config/privilege changes.

## 17. Exact files changed (this update)

- `docs/architecture/CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md` (created)
- `docs/validation/CP5_4_IMPLEMENTATION_READINESS_REPORT.md` (updated with design resolution)

No application code, frontend, tests, migrations, DB schema/data, or runtime config changed.
