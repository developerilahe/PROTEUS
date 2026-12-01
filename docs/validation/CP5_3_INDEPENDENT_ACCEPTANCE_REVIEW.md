# CP5.3 — Independent Acceptance Review

**Date:** 2026-11-24  
**Reviewer mode:** Independent read-only review (no implementation, no Neon writes)  
**Decision:** **B — CP5.3 ACCEPTED WITH DOCUMENTED LIMITATIONS**

## 1. Repository baseline

- **Branch:** `main`
- **HEAD:** `bc245cd`
- **Worktree:** dirty/untracked pre-existing changes preserved; no commit/push/reset/stash/amend. No app/frontend/migration/test modification performed by this review.
- **Alembic head (repo):** `0008_cp53_quota_admission`
- **Key CP5 files present:** `0006_ai_usage_quotas_rate_limits.py`, `0007_cp52_ledger_rls_isolation.py`, `0008_cp53_quota_admission.py`, `tests/test_cp53_quotas.py`, CP5.1/CP5.2/CP5.3 reports, `CP5_POST_NEON_CONTINUATION_READINESS_REPORT.md`, `NEON_MIGRATION_FOLLOW_UP_REGISTER.md`.

## 2. Scope and methodology

- Reviewed authoritative specs: `docs/architecture/CP5_IMPLEMENTATION_SPEC.md` (§7.3/7.5, §30 CP5.3/CP5.4-CP5.6 boundaries, G7), `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (present), CP5 closure/readiness reports, Neon follow-up register.
- Inspected implementation: `core/ai_quota_config.py`, `persistence/ai_usage.py`, `persistence/ai_deps.py`, `tenancy/service.py`, `app.py` AI routes, `migrations/versions/0006_ai_usage_quotas_rate_limits.py`, `0008_cp53_quota_admission.py`, `tests/test_cp53_quotas.py`.
- Executed CP5.3 tests on disposable local PostgreSQL (`proteus-cp51-test`, 127.0.0.1:55433, PG16, `PROTEUS_TEST_DB_SSLMODE=disable`) — **not** authoritative Neon dev DB.
- Did not silently change tests.

## 3. Reviewed specifications / requirement anchors

| Anchor | Requirement | CP5.3 scope |
|---|---|---|
| Spec §30 CP5.3 | Atomic admission tx B, `reserve_ai_request_quota` integration, quota-denied tx C+metrics, org-creation quota init personal/shared, exhaustion 429+headers, concurrent requests cannot exceed limits, failed admission zero partial consumption | In scope |
| Spec §7.3 | DB-derived effective limits; trusted definer; no caller-supplied effective limits | In scope |
| Spec §7.5/G7 | Quota exhaustion 429 with stable detail, `Retry-After`, `X-Quota-*`; no provider call | In scope |
| Spec §30 CP5.4 | Idempotency 20-case matrix, key lifecycle, cleanup | Out of scope (boundary) |
| Spec §30 CP5.6 / §7.5 admin override | `PUT /api/organizations/{id}/ai-quota` admin endpoint, usage/quota/admin endpoints | Out of scope for CP5.3 (CP5.6 dependency) |

## 4. Implementation evidence

| Area | Evidence | Notes |
|---|---|---|
| Quota config/ceilings | `core/ai_quota_config.py`: defaults 10000/100000/1000; env hard maxima validated; rejects below provisioning defaults or above approved ceilings; `permits()` checks 0<=value<=cap. | Matches owner-approved ceiling model. |
| Admission tx / reservation | `persistence/ai_usage.py:admit()`: REPEATABLE READ tx, inserts pending admitted event, flush, loads quota, rejects missing/over-cap as `quota_configuration_missing`, calls `public.reserve_ai_request_quota(...)`, handles exhaustion as `QuotaExceeded` with headers, records denied event in separate tx. | No provider I/O before admission. |
| Quota DB function | `0006` creates `reserve_ai_request_quota` SECURITY DEFINER, `search_path=pg_catalog,public`; validates tenant context/membership/role/event reservable state; fixed order org-day→org-month→user-day; conditional upserts; subtx exhaustion rolls back all counter writes; marks `quota_reserved_at`. `0008` hardens UTC reset math, re-raises serialization/deadlock SQLSTATEs, adds runtime marker guard trigger. | Atomic; idempotent duplicate reservation returns `already_reserved`. |
| RLS/FORCE RLS/grants | `0006`: enables+forces RLS on quota/counter tables; app can select/insert/update quota row per policy; direct counter DML restricted (revokes in 0006); `reserve_ai_request_quota` REVOKE ALL FROM PUBLIC, GRANT EXECUTE to `proteus_app` only. | Runtime role cannot directly mutate counters/reference tables as verified by tests. |
| Org quota initialization | `tenancy/service.py:_initialize_org_quota()`: materializes enabled free template or `DEFAULT_FREE_QUOTA` (100/1000/25/2M/10M) in same org-creation tx after owner membership flush; validates template and hard maxima; no lazy admission insert. | Covers personal/shared org creation. |
| API behavior | `app.py`: catches `QuotaExceeded` -> 429 with `exc.headers` and `detail=str(exc)`; catches `AccountingError` -> 503. AI routes require authenticated tenant/CSRF/Origin via deps. | Preserves `{"detail":"..."}` shape. |
| Tests | `tests/test_cp53_quotas.py`: 75 tests covering admission, exhaustion, rollback, races, invalid caps, API 429 contract, exact/zero limits, independent org budgets, outcome charge retention, commit faults, lost ack, retryable SQLSTATEs, cancellation/reconciliation, denied app writes, context rejections, duplicate reservation, missing reservation marker, UTC boundaries, DB failure no-provider-call, provisioning, marker forgery, privileged identity denial, cross-tenant invisibility, migration upgrade/rollback security. | Strong CP5.3 coverage. |

## 5. Database and security findings

| ID | Severity | Status | Summary |
|---|---|---|---|
| F-001 | MEDIUM | Accepted limitation (non-blocking) | Missing/invalid quota config is fail-closed but HTTP mapping is generic `503 AI accounting is unavailable` (`AccountingError` catch-all in `app.py`), while ledger precheck raises `quota_configuration_missing` and DB function may return config-missing status. Safe/no provider call, but observability/contract less explicit than clarification text. |
| F-002 | LOW | Boundary / accepted | No CP5.4 idempotency; separate client retries can consume quota. Explicitly out of CP5.3 scope per §30. |
| F-003 | INFO | Operational limitation | 0008 downgrade is code-supported but requires coordinated rollback; production migration not authorized/verified. |
| C-003 | MEDIUM | Later-checkpoint dependency | Quota HTTP admin endpoint missing. Spec places admin/usage/quota endpoints in §7.5/11/CP5.6; CP5.3 acceptance does not require it. Not a CP5.3 blocker. |
| C-004 | MEDIUM | Accepted design limitation | Owner/admin direct DB quota UPDATE can bypass API-level audit trail (no admin API path yet). Not tenant-isolation defect; RLS still applies. Requires documented control/future audited endpoint. |

No CRITICAL/HIGH security or data-integrity defect reproduced in CP5.3 scope.

## 6. Test results

Executed on disposable local PG16 test DB `proteus-cp51-test:55433` (not Neon):

| Command | Result |
|---|---|
| `PYTHONPATH=C:\Users\hm\PROTEUS PROTEUS_TEST_DATABASE_URL=postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55433/proteus PROTEUS_TEST_MIGRATION_DATABASE_URL=postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55433/proteus PROTEUS_TEST_MAINT_DATABASE_URL=postgresql+asyncpg://proteus_maint:test_maint_pw@127.0.0.1:55433/proteus PROTEUS_TEST_OPERATOR_DATABASE_URL=postgresql+asyncpg://proteus_operator:test_operator_pw@127.0.0.1:55433/proteus PROTEUS_TEST_SUPERUSER_DATABASE_URL=postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55433/proteus PROTEUS_TEST_DB_SSLMODE=disable .\.venv\Scripts\python.exe -m pytest tests/test_cp53_quotas.py -q` | **75 passed, 0 failed** (27.07s) |

Not re-run in this review: full CP5.2/CP5.1/PG regression/full-backend suites (previously recorded in CP5.3 report; CP5.2/5.1 closures remain accepted). No live AI provider/browser/production migration/distributed clock evidence.

## 7. Acceptance matrix

| Requirement | Spec ref | Implementation | Test evidence | Verdict | Acceptance impact |
|---|---|---|---|---|---|
| Authenticated org-scoped AI admission before provider I/O | §30 CP5.3, §7.3 | `ai_deps.get_ai_ledger`, `ai_usage.admit()` before provider | CP5.3 suite | PASS | None |
| Atomic request-quota reservation, fixed order, DB-derived limits | §7.3, §30 CP5.3 | `0006 reserve_ai_request_quota`, `0008` hardening | race/exact/zero/boundary tests | PASS | None |
| Failed admission leaves zero partial consumption | §30 CP5.3 | subtx rollback + tx rollback on errors | exhaustion/rollback/fault tests | PASS | None |
| Quota exhaustion 429 + headers, no provider call | §7.5, G7 | `QuotaExceeded.headers`, app 429 mapping | `test_api_quota_denial_contract`, exhaustion tests | PASS | None |
| Org-creation quota init personal/shared, atomic | §30 CP5.3 | `tenancy/service.py` init in same tx | provisioning tests | PASS | None |
| Missing/invalid quota config fail-closed | owner clarification / §7.3 | ledger precheck + DB status handling | missing/invalid config tests | PASS (contract detail limited) | F-001 non-blocking |
| Hard maxima/startup validation/no clamping | owner clarification | `QuotaSettings.from_env`, startup validation | invalid caps tests | PASS | None |
| Direct counter DML denied; marker forgery denied | §30 security, §7.3 | 0006 revokes/policies, 0008 guard trigger | privilege/forgery tests | PASS | None |
| Idempotency duplicate-request protection | §30 CP5.4 | Not implemented (boundary) | N/A | NOT IN SCOPE | CP5.4 dependency |
| Quota admin HTTP endpoint / audited override API | §7.5, §11, §30 CP5.6 | Not implemented | N/A | NOT IN SCOPE | C-003 / CP5.6 dependency |

## 8. Open defects

- **F-001 (MEDIUM, non-blocking):** generic 503 mapping for quota config accounting errors; fail-closed preserved. Recommend explicit owner-accepted contract or small mapping fix in future authorized work.
- **F-002 (LOW, boundary):** no CP5.4 idempotency; duplicate retries may consume quota.

## 9. Deferred requirements

- CP5.4 idempotency/concurrency (G8-G10).
- CP5.5 shared rate limiting (G11-G14).
- CP5.6 quota/usage/admin endpoints and HTTP hardening (G18/G19/C-003).
- CP5.7 frontend quota visibility.
- CP5.8 full integrated acceptance.
- AR-003 reconciliation operational deployment; FUP-QA-001 full-suite browser cleanup before final product acceptance.

## 10. Formal closure recommendation

**Recommend formal CP5.3 closure as: PASS WITH ACCEPTED LIMITATIONS — B.** CP5.3 core admission/reservation/isolation/security gates are met by code evidence and 75/75 disposable-DB tests. Do not mark CP5.3 closed until owner explicitly accepts F-001/F-002/C-003/C-004 disposition and records closure. Do not start CP5.4 without separate owner authorization.

## 11. CP5.4 readiness implications

CP5.4 can be planned next after CP5.3 owner closure disposition. Prerequisites: preserve CP5.3 charge semantics/429 contract/marker-before-I/O/no-provider-call invariants; address idempotency key reservation/reuse per §3.9.1; add cleanup/expiry/race tests; keep RLS/definer constraints intact.

## 12. Exact files changed

- `docs/validation/CP5_3_INDEPENDENT_ACCEPTANCE_REVIEW.md` (updated by this review)

No app code, tests, migrations, DB schema/data, or runtime config changed.
