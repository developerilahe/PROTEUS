# CP5.3 — Organization Quotas & Admission Enforcement

**Date:** 2026-11-23  
**Classification: B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED**  
**Status:** Final frozen-source sequential verification complete.  
**Scope:** CP5.3 implementation and reporting only; no formal closure or CP5.4 authorization.

## 1. Executive implementation status

Both existing authenticated AI routes now require atomic PostgreSQL request-quota admission before their CP5.2 marker/provider path. Organization day/month and user day counters are charged once per logical admission and retained for every later outcome. Exhaustion rolls back admission and returns the approved 429 contract; a separate best-effort transaction records a quota-denied event.

A forward migration 0008 preserves retryable database errors, fixes UTC reset arithmetic and protects the reservation marker against direct runtime-role forgery. Migrations 0006 and 0007 remain unchanged.

## 2. Repository baseline and preservation

- Branch `main`; HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`.
- Initial Alembic head: `0007_cp52_ledger_rls_isolation`.
- CP5.1 and CP5.2 formal closure reports verified and preserved.
- Exact initial dirty/untracked status: `C:\Users\hm\AppData\Local\Temp\opencode\cp53-status.txt`.
- Pre-change SHA-256 manifest: `cp53-preserve.json` in that directory, covering 291 existing files.
- Existing CP5.1 schema/functions and organization quota initialization were present; CP5.3 runtime quota admission was absent.
- Testing is restricted to verified `proteus-cp51-test`, image `postgres:16`, PostgreSQL 16.16 on `127.0.0.1:55433/proteus`, with actual app/owner/maintenance/operator/superuser credentials. The inspected runner rejects port 55432.
- No commit, push, reset, stash, clean, checkout or discarded work. Historical reports, frontend, infrastructure and ORM are preserved.

## 3. Authoritative specification and owner clarifications

The implementation follows [Spec](../architecture/CP5_IMPLEMENTATION_SPEC.md) §§3.1/3.3–3.5/3.10, 5.1, 7, 10, 26–28, 30 and 31; the architecture, final clarification/readiness records, CP5.1/CP5.2 formal closures and CP5.2 independent remediation acceptance were reconciled. §30 governs boundaries.

The owner explicitly approved:

| Setting | Approved ceiling | Preserved provisioning default |
|---|---:|---:|
| `PROTEUS_AI_HARD_MAX_ORG_DAILY_REQUESTS` | 10000 | 100 |
| `PROTEUS_AI_HARD_MAX_ORG_MONTHLY_REQUESTS` | 100000 | 1000 |
| `PROTEUS_AI_HARD_MAX_USER_DAILY_REQUESTS` | 1000 | 25 |

Startup rejects malformed settings, values below the provisioning default, and values above the approved ceiling. A deployment may configure a tighter ceiling that still contains its preserved default; it cannot silently raise the owner-approved ceiling. Effective organization limits outside the configured ceilings are rejected, never clamped.

Approved exhaustion headers: `X-Quota-Scope`, `X-Quota-Remaining`, `X-Quota-Reset`, `Retry-After`; response remains `{"detail":"…"}` with HTTP 429. Request charges remain for all subsequent outcomes. Token/cost reservation conversion/release is outside CP5.3. Missing organization quota rows fail closed as `quota_configuration_missing`; no admission-time default or lazy row insertion.

These resolve the prompt/spec differences without reopening architecture design. Administrative quota endpoints belong to CP5.6; quota UI belongs to CP5.7.

## 4. Exact files changed

| File | Change |
|---|---|
| `app.py` | Quota startup validation and quota-exhaustion handling on the two existing routes |
| `persistence/ai_usage.py` | Atomic admission, bounded retries, best-effort denied recording, committed reservation prerequisite |
| `core/ai_quota_config.py` (new) | Validated approved hard ceilings |
| `tenancy/service.py` | Materialize/validate enabled free-plan template at organization provisioning |
| `migrations/versions/0008_cp53_quota_admission.py` (new) | Retry/UTC corrections and runtime reservation-marker protection |
| `tests/test_cp53_quotas.py` (new) | Real PostgreSQL admission/security/lifecycle/concurrency/fault/config/API tests |
| `tests/test_cp52_remediation.py` | Explicit 0007 policy-only upgrade target; roll back 0008 before disposable historical reconstruction |
| `tests/test_cp51_database_foundation.py` | Roll back 0008 before disposable historical reconstruction |
| `tests/test_db_postgres.py` | Roll back 0008 before disposable historical reconstruction |
| `docs/validation/PHASE_4_PROGRESS.md` | Accurate CP5.3 implementation status; retained closures and obligations |
| This report (new) | Implementation evidence, limitations and acceptance handoff |

Historical migration tests still execute their original assertions. The extra teardown step removes 0008's trigger function before reconstructing 0006; stamping alone would leave that newer object behind. No test is skipped or weakened.

## 5. Quota configuration and precedence

Effective admission limits come only from the materialized `organization_ai_quotas` row. `plan_code` is provenance, not a runtime billing/subscription lookup. Database limits are validated against configured ceilings in the same admission snapshot used by the reservation function. Zero is an intentional exhausted/disabled organization dimension; negative, malformed and oversized configurations never become unlimited.

For newly provisioned personal/shared organizations, the enabled `free` template is materialized. If the template is absent, the existing approved free defaults are used at provisioning only. A present disabled, incomplete, malformed, negative or over-cap template is rejected and the organization/user transaction rolls back. Existing quota rows do not change when a template changes. Token/cost soft defaults remain the existing 2,000,000 tokens and 10,000,000 cost micros.

Existing organization overrides remain effective for subsequent reservations; no admin endpoint or subscription workflow is introduced. Range enforcement occurs at provisioning and admission; this is not a claim that arbitrary privileged DBA writes are constrained by application configuration.

## 6. Daily/monthly quota semantics

Both operations share organization-day, organization-month and user-day budgets. The DB function uses conditional upserts in fixed org-day → org-month → user-day order. Each required counter must succeed or all increments roll back.

0008 captures one DB instant for both period keys. UTC day/month starts and next-boundary resets are explicitly computed through UTC, independently of session timezone/DST. Period rows reset lazily by new keys; historical counters/events are retained, not deleted to reset quota.

When several dimensions are exhausted, the first in that fixed order determines denial metadata. There is no process-local quota lock.

## 7. Admission and reservation transaction design

`UsageLedger.admit()` opens a fresh **REPEATABLE READ** transaction before setting transaction-local authenticated user/org context. This ensures cap validation and the definer read one consistent quota configuration even if an administrator updates it concurrently.

Transaction B inserts/flushed state-1 event → validates materialized limits → calls `public.reserve_ai_request_quota(org,user,operation,request_id)` → requires `admitted` → commits. The existing definer locks the event, validates context/membership/role/operation/state, atomically upserts counters and sets `quota_reserved_at`. Counter keys and the event's `request_id`/marker are the approved association; no new reservation table exists.

Only a successful acknowledged COMMIT permits the next marker transaction. `start_attempt()` additionally requires a persisted non-null reservation marker. 0008 rejects runtime INSERT/UPDATE forgery of that marker; the existing dedicated quota definer can set it. Runtime cannot reset it to obtain another reservation.

Only SQLSTATE `40001`/`40P01` retries, at most three fresh complete transactions with 10–50ms jitter. Other errors fail closed as accounting 503. A lost COMMIT acknowledgement may leave a charged admitted event: no automatic admission retry or provider call follows. Subsequent reconciliation can abandon it without refund.

No idempotency reservation is added; that portion of transaction B remains CP5.4.

## 8. Reservation lifecycle integration

| Subsequent outcome | Request-counter treatment |
|---|---|
| Success / confirmed failure | Retained; finalization does not increment again |
| Input refusal / provider not configured | Retained |
| Marker failure before provider call | Retained after successful admission |
| Unknown transport outcome / cancellation / elapsed timeout | Retained; no automatic refund or retry |
| Accounting finalization failure | Retained; existing incomplete/unknown evidence rules remain |
| Primary/fallback | One request charge, separate provider-attempt rows |
| Stale reconciliation / operator recovery | No request-counter mutation |
| Repeated reservation / finalization | No extra counter increment; terminal-state restrictions remain |

There is no consumption/release API for request quotas: admission itself consumes the unit permanently. Token/cost `reserved_*`/`consumed_*` counters stay zero; provider attempt metadata remains authoritative for future derived usage. Phase-2 token/cost conversion/release is not implemented.

## 9. Quota-denied behavior

Transaction B rolls back the pending event and all counter changes. Transaction C inserts a separate terminal event with new event/request IDs, `quota_denied/not_called/finalized`, failure category `quota`, DB timestamps and no reservation/provider marker.

Denial returns the DB status string as stable `detail`: `organization_daily_exhausted`, `organization_monthly_exhausted` or `user_daily_exhausted`. Scope is `organization_day`, `organization_month` or `user_day`; remaining is zero; reset is Unix epoch seconds; Retry-After is positive integer seconds computed from DB-observed time.

Transaction C failure still returns the same 429 and never calls the provider. Distinct stdlib log events are emitted for denial, persisted denial and denial-persistence failure. Logs contain operation classification, not prompts, credentials or another tenant's details. This is observable best-effort recording, not complete denied-request auditability.

## 10. PostgreSQL security and role matrix

| Identity/control | Behavior |
|---|---|
| `proteus_app` | Tenant-bound admission and quota EXECUTE; direct counter mutation/reference writes denied |
| Active owner/admin/member | Existing route creation authorization retained |
| Viewer/revoked/missing/mismatched context | Rejected by route/function/RLS as applicable, no charge/provider call |
| Cross-organization quota update | No visible/updateable row |
| Maintenance/operator | No quota-function EXECUTE; existing reconciliation/recovery separation retained |
| Quota function owner | Existing NOLOGIN/NOBYPASSRLS dedicated owner, pinned search path and membership-column grants preserved |
| Reservation marker | Runtime insert/change forbidden by SECURITY INVOKER trigger; quota definer update permitted |

0008 uses checked exact transformations of the installed function definition and fails on unexpected source drift rather than silently overwriting it. It preserves function owner/grants/security configuration. It rethrows retryable and unexpected SQL exceptions instead of converting them into misleading exhaustion results.

The marker-forgery probes failed before the guard: app INSERT and UPDATE could set a marker without counters. Both operations are now denied with `42501`. This is a corrected integration security gap, not a claim of a demonstrated unauthenticated HTTP exploit.

Trusted backend GUC assignment remains the existing boundary; this is not protection against privileged administrators or arbitrary compromised application code. The trigger function is invoker-security with pinned search path and PUBLIC execution revoked.

## 11. Concurrency tests

Real separate sessions race for the last organization-day, organization-month and user-day unit. Exactly one admission succeeds; denied transactions do not retain partial increments. Independent organizations admit concurrently without sharing budgets.

Existing CP5.2 and new CP5.3 tests hold a finalization transaction open while reconciliation uses SKIP LOCKED; terminalization remains single and the charge unchanged. A cancelled real worker is released after reconciliation; its late result does not finalize, invoke again or refund.

These are local PostgreSQL concurrency tests, not multi-host load certification. REPEATABLE READ can exhaust the bounded retry budget under contention and legitimately fail closed with 503.

## 12. Fault-injection and migration tests

- Deferred PostgreSQL COMMIT faults at admission, marker, finalization and denied recording verify expected counter/event/provider invariants.
- Actual COMMIT then injected acknowledgement loss verifies one retained charge and zero provider calls, with no unsafe retry.
- SQLSTATE injection beneath the quota function verifies distinct transaction IDs and exactly bounded retry/exhaustion.
- PostgreSQL statement timeout and self-terminated admission connection verify non-retryable rollback and zero provider calls.
- Repeated reservation returns `already_reserved`; terminal reservation returns `request_not_found`; duplicate finalization leaves counters unchanged.
- UTC rollover tests use a controlled test-only DB-function clock seam across day/month boundaries in UTC, New York and Tokyo; original function definition is restored in `finally`. They do not wait for a real calendar rollover.
- Real 0007→0008 upgrade and 0008→0007 rollback compare function definition/security and marker trigger presence/removal; the 0007→0006 security block remains.
- A separate newly created empty disposable database migrated through 0008; actual app login/EXECUTE, marker guard and FORCE RLS passed. Attempted downgrade through 0007 to 0006 failed atomically and retained 0008/guard. The newly created database was removed (`cp53-fresh.log`). Existing cluster roles were reused; this is not fresh-cluster bootstrap certification.

Downgrade 0008 restores the CP5.2 quota-function baseline and removes the new marker guard. It requires coordinated application rollback and is not a production authorization or advice to run CP5.3 against 0007. Production migration/backup/recovery/post-deployment checks remain separate.

## 13. Authentication/API integration

`POST /api/ai/assistant` and `POST /api/ai/explain-domain` retain their existing session, header organization, active membership, role, CSRF and Origin dependencies. Quota handling is inside the existing ledger service path; success schemas, body limits and provider-error sanitization remain unchanged.

No alternate public route, usage endpoint, administrative quota endpoint, dashboard or frontend contract change beyond the approved exhaustion headers is added. Existing CP5.2 route matrices remain regression gates.

## 14. Configuration validation

Startup validates the three explicit environment ceilings before database/browser startup. Provisioning validates template shape/types, integer storage range and caps. Admission validates materialized request limits against the same cap settings. Missing quota rows are rejected; no silent clamping/unlimited mode.

Malformed environment values and invalid maxima fail startup. Zero organization limits intentionally deny admission; hard maxima themselves must be positive and contain the preserved provisioning defaults. Soft token/cost limits are not hard enforcement.

## 15. Regression results

Final frozen-source verification used the repository virtual environment and inspected `cp52_final_verify.py` runner, which independently verifies all five disposable role logins, adds `-q -ra`, records child pytest exit codes and blocks port 55432. All PostgreSQL suites ran sequentially.

| Suite / pytest arguments | Passed | Failed | Skipped | Warnings | Duration | Exit |
|---|---:|---:|---:|---:|---:|---:|
| `tests/test_cp53_quotas.py` | 75 | 0 | 0 | 0 | 26.91s | 0 |
| `tests/test_cp52_remediation.py` | 21 | 0 | 0 | 0 | 9.12s | 0 |
| `tests/test_cp52_ai_usage.py` | 46 | 0 | 0 | 0 | 20.69s | 0 |
| `tests/test_cp51_database_foundation.py` | 22 | 0 | 0 | 0 | 7.95s | 0 |
| `tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py` | 17 | 0 | 0 | 0 | 10.21s | 0 |
| Full backend | **640** | **1** | **1** | **2** | **169.39s** | **1** |

Full backend additionally reports **8 subtests passed**. Sole failure:

```text
tests/test_inspection_remediation_lifecycle.py:253
test_shutdown_leaves_no_orphan_browser_processes
AssertionError: orphan browser processes: {17672, 17788, 11812}
```

This is the retained FUP-QA-001 failure mode, not a green suite. Its exact causal mechanism remains inconclusive; no environmental-only or CP5.3 causal-exclusion claim is made. The skip is opt-in live DNS (`tests/test_live_dns.py:24`). Both warnings are `PytestUnraisableExceptionWarning` during `test_scan_persists_and_survives_manager_restart`, from Windows pipe/subprocess deallocators ending `ValueError: I/O operation on closed pipe`. No new failing test remains in the final run.

Complete logs under `C:\Users\hm\AppData\Local\Temp\opencode`:

```text
cp52-final-cp53-final-v2-targeted.log
cp52-final-cp53-final-v2-remediation.log
cp52-final-cp53-final-v2-ledger.log
cp52-final-cp53-final-v2-foundation.log
cp52-final-cp53-final-v2-postgres.log
cp52-final-cp53-final-v2-full.log
cp53-fresh.log
```

Matching `cp52-final-results-cp53-final-v2-*.json` files retain actual pytest exits. Fresh-database script exits 0. `py_compile` passes for changed production modules, migration and new tests; `git diff --check` passes with existing Windows line-ending notices.

Final CP5.3 targeted run: **75 passed, 0 failed/skipped/warnings, 26.91s**, pytest exit 0 (`cp52-final-cp53-final-v2-targeted.log`).

Earlier evidence remains retained rather than overwritten:

- Initial admission RED: 2 failed, 7 errors/1.34s. Quota was not charged and exhaustion did not raise; a pytest failure escaping the async portal caused subsequent fixture errors.
- API/startup RED: 7 failed, 8 deselected/3.78s; pre-integration startup/HTTP behavior, with two subprocess-deallocator warnings on stderr.
- First green subset: 15 passed/5.16s.
- Expanded run: 47 passed, 1 failed/21.61s. The sole failure was the denial-log assertion using `caplog` despite configured logger capture behavior; a logger-call observer replaced that harness assertion without changing denial behavior.
- Template RED: 1 failed, 53 deselected/1.01s; new organization retained the hard-coded 100 instead of the configured template's 12. Provisioning was corrected; expanded run then passed 54/20.12s.
- Marker-forgery RED: 2 failed, 67 deselected/1.24s; no permission error before the new guard. Complete guarded suite passed 70/25.72s.
- An intermediate full run reported **581 passed, 60 failed, 1 skipped, 4 warnings; 8 subtests passed/169.30s**. It loaded the pre-ceiling-hardening configuration module while newly added ceiling tests were being written. Three startup rejection tests failed; their unexpected application lifespans closed the shared application database manager, producing cascading unavailable-database failures, alongside FUP-QA-001. It is a mixed-revision, invalid acceptance baseline, not ignored passing evidence. Source was frozen and a new targeted/full sequence scheduled.

A direct local RED probe also demonstrated that configured maximum 10001 was initially accepted; startup validation was tightened to the owner-approved ceiling rather than merely PostgreSQL's integer range. The final targeted suite covers all three over-ceiling rejections and each quota dimension's last-unit race separately.

## 16. Remaining limitations

- AR-003 recurring reconciliation operational deployment remains pending; it blocks operational reliance, not this separately authorized implementation.
- AR-004/FUP-QA-001 remains open and mandatory before final product acceptance; no suppression/quarantine.
- Production migration/backup/post-deployment verification is not performed.
- No live Gemini/billing, authenticated browser, distributed-clock or whole-request database-contention latency certification.
- No CP5.4 duplicate-request protection: without that checkpoint, separate client retries are separate logical requests and can consume additional quota.
- Administrative quota endpoint/audit workflow remains CP5.6; current materialized configuration is enforced without implementing that endpoint.
- Logs provide denial observability using existing infrastructure, not a deployed metrics/alert backend.
- Deployment must coordinate migration/application rollout and handle pre-CP5.3 in-flight events. Existing unreserved events are not retroactively charged; the new marker prerequisite rejects starting another attempt without a reservation. A safe cutover/drain procedure and representative production-data checks require separate deployment authorization.

## 17. Independent acceptance requirements

Independently rerun actual-role admission and marker-forgery probes, each last-unit race, UTC reset checks, complete transaction retries, real COMMIT/timeout/disconnect faults and both authenticated route contracts. Inspect snapshot/cap consistency, template precedence, no-refund lifecycle, migration round-trip and preservation of CP5.2 timing/recovery/security guarantees.

Review the full-suite result literally and retain operational/live-test limitations. Formal CP5.3 closure requires a separate independent acceptance/owner decision.

## 18. CP5.4 boundary confirmation

No idempotency-key parsing/reservation/reuse/cleanup/client retry mechanism, shared PostgreSQL rate limiting, broader API endpoints, frontend quota visibility or final integrated acceptance is implemented. CP5.4–CP5.8 remain NOT STARTED. CP5.1 and CP5.2 formal closures and their accepted limitations remain intact.

## 19. Final implementation classification

**B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED.**

Atomic admission, org day/month/user day enforcement, retained-charge lifecycle, quota-denial API integration, actual-role security and tested concurrency/fault scenarios pass. CP5.3 is ready for independent acceptance review, with the existing full-suite and operational/live-verification limitations explicitly retained.

Final disposable catalog confirms 0008, the intentional marker guard, dedicated quota-definer ownership and app-only EXECUTE apart from its owner, pinned search paths, and an invoker-security guard with PUBLIC execution revoked. No `cp53%` fault trigger or temporary fresh database remains. Ordinary fixture data is not claimed to be a pristine database.

Preservation: **284 of 291 existing files unchanged**, seven authorized edits and four additions listed in §4. Historical reports, migrations 0006/0007, ORM, frontend and infrastructure are unchanged.

CP5.3 is **not formally closed**. CP5.4–CP5.8 have **not started**.
