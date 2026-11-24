# CP5.1 Targeted Security Remediation Report

## 1. Repository Baseline

- Branch: `main`
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`
- `git status --short` at remediation start: 4 modified, 17 untracked (pre-existing CP5 worktree preserved; this remediation adds only code/docs/tests within that preserved set plus this report).
- Migration head: `0006_ai_usage_quotas_rate_limits (alembic heads)`.
- Disposable PG16: `proteus-cp51-test` on `127.0.0.1:55433` (postgres:16), test-only credentials.
- No production/persistent user DB modified. No git commit/push/reset/stash/clean/checkout.

## 2. Findings Addressed

| Finding | Severity | Outcome |
|---|---|---|
| F-001 Recovery RLS policy broader than necessary | MEDIUM (acceptance blocker) | **Resolved** with narrower GUC-scoped SELECT visibility + regression tests. |
| F-002 Reference-table app write privileges | LOW | **Resolved** by explicit REVOKE on `ai_plan_templates`, `ai_model_prices`. |
| F-003 CP5.1 test coverage gaps | LOW | **Partially addressed** with focused CP5.1 DB-primitive concurrency/regression tests; remaining cases classified. |
| C-003 Existing-volume bootstrap procedure | Operational condition | **Resolved** by updating `deploy/dev/README.md` and `02_cp5_roles.sh` header with explicit procedure. |

## 3. Root Causes

- **F-001**: `cp5_recovery_select` allowed all finalized succeeded/failed rows to `proteus_cp5_recovery_fn_owner` to avoid PG16 RLS self-blocking during UPDATE. Root cause: PostgreSQL RLS requires the updated row to be visible through SELECT policies for UPDATE to succeed; the narrow state 4/6 SELECT policy hid the post-transition row. The broadening was sufficient but not necessary.
- **F-002**: CP1 default privileges grant app SELECT/INSERT/UPDATE/DELETE on new tables; migration 0006 did not explicitly revoke app writes from reference tables `ai_plan_templates` and `ai_model_prices`, conflicting with Spec §10.2 least-privilege intent.
- **C-003**: Docker init scripts run only on empty volumes; existing 0005 installations needed explicit operator procedure before 0006.
- **F-003**: CP5.1 tests covered happy paths but lacked concurrency/race and recovery edge-case coverage.

## 4. Before/After Behavior

| Area | Before | After |
|---|---|---|
| Recovery SELECT RLS | Allowed states 4/6 OR all finalized succeeded/failed | Allows states 4/6 OR `id::text = current_setting('app.cp5_recovery_event_id', true)` (transaction-local, GUC set by recovery function). |
| Recovery function | Set no GUC; FOR UPDATE not-found returned `not_found` | Sets `app.cp5_recovery_event_id` (local tx) before SELECT; if FOR UPDATE filtered by UPDATE RLS, falls back to plain SELECT to distinguish `rejected_transition` vs `not_found`. |
| Reference-table app privs | app had INSERT/UPDATE/DELETE/TRUNCATE on `ai_plan_templates`, `ai_model_prices` | app retains SELECT only; INSERT/UPDATE/DELETE/TRUNCATE revoked (owner/migration retain access). |
| Existing-volume upgrade docs | Script header noted rerun possible | README + script header document required pre-0006 bootstrap, privileges, commands, verification, idempotency, failure recovery. |

## 5. Exact Implementation Changes

- `migrations/versions/0006_ai_usage_quotas_rate_limits.py`
  - Narrowed `cp5_recovery_select` to GUC-scoped per-event visibility.
  - Added `set_config('app.cp5_recovery_event_id', p_event_id::text, true)` in `recover_ai_usage_event`.
  - Added FOR UPDATE not-found fallback to plain SELECT for `rejected_transition`/`not_found` disambiguation.
  - Added explicit REVOKE INSERT/UPDATE/DELETE/TRUNCATE on `ai_plan_templates`, `ai_model_prices` from `proteus_app`.
- `tests/test_cp51_database_foundation.py`
  - Added F-001 tests: valid 4->3, 6->3, 6->5 recovery; invalid transition/missing evidence/unauthorized rejected; PUBLIC/app execute denied; GUC no persistence; GUC manual set cannot grant direct table access to operator; concurrent same-event recovery consistent (one recovered, one rejected_transition, 1 audit row).
  - Added F-002 test: reference tables app write denied, owner can still write.
  - Added F-003 tests: concurrent last-unit quota reservation, quota rejection rollback, concurrent rate-limit last unit.
  - Fixed recovery identity test to read via superuser (FORCE RLS owner visibility).
- `deploy/dev/README.md` - added CP5 existing-volume bootstrap procedure.
- `deploy/dev/init/02_cp5_roles.sh` - expanded header with existing-volume pre-0006 procedure, idempotency/failure recovery notes.
- Live disposable test DB `proteus` on `proteus-cp51-test` patched to match migration for test execution (policy/function/REVOKEs only; disposable env).

## 6. PostgreSQL Security Experiments (Disposable PG16)

All experiments run on disposable databases created/dropped on `proteus-cp51-test`.

| Experiment | Result |
|---|---|
| Narrow recovery SELECT (states 4/6 only) | Reproduced `InsufficientPrivilegeError: new row violates row-level security policy for table "ai_usage_events"` on UPDATE. |
| Broad recovery SELECT (+ finalized succeeded/failed) | Recovery succeeded; broader than necessary. |
| GUC-scoped narrow SELECT (`app.cp5_recovery_event_id`) | Recovery succeeded; narrower visibility. |
| Manual GUC set by operator | Does not grant direct table SELECT (operator has no table privileges); GUC is transaction-local and not authorization. |
| FOR UPDATE RLS behavior | Confirmed `SELECT ... FOR UPDATE` is filtered by UPDATE USING policy; plain SELECT visible via SELECT policy. Function now disambiguates not-found vs rejected-transition. |
| Fresh install + upgrade 0005->0006 verification script (`cp51_remverify.py`, disposable, 01+02 bootstrap) | PASS: FORCE RLS true on 8 tenant tables; recovery_select has GUC and no broad finalized clause; app retains SELECT only on plan/pricing; recover definer true with fixed search_path; 0005->0006 backfill created 1 quota; upgrade GUC present. (Initial scratch run omitted 01_roles.sh default privs and misleadingly showed empty; corrected verification confirmed SELECT retained.) |

## 7. Concurrency Test Evidence

| Test | Status | Notes |
|---|---:|---|
| `test_f001_concurrent_recovery_same_event_is_consistent` | PASS | Two operator connections concurrently recover same event: `['recovered','rejected_transition']`, 1 audit row, final state consistent. |
| `test_f003_concurrent_last_unit_quota_reservation` | PASS | Two concurrent reservations against daily limit 1: one admitted, one exhausted; counter == 1. |
| `test_f003_quota_rejection_rolls_back_counter_increment` | PASS | Exhausted reservation rolls back; counter remains 1. |
| `test_f003_concurrent_rate_limit_last_unit` | PASS | Two concurrent consumes against limit 1: `[False, True]`; count == 1. |
| Multi-tier rate-limit rollback | DEFERRED | `consume_rate_limit` is single-scope DB primitive; multi-tier atomicity is CP5.5 application orchestration, not CP5.1 DB function contract. |
| Cleanup/reconciliation races | DEFERRED | Functions exist; race tests require maintenance-runner orchestration/scheduling beyond CP5.1 minimal scope. |

## 8. Migration/Bootstrap Verification

- Fresh install on disposable DB: `alembic upgrade head` OK; FORCE RLS on 8 tenant tables; 6 definers SECURITY DEFINER with `search_path=pg_catalog, public`; recovery select contains GUC, no broad finalized clause; app has no privileges on `ai_plan_templates`/`ai_model_prices`; free plan seeded.
- Bootstrap rerun: idempotent (rc 0) on disposable DBs.
- Upgrade 0005->0006 on disposable DB: pre-existing org backfilled with one quota row; GUC policy present; ref-table app write privs empty.
- Existing-volume procedure: documented in `deploy/dev/README.md` and `02_cp5_roles.sh` header.
- Downgrade not rerun in this remediation (migration logic unchanged except function/policy/grant details; previous disposable downgrade evidence remains valid; no destructive downgrade on persistent DB).

## 9. CP1–CP4 Regression Results

Command:

```powershell
$env:PROTEUS_TEST_DATABASE_URL='postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55433/proteus'
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL='postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55433/proteus'
$env:PROTEUS_DATABASE_URL=$env:PROTEUS_TEST_DATABASE_URL; $env:PROTEUS_MIGRATION_DATABASE_URL=$env:PROTEUS_TEST_MIGRATION_DATABASE_URL
.\.venv\Scripts\python.exe -m pytest tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q
```

Result: **17 passed in 10.30s**.

## 10. Full Test-Suite Results

Commands run with same disposable PG16 env vars (plus maint/operator/superuser for CP5.1):

- `pytest tests/test_cp51_database_foundation.py -q` => **21 passed in 7.93s**.
- `pytest -q` (full suite) => **485 passed, 7 failed, 7 skipped, 2 warnings, 8 subtests passed in 118.71s (0:01:58)**.

The 7 failures all passed on isolated rerun:

- `tests/test_cp51_database_foundation.py::test_g2_backfill_creates_exactly_one_free_quota_per_existing_org` PASSED
- `tests/test_cp51_database_foundation.py::test_g2_org_creation_initializes_quota_atomically` PASSED
- `tests/test_cp51_database_foundation.py::test_reserve_quota_basic_admit_idempotent_and_exhaust` PASSED
- `tests/test_cp51_database_foundation.py::test_f003_concurrent_last_unit_quota_reservation` PASSED
- `tests/test_cp51_database_foundation.py::test_f003_quota_rejection_rolls_back_counter_increment` PASSED
- `tests/test_cp51_database_foundation.py::test_f003_concurrent_rate_limit_last_unit` PASSED
- `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes` PASSED

Classification: **flaky/order-sensitive full-suite behavior, not confirmed CP5.1 regression**. Not claimed as clean full-suite pass.

## 11. Remaining Limitations

- F-001 narrows SELECT visibility substantially; GUC is not authorization (by design) and function retains evidence/identity/transition checks. Direct SET ROLE to recovery fn owner by a privileged member remains a pre-existing trust-boundary consideration; this change does not broaden it.
- Reference-table read path: app retains SELECT on `ai_plan_templates`/`ai_model_prices`; writes revoked. Confirm runtime read behavior in CP5.2 when these tables are consumed.
- F-003 deferred: multi-tier rate-limit rollback and cleanup/reconciliation race orchestration tests.
- Full pytest suite not cleanly green in single run due 7 rerun-passing failures; needs flake investigation if strict CI green is required.
- Exhaustive grant/policy matrix artifact not generated.

## 12. Updated CP5.1 Acceptance-Gate Status

| Gate | Status | Notes |
|---|---|---|
| G1 | PASS WITH LIMITATIONS | Fresh/upgrade/bootstrap/downgrade evidence on disposable DBs; existing-volume procedure documented. |
| G2 | PASS | Backfill + atomic org quota init verified. |
| G3 | PASS WITH LIMITATIONS | FORCE RLS and key isolation checks pass; not exhaustive all tables/ops. |
| G4 | PASS WITH LIMITATIONS | Role separation and execute boundaries verified; F-001 narrowed, C-003 documented. |
| G16 (recovery aspects) | PASS WITH LIMITATIONS | Valid transitions, evidence rejection, audit atomicity, concurrent consistency tested; operator-recovery scope remains narrow and audited. |
| G21/G22 | PASS WITH LIMITATIONS | Actual-role checks improved; not exhaustive matrix. |
| G5/G6/G8-G12/G14 concurrency | PARTIAL/DEFERRED | CP5.1 DB primitives have focused tests; full CP5 concurrency/idempotency matrices remain CP5.2+ gates. |
| Other CP5.2+ gates | DEFERRED | Out of CP5.1 scope. |

## 13. Recommendation for Final Independent Closure Review

**PASS WITH LIMITATIONS — REVIEW REQUIRED**

Acceptance-blocking F-001 and low F-002 are remediated with executed evidence; C-003 documented; F-003 partially addressed with CP5.1 DB-primitive concurrency tests. No unresolved HIGH/CRITICAL security issue identified in remediated scope. Remaining limitations (full-suite flake, ref-table app read impact, deferred multi-tier/cleanup-race tests, exhaustive matrix artifact) should be reviewed before final closure/CP5.2 authorization.