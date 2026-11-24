# NEON Phase 3E — Regression Recovery and Final Migration Readiness

**Date:** 2026-11-24  
**Classification:** **A — READY FOR OWNER-AUTHORIZED DEVELOPMENT DATA MIGRATION** (subject to separate Gate 4 authorization; no primary Neon writes, no real import, no cutover performed)  
**Mode:** Regression investigation, targeted remediation, and verification. No primary Neon writes. No real local backup import. No application cutover. No CP5.4.

## 1. Preflight

Read/inspected:
- `docs/validation/NEON_PHASE_3D_REMEDIATION_REPORT.md` (B — ACCEPT WITH CONDITIONS; R-001 noisy 55433 regression)
- `docs/validation/NEON_PHASE_3C_EXECUTION_REPORT.md`
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`
- Phase 3D changes: `deploy/dev/neon/bootstrap_roles.sql`, `deploy/dev/neon/init_missing_org_quotas.sql`, `migrations/env.py`, `db/config.py`

Git worktree was dirty before Phase 3E; existing changes preserved. No commit/push/reset/stash/destructive cleanup performed.

## 2. Original failure breakdown (136 failed / 74 passed / 210 total)

### Original observed run (Phase 3D, disposable 55433)

Command:
```powershell
$env:PYTHONPATH='C:\Users\hm\PROTEUS'
$env:PROTEUS_TEST_DATABASE_URL='postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55433/proteus'
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL='postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55433/proteus'
$env:PROTEUS_TEST_MAINT_DATABASE_URL='postgresql+asyncpg://proteus_maint:test_maint_pw@127.0.0.1:55433/proteus'
$env:PROTEUS_TEST_OPERATOR_DATABASE_URL='postgresql+asyncpg://proteus_operator:test_operator_pw@127.0.0.1:55433/proteus'
.\.venv\Scripts\python.exe -m pytest tests/test_db_config.py tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_ai_api.py tests/test_ai_limits.py -q
```

Result: **136 failed, 74 passed, 0 skipped** (47.18s).

### Clean reproduction on fresh PG16 (55434) before fix

Same command shape against fresh disposable `proteus-phase3e-clean:55434` (PG16, ssl=off) with same env vars (no `PROTEUS_TEST_SUPERUSER_DATABASE_URL`, no `PROTEUS_TEST_DB_SSLMODE`): **136 failed, 74 passed** (50.89s). Failure file breakdown:

| File | Failed |
|---:|---|
| `tests/test_cp53_quotas.py` | 67 |
| `tests/test_cp52_ai_usage.py` | 31 |
| `tests/test_cp52_remediation.py` | 21 |
| `tests/test_cp51_database_foundation.py` | 17 |
| **Total** | **136** |

Exception breakdown (from pytest `E` lines):
- **132** `db.engine.DatabaseUnavailableError: database is unavailable`
- **2** assertion failures: `test_unauthenticated_rejected[...]` expected 401 but got 503 (cascaded from DB unavailable before auth dependency completed)
- **2** assertion failures: hardcoded `55433` port guard in `test_cp52_remediation.py::test_ar001_upgrade_0006_to_0007_blocks_downgrade` and `test_cp53_quotas.py::test_migration_upgrade_and_rollback_preserve_security` (expected 55433, got 55434)

## 3. Root causes

### RC-1 (primary, environmental/test-harness): SSL mode contamination from `.env`
- **Evidence:** first causal failure `test_cp51_database_foundation.py::test_g2_backfill_creates_exactly_one_free_quota_per_existing_org` showed `DatabaseUnavailableError` from `db.engine.DatabaseManager.session()`; app startup log: `Database unavailable at startup (ConnectionError); scanner remains available`. Debugging with instrumented startup captured the real exception: `ConnectionError: PostgreSQL server at "127.0.0.1:55434" rejected SSL upgrade`.
- **Mechanism:** repo `.env` contains `PROTEUS_DB_SSLMODE=verify-full` (for Neon). `app.py` loads dotenv with `override=False` on import. Test fixtures set `PROTEUS_DATABASE_URL`/`PROTEUS_MIGRATION_DATABASE_URL` but did not set `PROTEUS_DB_SSLMODE`. Local disposable docker `postgres:16` containers have `ssl=off`. SQLAlchemy/asyncpg attempted SSL upgrade and was rejected; `DatabaseManager` marked unavailable. 132 tests failed with `DatabaseUnavailableError`; 2 AI API unauth tests got 503 because DB dependency failed before auth returned 401.
- **Not a Neon/app regression.** Confirmed by clean PG16 with correct SSL mode: 210 pass.

### RC-2 (test-environment coupling): hardcoded disposable-port assertions
- **Evidence:** `tests/test_cp52_remediation.py:302` and `tests/test_cp53_quotas.py:651` asserted `(host, port, db) == ("127.0.0.1", 55433, "proteus")`. Intent is correct (disposable-only, never 55432), but assertion was too specific and failed on 55434.
- **Not an app regression.**

### RC-3 (test-run configuration): missing superuser test URL
- **Evidence:** second run on 55434 without `PROTEUS_TEST_SUPERUSER_DATABASE_URL` produced 131 failures, all `RuntimeError: PROTEUS_TEST_SUPERUSER_DATABASE_URL required for this test setup`. Supplying the superuser URL resolved them. This is required by CP5 tests for role/setup operations; not a regression.

### No confirmed application regressions
- No failures attributable to Neon SSL handling, SQLAlchemy connect args, Alembic env changes, env precedence, or DB role configuration in app code. Phase 3D changes in `db/config.py` (strip asyncpg-unsupported `channel_binding/gssencmode`) and `migrations/env.py` (use `DatabaseSettings` connect args) are compatible with local PG16.

## 4. Clean disposable PostgreSQL 16 test environment

- **Container:** `proteus-phase3e-clean` (docker `postgres:16`, fresh)
- **Port:** `127.0.0.1:55434` (not 55432 persistent source, not 55433 existing test container)
- **DB:** `proteus`, superuser `postgres` / `test_superuser_pw`
- **Roles bootstrapped (minimal, local test baseline):** `proteus_owner`, `proteus_app` (LOGIN), `proteus_maint`, `proteus_operator`, 5 CP5 fn-owner NOLOGIN roles; owner member of fn-owner roles; schema USAGE/CREATE for owner; default privileges for owner-created objects to proteus_app; USAGE for maint/operator/fn-owners. Matches test baseline; does not weaken RLS.
- **Schema:** `alembic upgrade head` to `0008_cp53_quota_admission` by test fixture.
- **Persistent source untouched:** `proteus-cp1-postgres:55432/proteus_cp1_test` not touched.

## 5. Exact test commands

```powershell
# Create clean disposable PG16
docker run -d --name proteus-phase3e-clean -e POSTGRES_PASSWORD=test_superuser_pw -e POSTGRES_DB=proteus -p 55434:5432 postgres:16

# Bootstrap roles (psql as postgres via docker exec; see report evidence / commands used)

# Run 1
$env:PYTHONPATH='C:\Users\hm\PROTEUS'
$env:PROTEUS_TEST_DATABASE_URL='postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL='postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_MAINT_DATABASE_URL='postgresql+asyncpg://proteus_maint:test_maint_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_OPERATOR_DATABASE_URL='postgresql+asyncpg://proteus_operator:test_operator_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_SUPERUSER_DATABASE_URL='postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_DB_SSLMODE='disable'
.\.venv\Scripts\python.exe -m pytest tests/test_db_config.py tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_ai_api.py tests/test_ai_limits.py -q

# Run 2 (repeat, same disposable DB)
# same env/command as Run 1
```

## 6. First and repeated run results

| Run | Environment | Result |
|---|---|---|
| Phase 3D original | 55433 disposable, missing `PROTEUS_TEST_SUPERUSER_DATABASE_URL`/SSL override, contaminated | **136 failed, 74 passed** (47.18s) |
| Phase 3E repro | fresh 55434, before fixes, missing superuser/SSL override | **136 failed, 74 passed** (50.89s) |
| Phase 3E after SSL/port fix, missing superuser env | 55434 | **131 failed, 79 passed** (59.49s) - all missing superuser env |
| Phase 3E Run 1 (clean config) | 55434, superuser+SSL override set, test fixes applied | **210 passed, 0 failed** (72.35s) |
| Phase 3E Run 2 (repeat) | same 55434, same command | **210 passed, 0 failed** (65.54s) |

No unexplained failures remain in the requested scope.

## 7. Confirmed code regressions

**None confirmed.** The 136 original failures were environmental/test-harness/configuration issues, not application regressions from Phase 3D Neon compatibility changes.

## 8. Corrections made

| File | Change | Why |
|---|---|---|
| `tests/test_cp51_database_foundation.py` | Set `PROTEUS_DB_SSLMODE` from `PROTEUS_TEST_DB_SSLMODE` (default `disable`) in `client` fixture | Prevent `.env` `verify-full` from breaking local docker PG (ssl=off); configurable for environments with SSL. |
| `tests/conftest.py` | Set/restore `PROTEUS_DB_SSLMODE` in legacy scan fixture (default `disable`, configurable) | Same local-disposable-PG compatibility for legacy scan modules. |
| `tests/test_cp52_remediation.py` | Replace hardcoded 55433 port assertion with disposable guard (`host==127.0.0.1`, `db==proteus`, `port not in {5432,55432}`) | Preserve "never target persistent source" intent while allowing disposable ports like 55434. |
| `tests/test_cp53_quotas.py` | Same disposable-port guard as above | Same intent-preserving fix. |

No production app behavior changed. No TLS verification weakened in production code; test override is explicit and local-disposable-only.

## 9. Remaining failures

**None** in the requested test scope. Run 1 and Run 2 both: 210 passed.

## 10. Quota HTTP coverage

- **Inspection:** Searched app/routes for quota/ai-quota endpoints. Current API surface includes AI assistant/explain-domain routes and scan/org/membership routes; **no dedicated `/api/.../ai-quota` HTTP management endpoint is present in the current repository surface** (OpenAPI inspection in Phase 3D also showed no quota endpoint).
- **Action:** Did not invent or implement endpoints. Quota behavior remains verified by DB/function/RLS/ledger tests (`test_cp53_quotas.py`, `test_cp52_ai_usage.py`, CP51 quota tests) and by Phase 3D rehearsal checks.
- **Limitation:** No authenticated HTTP quota admin endpoint smoke executed because endpoint is not present. This is a documented limitation, not a migration blocker for the current surface.

## 11. Security verification

| Check | Result |
|---|---|
| Application role remains NOBYPASSRLS | PASS (test baseline roles; CP51/CP53 tests cover role/privilege invariants) |
| Tenant isolation preserved | PASS (CP51/CP52/CP53 RLS/cross-tenant tests pass on clean run) |
| Unauthorized quota writes remain denied | PASS (CP53/CP51 quota/admission/counter/marker tests pass) |
| DB config does not silently switch local/Neon | PASS. `DatabaseSettings` requires explicit URL; tests set explicit PROTEUS_TEST_* vars. `.env` is loaded `override=False` by app; test fixtures now explicitly control `PROTEUS_DB_SSLMODE`. No production default changed. |
| Test execution cannot accidentally target primary Neon branch | PASS. Tests use explicit local PROTEUS_TEST_* URLs (55434 disposable). Disposable-port guard tests reject 55432/5432. No Neon env vars used by pytest scope. |
| TLS verification not weakened | PASS. Production code unchanged; local test override is explicit `PROTEUS_TEST_DB_SSLMODE` defaulting to `disable` only in test fixtures for ssl=off docker PG. |

## 12. Exact files changed (Phase 3E)

- `tests/conftest.py` - add/restore `PROTEUS_DB_SSLMODE` for local disposable PG in legacy scan fixture.
- `tests/test_cp51_database_foundation.py` - add `PROTEUS_DB_SSLMODE` override in client fixture.
- `tests/test_cp52_remediation.py` - make disposable-port guard portable (no 55432/5432), keep intent.
- `tests/test_cp53_quotas.py` - same disposable-port guard.
- `docs/validation/NEON_PHASE_3E_REGRESSION_RECOVERY_REPORT.md` - this report.

Phase 3D files retained unchanged by Phase 3E: `db/config.py`, `migrations/env.py`, `deploy/dev/neon/bootstrap_roles.sql`, `deploy/dev/neon/init_missing_org_quotas.sql`, `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`, `docs/validation/NEON_PHASE_3D_REMEDIATION_REPORT.md`.

## 13. Readiness for real migration

**Ready for separate owner-authorized development-data migration**, with documented conditions:

- **C-R1 (procedural):** obtain explicit owner Gate 4 authorization before any real local backup import, primary-branch write, app cutover, or local data deletion.
- **C-R2 (procedural):** run the same regression scope on a clean disposable PG16 immediately before Gate 4 execution (command above). Expected 210 pass.
- **C-R3 (known limitation):** no dedicated quota HTTP admin endpoint exists in current surface; quota verified by DB/RLS/function tests. Do not invent endpoints during migration.
- **C-R4 (carry-forward):** R-003/R-004 from Phase 3D remain documented low/intent items (owner/admin direct DB quota update audit boundary; PUBLIC EXECUTE on some helper functions).

## 14. Decision

**A — READY FOR OWNER-AUTHORIZED DEVELOPMENT DATA MIGRATION**

Justification: the 136/74 original failures were reproduced and fully explained as local test-environment contamination (SSL mode from `.env` vs ssl=off docker PG, missing superuser test URL, hardcoded disposable-port guards). After targeted test-harness fixes, the full requested scope passes **210/210** twice on a clean disposable PG16. No unexplained regression failures remain. No app/security regression was confirmed. Primary Neon branch untouched; no real data import/cutover performed. Gate 4 still requires separate owner authorization.
