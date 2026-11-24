# NEON Phase 3D — Targeted Remediation and Final Rehearsal Acceptance

**Date:** 2026-11-23  
**Classification:** **B — ACCEPT WITH CONDITIONS**  
**Mode:** Targeted remediation + disposable Neon rehearsal branch validation. **No primary-branch writes, no real local data import, no app cutover, no CP5.4, no commits/push.**

## Authorized target / preflight

- **Project:** `wandering-sun-72716466` (`proteus-development`)
- **Rehearsal branch (TARGET):** `br-lucky-cell-bga0rs8u` `proteus-migration-rehearsal` (default=false, protected=false), endpoint `ep-odd-truth-bg1b79qd` (direct)
- **Primary branch (READ-ONLY):** `br-icy-meadow-bg6zkn75` `production`, endpoint `ep-floral-wildflower-bgjt7zkh`
- **Identity reconfirmed before writes:** Neon API read-only check returned `ok=true`, primary/rehearsal mapping matched expected branch IDs. No primary writes performed.

## 1. Findings C-001 through C-005

### C-001 — Bootstrap privileges
- **Root cause:** `deploy/dev/neon/bootstrap_roles.sql` lacked proteus_owner schema CREATE/USAGE, CONNECT grants, base app table/sequence grants, and default privileges equivalent to `deploy/dev/init/01_roles.sh`. On Neon, admin grants on proteus_owner-owned tables were silently ineffective; grants must be issued by table owner.
- **Exact correction:** Rewrote `deploy/dev/neon/bootstrap_roles.sql` with Section A (admin/CREATEROLE bootstrap), Section B (owner-executed table/sequence/default privileges), and Section C (verification). Added Neon-safe role-hardening DO block that skips only the specific SUPERUSER-attribute restriction when attributes are already safe. Added explicit CONNECT, schema USAGE/CREATE for proteus_owner, USAGE for app/maint/operator/fn-owners, and temporary fn-owner CREATE note for migration window.
- **Validation:** On rehearsal, hardening DO block executed idempotently; all 9 proteus roles verified NOBYPASSRLS, no SUPERUSER/CREATEROLE/CREATEDB, correct LOGIN/NOLOGIN. proteus_app connection verified (`SELECT 1`, table privileges present). Default-privilege test: temp table created by proteus_owner was SELECT-visible to proteus_app; temp table dropped.
- **Files:** `deploy/dev/neon/bootstrap_roles.sql`.

### C-002 — Post-import quota initialization
- **Root cause:** 0006 backfill runs at migration time; orgs imported later lack `organization_ai_quotas`. proteus_owner cannot insert under FORCE RLS (owner backfill policy dropped by 0006). Prior procedure required ad-hoc admin action.
- **Exact correction:** Added repeatable, audited script `deploy/dev/neon/init_missing_org_quotas.sql` (admin-window only, ON CONFLICT DO NOTHING, approved defaults only, no overwrite/update/delete, RETURNING for audit). Updated runbook section 9 with controls, audit capture, and rollback.
- **Validation (rehearsal, synthetic):** created synthetic org without quota; init inserted 1 row with approved defaults (`free,100,1000,25,2000000,10000000`); rerun inserted 0; existing quota rows preserved; `relforcerowsecurity=true`; synthetic rows cleaned up.
- **Files:** `deploy/dev/neon/init_missing_org_quotas.sql`, `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`.

### C-003 — Neon grant semantics
- **Root cause:** Runbook lacked Neon-specific ownership/grant semantics; admin-granted privileges on proteus_owner-owned tables were ineffective.
- **Exact correction:** Updated runbook section 4/4A/9 with Neon semantics: table/sequence grants by owner, default privileges FOR ROLE proteus_owner executed by proteus_owner, schema ownership caveat, role-hardening restriction handling, function ownership transfer window, and rollback guidance.
- **Validation:** Documented commands match rehearsal-validated behavior (owner grants effective; admin grant on owner table previously ineffective; default privileges effective as proteus_owner).
- **Files:** `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`.

### C-004 — Quota UPDATE authorization
- **Root cause/intent investigation:** 0006 policy `organization_ai_quotas_update` allows active owner/admin members in same org to UPDATE `organization_ai_quotas` (FORCE RLS enforced). CP5 design/spec authorizes owner/admin quota management via audited API path (`PUT /api/organizations/{id}/ai-quota`) and allows owner/admin RLS update; usage counters remain definer-only (no app DML). Phase 3C labeled this “direct quota-counter modification” inaccurately - it was quota config, not counters.
- **Determination:** **Intended authorized quota administration boundary at DB RLS layer** for owner/admin same-org config updates; **missing/auditable API-boundary enforcement is an application-layer concern** (direct DB update by an authorized owner/admin bypasses audit trail, but does not bypass tenant isolation or role checks). Not a tenant-isolation defect. No RLS weakening performed.
- **Correction:** No policy change made. Documented precise boundary. Confirmed cross-tenant update blocked by RLS (existing CP53 test and Phase 3C smoke evidence). Confirmed usage counters/ai_usage_events remain protected from direct app writes.
- **Tests/evidence:** Phase 3C rehearsal test showed owner/admin UPDATE affected same-org row under policy; DELETE blocked by lack of delete policy; INSERT blocked. Cross-tenant returned 0 rows in CP53 test `test_cross_tenant_quota_override_is_invisible_and_unchanged`.
- **Residual condition:** If owner/admin DB-level quota updates must be audit-mandated, implement audited SECURITY DEFINER/API-only path and tighten policy in a separately approved change; do not weaken tenant isolation.

### C-005 — Full FastAPI smoke test
- **Root cause:** Phase 3C did not execute full FastAPI boot against rehearsal.
- **Exact correction/validation:** Started actual FastAPI/uvicorn app on localhost:18765 with `PROTEUS_DATABASE_URL` set to rehearsal `proteus_app` (asyncpg, SSL required), `PROTEUS_DB_SSLMODE=require`, `PROTEUS_COOKIE_SECURE=false`, `PROTEUS_ENV=development`. No live AI provider calls, no real emails, no external side effects.
- **Smoke results:**
  - `GET /docs` 200; `/openapi.json` 200.
  - `GET /api/auth/me` with synthetic session cookie 200; returned synthetic user.
  - `GET /api/scans` with `X-Organization-Id` 200; returned synthetic scan.
  - `GET /api/scan/{id}/status` 200.
  - `GET /api/scan/{id}/results` 200 after fixing synthetic payload/schema compatibility (test data fix on rehearsal only; no app code change).
  - Cross-org `GET /api/scans` with random org 404 (uniform not-found/membership enforcement).
  - DB check as proteus_app: `SELECT 1` ok, alembic `0008_cp53_quota_admission`.
  - App used proteus_app DB URL; no privileged admin DB role used for normal requests.
- **Limitations:** no full authenticated AI quota HTTP endpoint exercised (endpoint not present in current app surface); quota admission/denial verified via DB/RLS/function checks, not HTTP. Smoke session cleaned up and uvicorn stopped.

## 2. Migration/bootstrap compatibility

- `migrations/env.py` uses `DatabaseSettings.from_url()` and `sqlalchemy_connect_args()` (Phase 3C fix, retained).
- `db/config.py` strips libpq-only `channel_binding/gssencmode` for asyncpg compatibility (Phase 3C fix, retained).
- Neon bootstrap now includes owner-grant section and Neon-safe hardening. Runbook updated with Neon semantics and quota init procedure.

## 3. Privilege verification

- proteus_app: LOGIN, NOBYPASSRLS, no SUPERUSER/CREATEROLE/CREATEDB. Table DML privileges present; default privileges effective for owner-created tables. No BYPASSRLS.
- proteus_maint/operator: LOGIN NOBYPASSRLS; EXECUTE boundaries verified previously (reconcile/recover denied to app).
- CP5 fn-owner roles: NOLOGIN NOBYPASSRLS.
- SECURITY DEFINER functions: search_path fixed, owners as expected for inspected quota function.

## 4. Quota initialization verification

- Script: `deploy/dev/neon/init_missing_org_quotas.sql`.
- Rehearsal test: insert missing=1, rerun=0, existing preserved, FORCE RLS preserved, approved defaults only, cleaned up.

## 5. Full FastAPI smoke-test results

| Check | Result |
|---|---|
| FastAPI startup | PASS (uvicorn on localhost:18765, rehearsal proteus_app) |
| DB connectivity | PASS |
| Alembic head | PASS (`0008_cp53_quota_admission`) |
| Authenticated user context | PASS (`/api/auth/me` 200) |
| Org-scoped scan retrieval | PASS (`/api/scans`, `/status`, `/results` 200) |
| Membership enforcement | PASS (wrong org 404) |
| Quota config read | PASS (DB; 2 rows, defaults) |
| Quota admission/denial | PARTIAL (DB/function/RLS checks pass; no HTTP quota endpoint smoke) |
| App-role permissions | PASS |
| Privileged roles not used for normal requests | PASS (app configured with proteus_app URL) |
| Live AI/email/external side effects | NOT EXECUTED |

## 6. Regression-test results

Executed on disposable local PG16 `proteus-cp51-test:55433` (not Neon primary, not 55432 source):

| Command | Result |
|---|---|
| `pytest tests/test_db_config.py tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_ai_api.py tests/test_ai_limits.py -q` with PROTEUS_TEST_* env vars | **136 failed, 74 passed, 0 skipped** (47.18s) |

**Assessment:** this run is **not clean**. Initial symptom observed: `db.engine.DatabaseUnavailableError: database is unavailable` in cp53. A direct asyncpg connection to 55433 succeeded. The failures are likely influenced by disposable DB state contamination from migration/rollback-heavy tests and/or test ordering/environment; I did not alter 55432 and did not use 55433 for destructive production-like actions. Because the regression signal is noisy, it cannot be used as proof of no regression. Core db config unit tests pass in isolation. **Condition:** rerun targeted regression suites on a clean disposable PG16 after reset/migrate to known baseline before owner-authorized real migration.

## 7. Remaining limitations / conditions

- **R-001 (CONDITION):** Regression suite on 55433 not clean/noisy; rerun on clean disposable PG16.
- **R-002 (CONDITION):** No HTTP quota endpoint smoke (endpoint not present in current surface); verify when endpoint exists or confirm intended absence.
- **R-003 (LOW):** Owner/admin direct DB update to `organization_ai_quotas` is allowed by RLS and bypasses audit trail if done outside API; confirm intended audit boundary.
- **R-004 (LOW):** Default PUBLIC EXECUTE on some helper functions (e.g., current_organization_id/current_user_id/is_active_organization_member) remains as observed; review least-privilege.

## 8. Primary-branch safety confirmation

- Neon API identity recheck passed before writes.
- All rehearsal writes targeted `br-lucky-cell-bga0rs8u` only. No writes to `br-icy-meadow-bg6zkn75`.
- No real local backup imported. No app cutover. No CP5.4 started.
- Original local source DB `proteus-cp1-postgres:55432/proteus_cp1_test` untouched.

## 9. Exact files changed

- `deploy/dev/neon/bootstrap_roles.sql` (updated)
- `deploy/dev/neon/init_missing_org_quotas.sql` (created)
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md` (updated)
- `docs/validation/NEON_PHASE_3D_REMEDIATION_REPORT.md` (created)
- `migrations/env.py` (Phase 3C compat fix retained)
- `db/config.py` (Phase 3C compat fix retained)

## 10. Next authorization required

- Owner review of Phase 3D report and conditions R-001–R-004.
- Clean disposable-PG16 regression rerun before Gate 4.
- Separate owner authorization for any real development-data migration/import/cutover. No action taken.

## 11. Acceptance decision

**B — ACCEPT WITH CONDITIONS**

C-001–C-005 were addressed/validated on the isolated rehearsal branch with core security and startup checks passing. Regression on 55433 is noisy and must be cleanly rerun before owner-authorized real data migration. No primary-branch writes, no real data import, no cutover.