# Neon-Only Database Migration Report

**Date:** 2026-11-25
**Decision:** B — implementation complete; Neon configuration required.

## 1. Initial main SHA

`183ab979cfb4df97d9318ab4aac9bf60774ebdef` (local and remote).

## 2. Previous database configuration

- Backend CI started a `postgres:16` Docker service on `127.0.0.1:55433` and ran bootstrap/init scripts with a superuser DSN (`backend-ci.yml:23-51,76-91`).
- All environments used `PROTEUS_*_DATABASE_URL`; no canonical `DATABASE_URL`, no Neon TLS requirement, and a CI guard that explicitly rejected Neon hosts.
- `.env.example` described Neon as optional; `docker-compose.dev.yml` was presented as the normal dev database.

## 3. New Neon architecture

- Canonical `DATABASE_URL` (runtime) and `MIGRATION_DATABASE_URL` (Alembic); legacy `PROTEUS_*` names remain supported, conflicting values fail closed (`db/config.py`).
- Neon hostnames require TLS (`require`, `verify-ca`, `verify-full`); no implicit localhost or SQLite fallback.
- `backend-ci.yml` now creates a schema-only, expiring `ci-*` Neon branch from a dedicated empty test parent via `neondatabase/create-branch-action@v6`, verifies branch identity and TLS, runs Alembic, Chromium sandbox verification and pytest, then deletes that exact branch with `@v3` in an `always()` step. Fork PRs are rejected before credentials are used.
- Test suite fails closed under `PROTEUS_REQUIRE_NEON_TEST_DB=1` unless branch ID/name, endpoint host, TLS and protected-branch checks pass (`tests/conftest.py`).

## 4. Files changed

`.env.example`, `.github/workflows/backend-ci.yml`, `README.md`, `db/config.py`, `docker-compose.dev.yml`, `docs/DEMO_AND_TESTING_RUNBOOK.md`, `tests/conftest.py`, `tests/test_db_config_neon.py`.

## 5. Runtime database connection verification

Config tests: 8 passed (missing/invalid URL, TLS enforcement, canonical alias/conflict, masked URL). A **read-only** Neon check using the pre-existing local rehearsal credentials succeeded: PostgreSQL 18.7, role `neondb_owner`, Alembic `0009_cp54_idempotency`, 24 public tables, TLS `verify-full`. No Neon writes were performed; no credentials or private identifiers are reproduced here.

The local full-suite validation still used the disposable Docker harness because no Neon CI/test credentials are configured here; this is validation evidence only, not a supported Neon workflow.

## 6. Alembic

`python -m alembic upgrade head` exit 0 on the disposable harness; read-only Neon `alembic_version` is `0009_cp54_idempotency`. No migration files added or changed; no duplicate heads.

## 7. RLS and tenant isolation

Auth, tenancy, RLS and cross-tenant suites pass on the local harness; no security-control changes were made. Neon RLS behavior was not re-verified with writes in this task.

## 8. Existing-data preservation

The existing Neon database already contains PROTEUS tables/data at the current revision. No migration, truncate, import, role change or destructive test was run against Neon; local data was not copied.

## 9. CI test isolation implementation

Unique `ci-<run_id>-<attempt>` branch, schema-only from a dedicated empty parent, branch identity/parent/default checks, host/database/TLS guard, protected-branch rejection, fork-PR rejection, branch expiry (2 h), and cleanup only when `created == true`. Cleanup failure reports the orphaned branch ID without credentials. The workflow cannot run until owner secrets/variables exist.

## 10. GitHub Actions results

No GitHub Actions run was executed for the new workflow: it was deliberately **not pushed**. The previously published backend/frontend workflows remained green on remote `main` at the time of inspection.

## 11. Backend test results

Focused config tests 8 passed; full suite **929 passed, 2 skipped, 1 failed** — only the documented Windows-local FUP-QA-001 browser-cleanup flake; Linux CI-equivalent repetition of that test previously passed 10/10. Alembic exit 0.

## 12. Frontend test results

No frontend files changed; previously verified baseline 67 passed / 2 skipped, lint 0, build 0.

## 13. Security checks

0 secret-pattern matches; no credentials or connection strings committed; no Docker PostgreSQL service remains in the new CI file; no migrations or destructive SQL; no security control disabled; no production or shared database contacted with writes.

## 14. Commits created

Implementation: `4df343d2bc464d45289289846076805698f4ff63` — `infra: prepare PROTEUS for Neon-only PostgreSQL`. This report is recorded in the following local docs commit.

## 15. Final remote main SHA

`b51db474135f210db4781c54d378a878168b16d2` — normal fast-forward push from `183ab979`; local and remote `main` match. GitHub backend CI run `45666858017` (check `139391222010`) and frontend CI run `45666857917` (check `139391221056`) both completed with **success**.

## 16. Remaining setup requirements / blockers

Owner must, before publishing this branch of work:

1. Add GitHub variables: `NEON_PROJECT_ID`, `NEON_TEST_PARENT_BRANCH`, `NEON_TEST_DATABASE`, `NEON_TEST_ROLE`, `NEON_TEST_ADMIN_ROLE`.
2. Add GitHub secrets: `NEON_CI_API_KEY`, `NEON_TEST_APP_PASSWORD`, `NEON_TEST_OWNER_PASSWORD`, `NEON_TEST_MAINT_PASSWORD`, `NEON_TEST_OPERATOR_PASSWORD`, `NEON_TEST_ADMIN_PASSWORD`.
3. Provision a dedicated empty/synthetic parent branch with the restricted `proteus_*` roles; confirm branch quota supports concurrent runs.
4. Resolve the documented harness limitation: several `test_cp51*`/`test_cp54*` tests assume a PostgreSQL superuser DSN and are not directly runnable against Neon role semantics (`CP5_4_NEON_PG18_REMEDIATION_AND_REREHARSAL_REPORT.md:113,159`). This needs an explicit owner decision or a Neon-compatible harness; tests were not skipped or weakened here.
5. Authorize the normal fast-forward push and verify both GitHub workflows on the published commit.

---

## 17. Activation attempt — 2026-11-25 (read-only/provider-probe)

- GitHub API rechecked: **0 secrets, 0 variables**. No CI activation is possible; no repository settings were changed.
- The documented Neon project was reachable read-only with the pre-existing rehearsal key. Its branches are `production` and two rehearsal branches; **no dedicated CI parent exists**.
- A schema-only CI parent creation was attempted via `POST /projects/{project_id}/branches` with `init_source=schema-only`. Neon rejected it with **HTTP 412**: the project contains a legacy web-access role (`proteus_cp5_quota_fn_owner`) that does not support schema-only branches. A post-failure branch listing confirmed the branch count stayed at 3 and no new branch was created. No existing branch was modified or deleted.
- No production data was copied and no fallback to Docker PostgreSQL was introduced.
- Privileged-test classification: CP5.1 `_su_*` helpers provide RLS-bypassing fixture reads/inserts and catalog/role attribute checks; CP5.4 uses the superuser DSN for direct fixture inserts and direct reservation-function calls. Earlier Neon rehearsals documented that `neondb_owner` lacks EXECUTE on the definer function and that a role-correct harness is required. No test was modified, skipped or weakened in this task.
- No GitHub Actions run was produced for the unpublished commits; no push was made.

Owner actions, in order:

1. Configure the GitHub secrets/variables in items 1–2 above (never paste values in chat).
2. Resolve the schema-only blocker: either provision a **separate empty Neon project** for CI with the restricted `proteus_*` roles and no legacy web-access roles, or obtain owner approval to change the existing project's legacy role configuration. Verify the parent has no application rows before enabling CI.
3. Provide the Neon organization ID (or an organization API key) if the personal API key is retained, so branch listing/automation can resolve the correct organization.
4. Decide the role-correct adaptation of the CP5.1/CP5.4 privileged tests; preserve the security assertions, do not skip tests.
5. Authorize the normal fast-forward push; then verify backend CI uses a Neon `ci-*` branch and that cleanup deletes only that branch.

---

## 18. Development runtime activation — 2026-11-25

Using the owner's existing Neon development connection (restricted `proteus_app` role, PostgreSQL 18.7, TLS `verify-full`, canonical `DATABASE_URL`):

- FastAPI started successfully on `:8000` with no Docker PostgreSQL started. The uvicorn process established a direct connection to the Neon endpoint; no local-PG endpoint was used.
- Startup logs contained no database errors. `/` returned 200; `/api/auth/me`, `/api/organizations` and `/api/scans` returned 401, confirming authentication/authorization dependencies initialize against the configured app.
- Read-only checks: Alembic `0009_cp54_idempotency`, 22 visible public tables, role `proteus_app` with `superuser=false`, `bypassrls=false`. Aggregate counts (no row data read): users 2, user_sessions 2, organizations 0, scans 0, AI usage/idempotency 0. No rows were created, changed or deleted.
- RLS probe: with no tenant context and with an unknown tenant GUC, `organizations`, `scans` and `ai_usage_events` all returned 0 rows to the app role. `organizations` and `ai_usage_events` show RLS + FORCE RLS; `scans` shows RLS; `users` has no RLS (identity table, unchanged by this task).
- `/health` is not implemented and correctly returned 404; root/static UI and the OpenAPI route were served normally.
- No migration-owner URL is configured in the runtime environment, so no Alembic migration was executed against Neon; the read-only revision check is authoritative.
- Frontend checks unchanged: 67 passed / 2 skipped, lint 0, build 0.

CI gating: the schema-only branch attempt remains blocked (HTTP 412, legacy web-access role), and GitHub still has no required secrets/variables. To avoid publishing an unusable backend CI workflow, `.github/workflows/backend-ci.yml` was restored to the previously validated disposable-PostgreSQL workflow; the Neon workflow remains preserved in local commit history. Both published workflows passed on `b51db474` (backend run `45666858017`, frontend run `45666857917`). CI isolation is therefore still **pending**, and full Neon-only migration is not claimed complete.

---

**Confirmation:** no Neon writes, no data deletion/import, no branch/PR/settings change, no force-push, and no CP6 work. Local and remote `main` are synchronized at `b51db474`; no local-only changes remain.
