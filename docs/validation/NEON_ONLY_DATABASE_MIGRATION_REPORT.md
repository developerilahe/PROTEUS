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

`183ab979cfb4df97d9318ab4aac9bf60774ebdef` — unchanged. **No push was performed.**

## 16. Remaining setup requirements / blockers

Owner must, before publishing this branch of work:

1. Add GitHub variables: `NEON_PROJECT_ID`, `NEON_TEST_PARENT_BRANCH`, `NEON_TEST_DATABASE`, `NEON_TEST_ROLE`, `NEON_TEST_ADMIN_ROLE`.
2. Add GitHub secrets: `NEON_CI_API_KEY`, `NEON_TEST_APP_PASSWORD`, `NEON_TEST_OWNER_PASSWORD`, `NEON_TEST_MAINT_PASSWORD`, `NEON_TEST_OPERATOR_PASSWORD`, `NEON_TEST_ADMIN_PASSWORD`.
3. Provision a dedicated empty/synthetic parent branch with the restricted `proteus_*` roles; confirm branch quota supports concurrent runs.
4. Resolve the documented harness limitation: several `test_cp51*`/`test_cp54*` tests assume a PostgreSQL superuser DSN and are not directly runnable against Neon role semantics (`CP5_4_NEON_PG18_REMEDIATION_AND_REREHARSAL_REPORT.md:113,159`). This needs an explicit owner decision or a Neon-compatible harness; tests were not skipped or weakened here.
5. Authorize the normal fast-forward push and verify both GitHub workflows on the published commit.

---

**Confirmation:** no Neon writes, no data deletion/import, no branch/PR/settings change, no force-push, and no CP6 work. Local `main` is ahead of remote by the implementation and report commits; remote `main` is unchanged.
