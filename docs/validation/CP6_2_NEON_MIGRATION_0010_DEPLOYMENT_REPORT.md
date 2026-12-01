# CP6.2 Neon Migration 0010 Deployment Report

**Initial repository SHA:** `827c2079c23bffff4ea3d9e0587be93729561835`
**Target:** existing shared Neon development branch (`production` name, development scope), database `neondb`, PostgreSQL 18.7. No new project or permanent database was created.

## Preflight

Repository on `main`, clean except ignored local dependencies; single Alembic head `0010_user_preferences` with `down_revision=0009_cp54_idempotency`. Shared database read-only checks: revision `0009_cp54_idempotency`, `user_preferences` absent, users 2, sessions 2, organizations 2, memberships 2, scans 1, findings 251, AI usage events 2, quotas 2, rate-limit counters 0. `proteus_app`: non-superuser, `NOBYPASSRLS`. No running Neon operations. Migration role `proteus_owner`: non-superuser, `NOBYPASSRLS`, `CREATE` on `public`, revision 0009.

## Migration safety review

Migration 0010 creates only `user_preferences` (user_id PK/FK, JSONB preferences, version, updated_at, two check constraints), enables + forces RLS, adds three policies keyed to `current_user_id()`, grants SELECT/INSERT/UPDATE to `proteus_app`, and revokes the inherited DELETE privilege. No existing table, role, grant or data is altered. Upgrade/downgrade are narrowly scoped.

## Recovery mechanism

A temporary recovery branch named `cp62-migration-0010-recovery` was created from the current development branch and verified ready at revision `0009_cp54_idempotency` with matching row counts (users 2, organizations 2, scans 1, findings 251, AI usage 2). It was retained, not deleted. Recovery procedure: stop application writes, point runtime/migration connections at the recovery branch, restore the old schema by branching/repointing (no downgrade-only assumption), validate revision 0009 and application reads, then coordinate teammates before resuming writes. No destructive administrative workaround was attempted.

## Isolated verification

On the disposable local PostgreSQL instance, `alembic downgrade 0009` then `alembic upgrade head` both exited 0. Confirmed revision `0010_user_preferences`, four columns, three policies, RLS + FORCE RLS, and app grants INSERT/SELECT/UPDATE after the privilege tightening. Preference API tests: 4 passed. No shared Neon data was used for destructive tests.

## Execution

Two attempts failed before any schema change because the API-issued DSN lacked explicit TLS metadata while Alembic's `env.py` reads the URL directly. Root causes were identified and the URL was supplied with `sslmode=verify-full`; no retry was blind. Successful controlled execution: `0009_cp54_idempotency → 0010_user_preferences`, 2026-11-26 00:12:14–00:12:20 (local time), exit 0. No stamp, downgrade, or unrelated migration was executed.

## Post-migration verification

Shared Neon revision is `0010_user_preferences`. `user_preferences` exists with the expected columns; RLS enabled and FORCE RLS enabled; policies `user_preferences_select/insert/update` present; `proteus_app` grants `INSERT,SELECT,UPDATE` (no DELETE) verified as `proteus_owner`; `proteus_app` and `proteus_owner` remain non-superuser and `NOBYPASSRLS`. All pre-existing row counts are unchanged. FastAPI started against the shared Neon application role with no database errors; `/` returned 200, `/api/auth/me`, `/api/preferences`, and `/api/scans` returned 401 as expected. Authenticated preference PUT was not executed because no isolated test identity exists; that journey remains for CP6.3.

## Validation

Backend preference tests 4 passed on isolated DB; full backend suite earlier 933 passed, 2 skipped, 1 documented Windows-local flake. Frontend `npm test` 84 passed, `npm run lint` 0, `npm run build` 0. No credentials or connection strings were printed or committed.

## GitHub CI / final SHA

Published commit `ed63a9e04856ce18ad99c8d9c28c33bf2bcc877c` contained the migration privilege tightening and this report. GitHub backend CI run `45693078457` (check `139483321636`) and frontend CI run `45693078225` (check `139483321522`) both completed with **success**. The documentation commit recording these identifiers is the current tip of local and remote `main`.

## Limitations / next checkpoint

Authenticated end-to-end preference write and permission-denied cross-user checks on shared Neon are pending an isolated test identity in CP6.3. The recovery branch is intentionally retained.
