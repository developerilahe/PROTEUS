# Neon Connection & Security Readiness Report

**Date:** 2026-11-23  
**Classification:** **B — LOCAL PREPARATION COMPLETE, REMOTE VERIFICATION PENDING**  
**Mode:** Phase 2 local implementation and non-destructive verification only. No remote DB writes, no role creation on Neon, no schema/data import, no Alembic upgrade on Neon, no cutover.

## 1. Repository baseline

- Branch: `main`
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`
- Status: pre-existing dirty/untracked worktree preserved; Phase 2 status captured at `C:\Users\hm\AppData\Local\Temp\opencode\neon-phase2-status.txt`.
- Alembic heads: `0008_cp53_quota_admission (head)`
- Existing DB config: `db/config.py`, `db/engine.py`, `alembic.ini`, `migrations/env.py`, `deploy/dev/.env.example`, `deploy/dev/init/01_roles.sh`, `deploy/dev/init/02_cp5_roles.sh`, `docker-compose.dev.yml`.
- No historical migration files (0001–0008) or historical validation reports modified.

## 2. Verified local baseline (reverified)

| Item | Value |
|---|---|
| Source container | `proteus-cp1-postgres` (`postgres:16`) |
| Source port | `127.0.0.1:55432->5432/tcp` |
| Source DB | `proteus_cp1_test` |
| Source PG version | 16.16 (Debian 16.16-1.pgdg13+1) |
| Source Alembic | `0005_persistent_intelligence` |
| Repo head | `0008_cp53_quota_admission` |
| Disposable test container | `proteus-cp51-test` 55433, DB `proteus`, alembic 0008 — not source |
| Prior backup | `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_20261123-223827.dump`, 156318 bytes, SHA-256 `20CC7B8EEB9A5EE065F47C487F188A347DE35941053274F252CE0EF6FDE3C4B0`, pg_restore list OK, restore rehearsal PASS |

Source database untouched.

## 3. Neon environment discovery

- Process env inspected for `PROTEUS_DATABASE_URL`, `PROTEUS_MIGRATION_DATABASE_URL`, `PROTEUS_MAINT_DATABASE_URL`, `PROTEUS_OPERATOR_DATABASE_URL`, `NEON_DATABASE_URL`, `NEON_PROJECT`, `DATABASE_URL`: **all not set**.
- No Neon connection string found; none invented.
- Remote Neon connectivity/capability checks: **PENDING** (no target configured).
- Required before Gate 2/3: owner provides Neon project `proteus-development` (PG16) direct connection details through secure channel; confirm intended dev target and data-handling approval.

## 4. TLS/connection configuration changes

**Implemented (local code):**
- `db/config.py`: added `sslmode` parsing/normalization from URL query (`ssl`, `sslmode`) or `PROTEUS_DB_SSLMODE`; strips SSL query params from SQLAlchemy URL and resolves asyncpg SSL via `sqlalchemy_connect_args()`.
- Supported modes: `disable`, `require`, `verify-ca`, `verify-full` (+ common aliases). Unknown modes rejected.
- Certificate verification remains enabled for SSL modes (`create_default_context()`; `verify-ca` disables hostname check only; `require/verify-full` keep hostname verification). No cert verification disabled.
- Default behavior unchanged for local Docker (no SSL when unset).
- `db/engine.py`: uses `settings.sqlalchemy_connect_args()`; retains `pool_pre_ping=True`, `pool_recycle=1800`, timeouts.
- Transaction pooling not enabled by default.

**Local verification:** `tests/test_db_config.py` — 26 passed (includes new SSL parsing/args tests).

## 5. Role/bootstrap compatibility

**Inspected:** `deploy/dev/init/01_roles.sh`, `02_cp5_roles.sh`, migrations 0006–0008, CP5 reports/spec.

**Required roles:** `proteus_owner`, `proteus_app`, `proteus_maint`, `proteus_operator`, `proteus_cp5_quota_fn_owner`, `proteus_cp5_idempotency_fn_owner`, `proteus_cp5_reconcile_fn_owner`, `proteus_cp5_ratelimit_fn_owner`, `proteus_cp5_recovery_fn_owner`.

**Compatibility findings:**
- Existing bootstrap assumes CREATEROLE/superuser-like admin and local Docker patterns (`ALTER DATABASE ... OWNER TO`, schema ownership). Neon may restrict DB ownership changes; role creation/membership may work for project admin but must be verified.
- 0006 requires proteus_owner membership in fn-owner roles for `ALTER FUNCTION ... OWNER TO`; also temporarily grants/revokes CREATE on schema public to fn-owner roles. This is the main Neon compatibility risk.
- 0006/0007/0008 preserve SECURITY DEFINER, FORCE RLS, restricted grants, safe search_path. No weakening proposed.

**Preparation implemented:** `deploy/dev/neon/bootstrap_roles.sql` — idempotent Neon-oriented bootstrap (no hardcoded passwords, no superuser/bypassrls/createrole/createdb grants, explicit role membership/USAGE grants, verification queries). Not executed on Neon.

**Local bootstrap verification:** ran bootstrap script against disposable local DB `proteus_neon_bootstrap_test_20261123` in `proteus-cp1-postgres`; exit 0; roles created with expected NOBYPASSRLS/NOSUPERUSER/NOCREATEROLE/NOCREATEDB and expected fn-owner memberships; temp DB dropped.

## 6. Migration 0005→0008 compatibility

- Source: 0005. Target repo head: 0008. 0006–0008 inspected; 0006/0007 have no table-shape changes to 0005 core tables, add CP5 tables/functions/RLS/grants/backfill. 0008 rewrites function + trigger.
- **Strategy B remains recommended:** Alembic build schema to 0008 on empty Neon DB, then data-only import 0005 data in dependency order.
- **Critical caveat:** 0006 backfills `organization_ai_quotas` for existing orgs during migration. If orgs are imported *after* 0006 has run on an empty DB, imported orgs will lack quota rows. A safe, auditable post-import initialization is required (insert default free quota rows for orgs missing quota rows only; no overwrite; use approved defaults 100/1000/25/2M/10M, plan `free`). Do not invent values.
- Triggers/FK/sequence reset must be handled during data import. `alembic_version` must remain 0008.
- Not executed.

## 7. Local compatibility verification

| Check | Result |
|---|---|
| `tests/test_db_config.py` | 26 passed |
| Neon bootstrap SQL on disposable local DB | PASS (created/verified/dropped) |
| Prior source backup restore rehearsal | PASS (from Phase 1 evidence) |
| Full 0005->0008 data rehearsal on disposable PG16 | NOT RUN in this phase (recommended before Gate 3/4) |

## 8. Remote Neon read-only verification

**Not performed — no Neon target configured in environment.** No remote queries executed. No writes attempted.

## 9. Exact files created or modified

**Created:**
- `deploy/dev/neon/bootstrap_roles.sql`
- `docs/deployment/NEON_TEAM_DEVELOPMENT_SETUP.md`
- `docs/validation/NEON_CONNECTION_SECURITY_READINESS_REPORT.md`

**Modified (Phase 2 scope):**
- `db/config.py` — SSL mode parsing/normalization and asyncpg connect args
- `db/engine.py` — use `settings.sqlalchemy_connect_args()`
- `tests/test_db_config.py` — SSL config parsing tests
- `docs/deployment/NEON_DATA_MIGRATION_PLAN.md` — Phase 2 updates (if updated in this pass)

**Not modified:** historical migrations 0001–0008, historical validation reports, unrelated CP5.3 app behavior, pre-existing dirty files.

## 10. Outstanding blockers

- **B1:** No Neon target credentials/project configured; remote read-only verification pending.
- **B2:** Neon role/bootstrap capability (CREATEROLE, role membership, schema/db ownership, function ownership transfer, CREATE grant/revoke) unverified on actual Neon.
- **B3:** Strategy B post-import quota-row initialization procedure must be executed/validated during authorized migration.
- **B4:** Full 0005->0008 disposable rehearsal with real backup data not yet run in this phase.
- **B5:** Owner confirmation needed that source data can be exported to Neon dev and handled as sensitive dev data.

## 11. Required owner approval

- **Gate 2:** authorize/enable read-only Neon target verification once secure connection details are provided.
- **Gate 3:** explicit authorization for remote role/bootstrap creation, schema build, and/or data import on Neon. **No remote writes performed.** 

## 12. Confirmation

No remote database writes, no data imports, no Alembic upgrade on Neon, and no application cutover occurred. Source database `proteus_cp1_test` remains untouched. Disposable local bootstrap test DB was created and dropped.