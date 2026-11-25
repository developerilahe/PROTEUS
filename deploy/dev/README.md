# LEGACY DIAGNOSTICS ONLY — Local PostgreSQL (CP1)

> **Not part of the supported PROTEUS development workflow.** Teammates use the
> shared Neon development database and do not need Docker or local PostgreSQL.
> See `docs/SHARED_NEON_DEVELOPMENT.md`. The contents below are retained only as
> a historical reference for disposable local schema/role diagnostics.

This directory originally supported a disposable local PostgreSQL 16 instance for
development and a separate migration/application role.

1. `cp deploy/dev/.env.example .env` (PowerShell: `Copy-Item deploy/dev/.env.example .env`)
2. Replace the three password placeholders in `.env`.
3. `docker compose -f docker-compose.dev.yml up -d`
4. Export the two URLs from `.env` in the shell that starts FastAPI:

```powershell
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:...@127.0.0.1:55432/proteus'
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:...@127.0.0.1:55432/proteus'
```

5. Apply migrations:

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

The application role `proteus_app` has no `CREATE` privilege and does not own
tables. The migration owner `proteus_owner` owns the schema and applies
migrations. RLS policies for future tenant tables must be created with
`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` so the owner cannot
bypass them accidentally.

## CP5 reconciliation (AR-003)

The CP5 maintenance command exists; recurring scheduling is **PENDING DEPLOYMENT** until operations installs and verifies it. See `deploy/dev/CP5_RECONCILIATION_RUNBOOK.md` for the required schedule, credential isolation, overlap prevention, monitoring, backlog checks, and manual recovery procedure.

## CP5.2 security migration (0006 -> 0007)

Existing 0006 installations require `alembic upgrade head` under the migration-owner
identity to apply `0007_cp52_ledger_rls_isolation`. This replaces only the two AI
ledger application SELECT policies; editing an already-applied 0006 file is not
a deployment mechanism. Verify the target database and deploy through the normal
owner-approved process; this remediation tested disposable PostgreSQL only.

0007 deliberately blocks downgrade because reverting would restore AR-001's
cross-organization read vulnerability. Use a reviewed forward migration for a
correction. Never use the disposable tests' version-stamp/reset procedure on a
persistent deployment.

## CP5 bootstrap for existing PostgreSQL volumes (0005 -> 0006)

Docker entrypoint init scripts in `/docker-entrypoint-initdb.d` run **only on an
empty data volume**. Existing installations already at migration `0005` must run
the privileged CP5 role bootstrap **before** `alembic upgrade head` to `0006`.

**Required privileges:** a PostgreSQL superuser or role with `CREATEROLE` (the
container `POSTGRES_USER` / local superuser). Alembic (`proteus_owner`) has no
CREATEROLE and must not run this bootstrap.

**Fresh installation:** run `docker compose ... up -d` on an empty volume; init
scripts `01_roles.sh` and `02_cp5_roles.sh` execute automatically, then run
`alembic upgrade head`.

**Existing installation at 0005:**

1. Ensure `PROTEUS_DB_MAINT_PASSWORD` and `PROTEUS_DB_OPERATOR_PASSWORD` are set
   in the privileged shell environment (secret store / env; never commit).
2. Run bootstrap as the privileged PostgreSQL identity:
   ```powershell
   docker exec -e POSTGRES_USER=<superuser> -e POSTGRES_DB=proteus `
     -e PROTEUS_DB_MAINT_PASSWORD=$env:PROTEUS_DB_MAINT_PASSWORD `
     -e PROTEUS_DB_OPERATOR_PASSWORD=$env:PROTEUS_DB_OPERATOR_PASSWORD `
     proteus-dev-postgres sh /docker-entrypoint-initdb.d/02_cp5_roles.sh
   ```
   Or run equivalent idempotent SQL as superuser/CREATEROLE.
3. Verify roles exist (no passwords displayed):
   ```sql
   SELECT rolname, rolcanlogin, rolbypassrls, rolsuper, rolcreaterole
   FROM pg_roles
   WHERE rolname IN ('proteus_maint','proteus_operator',
     'proteus_cp5_quota_fn_owner','proteus_cp5_idempotency_fn_owner',
     'proteus_cp5_reconcile_fn_owner','proteus_cp5_ratelimit_fn_owner',
     'proteus_cp5_recovery_fn_owner')
   ORDER BY rolname;
   ```
4. Run migration as migration owner: `alembic upgrade head`.
5. Verify `0006_ai_usage_quotas_rate_limits` is current and CP5 functions/tables exist.

**Idempotency/failure recovery:** `02_cp5_roles.sh` is idempotent (role creation
uses `WHERE NOT EXISTS`; grants/ALTER ROLE are safe to rerun). If bootstrap fails,
fix the privileged identity/secret env and rerun it before retrying migration.
Do not run migration 0006 before bootstrap succeeds.

Initialization runs only on an empty volume. Removing the volume destroys
local data; do it only when you intend to reset.
