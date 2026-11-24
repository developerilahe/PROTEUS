# PROTEUS — Neon Team Development Setup

**Date:** 2026-11-23  
**Status:** Preparation/compatibility guidance. No Neon writes or cutover performed.

## Purpose

Enable multiple teammates to run PROTEUS locally (FastAPI + frontend) against a shared Neon PostgreSQL development database, while preserving PROTEUS security boundaries and CP5 invariants.

## Architecture

- **Each developer:** runs FastAPI locally, runs frontend locally, uses their own local disposable PostgreSQL for destructive tests.
- **Shared dev DB:** Neon PostgreSQL project `proteus-development` (PG16 recommended), direct endpoint initially.
- **No shared admin credentials:** only one authorized migration maintainer holds migration/admin bootstrap credentials.
- **No production/customer data** in shared development.

## Connection configuration

Set environment variables in the shell that starts FastAPI/Alembic (do not commit secrets):

```powershell
# Runtime application role (restricted, NOBYPASSRLS, no DDL)
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:<SECRET>@<NEON_HOST>/proteus?sslmode=verify-full'

# Migration owner role (authorized maintainer only)
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:<SECRET>@<NEON_HOST>/proteus?sslmode=verify-full'

# Optional maintenance/operator roles (only where needed)
$env:PROTEUS_MAINT_DATABASE_URL = 'postgresql+asyncpg://proteus_maint:<SECRET>@<NEON_HOST>/proteus?sslmode=verify-full'
$env:PROTEUS_OPERATOR_DATABASE_URL = 'postgresql+asyncpg://proteus_operator:<SECRET>@<NEON_HOST>/proteus?sslmode=verify-full'

# Optional tuning
$env:PROTEUS_DB_POOL_SIZE = '5'
$env:PROTEUS_DB_MAX_OVERFLOW = '5'
$env:PROTEUS_DB_POOL_TIMEOUT = '10'
$env:PROTEUS_DB_CONNECT_TIMEOUT = '5'
$env:PROTEUS_DB_SSLMODE = 'verify-full'   # optional override; URL ssl/sslmode also supported
```

## TLS behavior

- PROTEUS now parses `ssl`/`sslmode` from DB URL query or `PROTEUS_DB_SSLMODE`.
- Supported: `disable`, `require`, `verify-ca`, `verify-full` (and aliases `true/1/on`, `false/0/off`).
- **Neon:** use `verify-full` (recommended) or `require` as configured; PROTEUS maps these to SSL contexts with certificate verification enabled. Do not disable certificate verification.
- **Local Docker:** default is no forced SSL (`PROTEUS_DB_SSLMODE` unset / `disable`), preserving existing behavior.
- Driver: asyncpg via SQLAlchemy `postgresql+asyncpg`; SSL is passed through `connect_args["ssl"]`.

## Role separation

| Role | Type | Who gets it | Purpose |
|---|---|---|---|
| `proteus_app` | LOGIN | App runtime / developers for local app run | DML only as granted; NOBYPASSRLS; no DDL/admin |
| `proteus_owner` | LOGIN | Authorized migration maintainer only | Alembic migrations/schema ownership tasks |
| `proteus_maint` | LOGIN | Maintenance operator only | Reconciliation/maintenance |
| `proteus_operator` | LOGIN | Support/operator only | Recovery/audit |
| `proteus_cp5_*_fn_owner` | NOLOGIN | No human login | SECURITY DEFINER function owners |

Never distribute Neon admin or migration credentials to all developers. Revoke individual credentials on teammate departure.

## Migrations and schema changes

- One authorized migration operator runs Alembic.
- Coordinate schema changes via PRs; avoid conflicting Alembic heads.
- Test migrations on disposable local PostgreSQL 16 first.
- Do not run destructive test suites against shared Neon.
- Consider Neon branches for schema-changing experiments; merge only reviewed migrations.

## Local testing

- Use disposable local PostgreSQL (docker compose/dev containers) for tests, including destructive/integration suites.
- Keep `proteus-cp51-test` (55433) as disposable CP5 test DB; never treat it as dev source.
- Verify `alembic heads` and run targeted pytest before sharing schema changes.

## Security rules

- No secrets in Git, logs, or reports.
- No TLS verification disabled.
- No RLS/FORCE RLS weakening for convenience.
- No shared mutable app/admin credential.
- No direct Neon writes without explicit owner authorization gate.