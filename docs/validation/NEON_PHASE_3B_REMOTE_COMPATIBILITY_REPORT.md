# NEON Phase 3B — Remote Connectivity & Managed PostgreSQL Compatibility Report

**Date:** 2026-11-23  
**Classification:** **B — CONNECTIVITY VERIFIED; COMPATIBILITY LIMITATIONS REMAIN**  
**Mode:** Remote read-only verification completed. No Neon writes, no role creation, no schema changes, no Alembic upgrades, no data import, no cutover.

## 1. Target identity

- **Connection:** Direct Neon endpoint from `NEON_DATABASE_URL` in `.env` (pooler not used; `host_is_pooler=False` verified by masked check). Credentials not printed/logged.
- **Current database:** `neondb`
- **Current user:** `neondb_owner`
- **DB owner:** `neondb_owner`
- **Expected project name:** `proteus-development` (owner-stated). **Not confirmable from SQL alone**; owner must confirm this `neondb` endpoint belongs to intended dev project and is not production.
- **Target state:** public schema empty (no tables, no objects, no functions; `alembic_version` absent).

## 2. PostgreSQL version

- `version()`: PostgreSQL 18.7 (84da7d8) on aarch64-unknown-linux-gnu, compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, 64-bit
- `server_version`: 18.7 (84da7d8)

**Compatibility note:** Source/local rehearsal baseline is PG 16.16; repository migrations validated locally on PG16. Target is PG 18.7 — major-version delta. SQLAlchemy/asyncpg/PG18 are generally compatible, but PROTEUS migrations and CP5 SQL should be rehearsed on PG18 disposable target before remote migration.

## 3. TLS verification

- `pg_stat_ssl.ssl` for backend: `false` (as observed via read-only query). 
- Connection was attempted with asyncpg SSL context (sslmode param present in DSN; script used default verification context). **Observation is ambiguous** and must not be treated as proof of plaintext transport; Neon may terminate/proxy TLS. 
- **Action required:** confirm Neon endpoint enforces SSL and that client-side verification mode is `verify-full` in actual app/migration config before cutover. Do not disable cert verification.

## 4. Database ownership

- `neondb` owner: `neondb_owner`
- `public` schema owner: `pg_database_owner`, ACL `{pg_database_owner=UC/pg_database_owner,=U/pg_database_owner}`
- `neondb_owner` has `has_schema_privilege(public, CREATE/USAGE)=true` and DB CREATE/TEMP/CONNECT true.

## 5. Role and privilege findings

### Current role (neondb_owner)
`rolsuper=false, rolinherit=true, rolcreaterole=true, rolcreatedb=true, rolcanlogin=true, rolreplication=true, rolbypassrls=true, rolconnlimit=-1`

### Visible roles
Includes Neon-managed roles: `cloud_admin` (superuser), `neon_service`, `neon_superuser` (NOLOGIN), `neondb_owner`, `token_roles`, standard pg_* roles.

### Memberships (visible)
`neondb_owner` and `neon_service` are members of `neon_superuser`; neon_superuser has admin_option memberships in pg_create_subscription/maintain/monitor/read_all_data/signal_autovacuum_worker/signal_backend/write_all_data.

### Assessment
- `neondb_owner` is admin-like (CREATEROLE, CREATEDB, BYPASSRLS, REPLICATION, member of neon_superuser). It is **not** suitable as normal PROTEUS runtime app role.
- CREATEROLE suggests role creation may be possible, but actual CREATE ROLE/GRANT/ALTER ROLE behavior on Neon-managed roles must be confirmed by authorized write test.
- BYPASSRLS on neondb_owner means it can bypass RLS; bootstrap/migration/import steps must be carefully controlled and never granted to proteus_app.
- Schema public is owned by `pg_database_owner`; 0006 migration temporarily grants CREATE on schema public to CP5 fn owners and revokes — requires verification under Neon.

## 6. Existing target objects

- `public` tables: none
- `public` objects: none
- `public` functions: none
- `alembic_version`: absent
- Extensions: `plpgsql` 1.0 only

Target appears empty (read-only observation). Safe for no-write state; no remote DDL/DML performed.

## 7. Bootstrap compatibility assessment

| Area | Read-only observation | Status |
|---|---|---|
| Role creation | current role has CREATEROLE; neon_superuser membership visible | **Likely possible, unverified by write** |
| NOLOGIN roles | PG supports; Neon allows role management generally | **Unverified by write** |
| Role membership / GRANT role to proteus_owner | requires admin/membership rights | **Unverified by write** |
| ALTER FUNCTION ... OWNER TO | 0006 requires proteus_owner member of fn-owner roles and temporary CREATE on schema | **Unverified by write** |
| SECURITY DEFINER | PG feature supported; prior local rehearsal passed | **Likely supported, unverified on Neon PG18** |
| FORCE RLS | PG feature supported | **Likely supported, unverified on Neon PG18** |
| Schema ownership | public owned by pg_database_owner, not neondb_owner | **Potential limitation; verify** |
| CREATE/REVOKE on public schema by fn-owner roles | 0006 does this during migration window | **Unverified on Neon** |

## 8. Restore privilege assessment

- Local rehearsal used `pg_restore --data-only --no-owner --no-acl --disable-triggers`.
- `--disable-triggers` requires triggers to be disabled; on PostgreSQL this typically requires superuser-like privileges or table ownership constraints; Neon managed roles may not permit it as used.
- **Risk:** data import may fail or require alternative. Safer alternatives: dependency-ordered table import with constraints deferred where possible; `session_replication_role='replica'` only if authorized and capability-verified (can bypass triggers/FKs — high integrity risk, must be tightly scoped and reset). 
- **Recommendation:** do not use `--disable-triggers` on Neon without authorized capability test on disposable Neon branch/DB. Prefer dependency-ordered import with explicit FK handling.

## 9. Quota initialization strategy

Phase 3A finding F-001 remains: `proteus_owner` cannot insert missing `organization_ai_quotas` under FORCE RLS after 0006 drops backfill policies.

Safest Neon candidate (not executed):
1. During authorized migration window, use controlled admin role (not app role) to run auditable insert-only SQL for missing quota rows with approved defaults (`free`,100,1000,25,2000000,10000000), `ON CONFLICT DO NOTHING`.
2. Verify 0 missing before/after; record inserted IDs/counts in migration log outside repo.
3. Do not alter RLS policies permanently; do not grant proteus_app insert on counters/quotas. 
4. Revoke any temporary privilege if used. Prefer single audited SQL over policy changes.

Requires authorized write test on disposable Neon branch/DB.

## 10. Security risks

- **PG18 vs PG16:** migration/SQL behavior drift possible; rehearse on PG18 before remote migration.
- **neondb_owner BYPASSRLS/CREATEROLE/CREATEDB:** powerful admin; never use for app runtime; restrict credentials.
- **TLS ambiguity:** pg_stat_ssl reported false; confirm end-to-end TLS enforcement.
- **Disable-triggers workaround:** can bypass integrity controls; avoid unless tightly controlled and verified.
- **Target identity:** DB name is `neondb`; project name not SQL-confirmable. Owner must confirm intended dev target.

## 11. Unverified write-dependent capabilities

- CREATE ROLE / NOLOGIN roles on Neon as neondb_owner/neon_superuser member
- GRANT role memberships for fn-owner transfer
- ALTER FUNCTION OWNER TO under 0006 pattern
- CREATE/REVOKE on public schema for fn-owner roles
- Alembic 0001–0008 on PG18/Neon
- Data import method (`pg_restore --disable-triggers`, `session_replication_role`, or dependency-ordered)
- Post-import quota init via admin role under FORCE RLS
- Actual SSL enforcement/cert verification behavior through chosen driver path

## 12. Exact next approval required

1. **Owner confirms target** is intended `proteus-development` dev database (not production) and accepts PG18.7 delta risk.
2. Authorize a **disposable Neon branch/database write test** (no production/dev data import) to verify: role bootstrap, Alembic 0001–0008 on PG18, function ownership transfer, data-import privilege method, and quota-init admin procedure. Still no app cutover.
3. After successful disposable Neon write test, request separate **Gate 3** authorization for actual remote migration/import.

## Confirmation

No Neon writes, schema changes, role creation, data imports, Alembic upgrades, or application cutover occurred. Verification used read-only SQL only. Credentials were not printed or logged.