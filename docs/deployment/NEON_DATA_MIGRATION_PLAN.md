# PROTEUS — Neon Data Migration Plan

**Date:** 2026-11-23  
**Status:** DRAFT — PREPARATION/COMPATIBILITY UPDATED. No Neon writes, no remote role modification, no application cutover performed.  
**Execution gate:** Stop before any remote database write. **Gate 3 — Remote migration authorization** still required.

## Phase 2 update (2026-11-23)

- **SSL/TLS config implemented locally:** `db/config.py` + `db/engine.py` now support `ssl`/`sslmode` URL query or `PROTEUS_DB_SSLMODE` (`disable|require|verify-ca|verify-full`), mapped to asyncpg SSL context with certificate verification enabled. Local Docker default remains no forced SSL. `tests/test_db_config.py` pass (26).
- **Neon bootstrap prepared:** `deploy/dev/neon/bootstrap_roles.sql` created (idempotent, no hardcoded passwords, no BYPASSRLS/SUPERUSER/CREATEROLE/CREATEDB). Locally verified on disposable DB in `proteus-cp1-postgres` (create/verify/drop passed).
- **Neon env discovery:** no Neon connection vars configured in process env; remote read-only verification pending.
- **0005→0008 caveat confirmed:** 0006 backfills `organization_ai_quotas` for orgs existing at migration time. Strategy B (Alembic to 0008, then data-only 0005 import) requires a post-import, auditable default-quota initialization for imported orgs missing quota rows (approved defaults only; no overwrite).
- **No remote writes/data import/cutover performed.**

## 1. Source inventory

| Item | Verified value | Evidence |
|---|---|---|
| Source container | `proteus-cp1-postgres` (Docker, local) | `docker ps`, `docker inspect` |
| Source image | `postgres:16` | `docker inspect` |
| Source host:port | `127.0.0.1:55432 -> 5432/tcp` | `docker inspect` port bindings |
| Source DB name | `proteus_cp1_test` | `psql -Atc "SELECT current_database()..."` after listing DBs (`postgres`, `proteus_cp1_test`) |
| PostgreSQL version | 16.16 (Debian 16.16-1.pgdg13+1) | `SHOW server_version` |
| DB size | 11 MB | `pg_database_size` |
| Alembic revision | `0005_persistent_intelligence` | `SELECT version_num FROM alembic_version` |
| Repo migration head | `0008_cp53_quota_admission` | `alembic heads` in repo; migrations 0001-0008 present |
| Schemas | `public` (owner `proteus_cp1_owner`) | catalog query |
| Extensions | `plpgsql 1.0` | `pg_extension` |
| Roles (non-pg) | `postgres` (superuser), `proteus_cp1_app` (LOGIN, NOBYPASSRLS), `proteus_cp1_owner` (LOGIN, NOBYPASSRLS) | `pg_roles` |
| Tables | 13 public tables (0005-era) | `pg_stat_user_tables` |
| RLS/FORCE RLS | Enabled on CP3/CP4 tenant tables per 0005 schema; see inventory | catalog query; backup TOC |
| Functions | `cleanup_url_inspections`, `current_organization_id`, `current_user_id`, `is_active_organization_member`, `list_queued_scans`, `recover_interrupted_scans` | catalog query |

### Exact row counts (verified)

| Table | Rows |
|---|---:|
| alembic_version | 1 |
| users | 1 |
| organizations | 1 |
| organization_memberships | 1 |
| scans | 1 |
| scan_findings | 251 |
| scan_summaries | 1 |
| scan_clusters | 0 |
| url_inspections | 0 |
| user_sessions | 1 |
| password_reset_tokens | 0 |
| invitations | 1 |
| organization_invitations | 0 |

### Not the source

- `proteus-cp51-test` on port 55433, DB `proteus`, alembic `0008_cp53_quota_admission` — disposable CP5 test container. **Not used as migration source.**
- No Windows `postgres*` service found.

### Sensitive data note

The source contains authentication-related records (`users`, `user_sessions`, `password_reset_tokens`, invitations). Password hashes/session tokens must not be exposed in reports or committed artifacts. Backup files are treated as sensitive and stored outside the repository. The data appears to be small local development data (1 user, 1 scan), not confirmed as regulated/customer production data; owner should confirm before any remote export.

## 2. Backup procedure and verification

### Backup

- Tool: `pg_dump` inside `postgres:16` container (`pg_dump (PostgreSQL) 16.16 (Debian 16.16-1.pgdg13+1)`).
- Timestamp: 2026-11-23 18:38:28 UTC (archive metadata).
- Source: `proteus_cp1_test` on `proteus-cp1-postgres`.
- Format: PostgreSQL custom (`--format=custom --no-owner --no-acl`).
- File: `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_20261123-223827.dump`
- Size: 156,318 bytes
- SHA-256: `20CC7B8EEB9A5EE065F47C487F188A347DE35941053274F252CE0EF6FDE3C4B0`
- Exit status: 0
- Archive readability: `pg_restore --list` succeeded; TOC entries 151; list saved to `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\pg_restore_list.txt`.

### Restore rehearsal

- Performed on: fresh disposable DB `proteus_neon_rehearsal_20261123` in `proteus-cp1-postgres` (created, restored, verified, dropped).
- Command: `pg_restore -U postgres -d <tempdb> --no-owner --no-acl <dump>`
- Restore exit: 0
- Post-restore checks: `alembic_version=0005_persistent_intelligence`, `users=1`, `scan_findings=251`, `scans=1`.
- Temp DB dropped after verification. Source DB untouched.

### Limitations

- Readable archive and local rehearsal are not proof of Neon restore success.
- Backup is consistent at dump time; no write freeze was enforced. Source may diverge before authorized cutover.
- Backup contains sensitive auth/session data; keep encrypted/restricted and outside Git. Do not upload to third-party storage without owner authorization.

## 3. Neon compatibility findings

| Area | Finding | Risk / action |
|---|---|---|
| PG major version | Source is PG16.16; Neon project should use PG16 for compatibility. | Low if PG16 selected. |
| Managed privileges | Neon admin is not unrestricted superuser. CREATEROLE/superuser-dependent bootstrap must be adapted. | **Medium.** `02_cp5_roles.sh` expects superuser/CREATEROLE; must be reviewed for Neon role model. |
| Role creation | Neon allows role management through its SQL/API depending on plan; NOLOGIN roles may be supported but require verification. | **Medium.** Verify CP5 NOLOGIN function-owner roles and role memberships (`GRANT fn_owner TO proteus_owner`). |
| Ownership | `ALTER ... OWNER TO` requires membership in target role. | **Medium.** Same as CP5 bootstrap constraint; must be executable on Neon. |
| RLS/FORCE RLS | Standard PG feature; expected compatible. | Low, but must verify effective behavior under actual Neon roles. |
| SECURITY DEFINER | Supported in PG; Neon may have restrictions on owner/privileges. | **High to verify.** CP5 has 6 definers + reconciliation/recovery; search_path and owner grants must be preserved. |
| Extensions | Source uses only `plpgsql`. | Low. |
| Triggers | 0008 adds `guard_ai_quota_marker` trigger. | Low, standard. |
| set_config / SET LOCAL | Used by tenancy/db_context; requires direct connection semantics, not transaction-pooling surprises. | **High.** Do not enable PgBouncer/transaction pooling until verified. |
| asyncpg SSL | Neon requires SSL. Implemented in `db/config.py`/`db/engine.py`: `ssl/sslmode` URL query or `PROTEUS_DB_SSLMODE` mapped to asyncpg SSL context; cert verification enabled. Local Docker unchanged when unset. | **Addressed locally; remote Neon verification pending.** |
| Connection limits | Neon enforces connection limits; pool sizing/recycle must fit. | Medium. |
| Idle/suspend | Neon may suspend compute; `pool_pre_ping=True` helps. | Low/Medium. |

**Compatibility classification:** No known hard blocker from static review, but Neon role/bootstrap and SECURITY DEFINER/NOLOGIN capability must be verified on the actual target before remote migration (Gate 2/3).

## 4. Target role/security bootstrap

Required roles for current repo (0008):

| Role | Kind | Purpose |
|---|---|---|
| `proteus_owner` | LOGIN | Migration owner, schema/table owner, no CREATEROLE required after bootstrap |
| `proteus_app` | LOGIN | Runtime app role; DML only as granted; NOBYPASSRLS |
| `proteus_maint` | LOGIN | Maintenance/reconciliation only |
| `proteus_operator` | LOGIN | Recovery/audit only |
| `proteus_cp5_quota_fn_owner` | NOLOGIN | Quota definer owner |
| `proteus_cp5_idempotency_fn_owner` | NOLOGIN | Idempotency definer owner |
| `proteus_cp5_reconcile_fn_owner` | NOLOGIN | Reconciliation definer owner |
| `proteus_cp5_ratelimit_fn_owner` | NOLOGIN | Rate-limit definer owner |
| `proteus_cp5_recovery_fn_owner` | NOLOGIN | Recovery definer owner |

Bootstrap principle: use Neon-appropriate privileged role only for bootstrap; never as app runtime. Separate credentials for app/migration/maint/operator. Do not distribute migration/admin credentials to all developers.

`02_cp5_roles.sh` is a reference; adapt to Neon's actual privilege model. Verify idempotency and absence of SUPERUSER/BYPASSRLS/CREATEROLE/CREATEDB on created roles.

## 5. Selected restore strategy

**Recommended: Strategy B — Migration-built schema plus data-only import** (pending Gate 3 authorization and Neon compatibility verification).

### Rationale

- Source is at 0005 with CP1 role names; repo/runtime expects 0008 and CP5 role model.
- `0006-0008` add CP5 tables/functions/policies; no existing 0005 table column alterations detected by static grep. 0005 data tables appear structurally compatible.
- Clean 0008 schema via Alembic avoids carrying 0005-era ownership/grant/policy artifacts.
- Data-only import minimizes schema/security drift.

### Rejected/conditional alternatives

- **Strategy A (full logical restore):** would restore 0005 schema/roles/policies and require complex remap + Alembic upgrade in-place. Higher risk of role/ownership conflicts.
- **pg_dump --schema-only from 0008 test DB:** possible, but less authoritative than Alembic on target and may carry environment-specific owners.

### Planned Strategy B steps (not executed)

1. Create/verify Neon project `proteus-development` (PG16). Owner authorization required.
2. Bootstrap roles on Neon using adapted, least-privilege script; verify role attributes.
3. Set `PROTEUS_MIGRATION_DATABASE_URL` to Neon migration role (secret, not in repo).
4. Run `alembic upgrade head` to 0008 on empty Neon DB.
5. Verify schema/migration head/roles/RLS/functions.
6. Freeze source writes (Gate 4). Take final consistent backup and checksum.
7. Import data-only for 0005-era data tables in dependency-safe order, `--no-owner --no-acl`, disabling/restoring triggers only if necessary and only in isolated window with full security re-verification. Preferred: use `pg_restore --data-only --table=...` or generated `COPY`/`INSERT` with FK ordering.
8. Reset sequences to `max(id)`/appropriate values.
9. **Post-import quota initialization (required for Strategy B):** 0006's backfill ran when the 0008 schema was built on an empty DB. Imported 0005 organizations will lack `organization_ai_quotas` rows. Insert only missing rows using approved CP5.3 defaults (`plan_code='free'`, 100/1000/25/2M tokens/10M cost micros), `ON CONFLICT DO NOTHING`/equivalent, auditable count reported. Do not overwrite existing quota rows.
10. Confirm `alembic_version` remains `0008`.
11. Run validation plan (section 8-10). Do not enable app traffic before validation passes.

### Data import table order (dependency-safe, draft)

`users` → `organizations` → `organization_memberships` → `invitations` / `organization_invitations` → `password_reset_tokens` → `user_sessions` → `scans` → `scan_findings` → `scan_summaries` → `scan_clusters` → `url_inspections`. Exclude `alembic_version` from data import. CP5 tables remain empty unless source had them (source 0005 does not).

## 6. Migration execution commands (placeholders only)

```powershell
# PLACEHOLDERS - DO NOT RUN without Gate 3/4 authorization.
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:<SECRET>@<NEON_HOST>/proteus?ssl=require'
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:<SECRET>@<NEON_HOST>/proteus?ssl=require'

# Backup (local source)
docker exec proteus-cp1-postgres pg_dump -U postgres -d proteus_cp1_test --format=custom --no-owner --no-acl -f /tmp/proteus.dump
docker cp proteus-cp1-postgres:/tmp/proteus.dump <SECURE_BACKUP_PATH>

# Schema build (Neon, authorized)
.\.venv\Scripts\python.exe -m alembic upgrade head

# Data restore (authorized, after freeze) - example shape only
pg_restore --data-only --no-owner --no-acl --dbname="<NEON_MIGRATION_URL>" --table=users ... <SECURE_BACKUP_PATH>
```

Do not put secrets in command history. Use secret manager/env injection. Do not run against production/shared Neon before explicit authorization.

## 7. Cutover/write-freeze procedure

1. Announce freeze window; stop app writes to local source.
2. Quiesce background scan processing/reconciliation jobs.
3. Take final backup + checksum; record snapshot boundary.
4. Restore/import into Neon (authorized).
5. Run validation. If any critical check fails, do not cut over; execute rollback plan.
6. Update app env to Neon (authorized Gate 4). Keep local DB read-only/intact.
7. Smoke test. Monitor.
8. Only after owner-approved acceptance, decide local retirement.

No dual-write. No silent divergence.

## 8. Data verification

- Row count comparison for every imported table.
- PK/FK integrity checks.
- Sequence values >= max(id).
- Alembic version == 0008.
- Spot-check organization/scan/finding relationships (no sensitive content in report).
- Compare critical table checksums where feasible.

## 9. Security verification

- `proteus_app` cannot bypass RLS/FORCE RLS.
- Cross-tenant read denied.
- Revoked membership denied.
- Direct quota counter/provider marker forgery denied.
- SECURITY DEFINER owners, search_path, EXECUTE grants match CP5 model.
- Maintenance/operator separation preserved.
- No unexpected PUBLIC grants.

Run only with controlled SQL on Neon after authorization; do not use destructive test suites against shared Neon.

## 10. Application smoke tests

- FastAPI starts with Neon URLs.
- `SELECT 1` ping succeeds.
- Alembic head recognized.
- Auth/org selection for existing user (controlled).
- Existing scan readable.
- AI usage/quota endpoints behave per authorization model.

## 11. Team onboarding

- Developers get `PROTEUS_DATABASE_URL` (app role) only through secret channel; no migration/admin creds.
- Frontend local; backend points to Neon dev.
- Migrations: single authorized operator; schema changes via PR + reviewed Alembic revision; avoid conflicting heads.
- Disposable local Postgres for destructive tests.
- Credential rotation/revocation on team changes.
- Consider Neon branches per developer for schema experiments (not shared mutable main dev schema).

## 12. Rollback procedure

| Failure | Rollback |
|---|---|
| Restore/schema mismatch | Drop/abandon Neon target DB or restore point; do not cut over. |
| Role/RLS regression | Block cutover; fix bootstrap; re-verify. |
| App startup/connectivity failure | Revert env vars to local source (if still authoritative and no post-cutover writes lost). |
| Post-cutover data loss/corruption | Owner-approved decision required. If new writes occurred on Neon, reconcile before reverting; do not discard post-cutover writes. |
| Neon outage | Use local DB only if no divergent Neon writes; otherwise follow incident recovery. |

Keep local DB and verified backup intact until owner-approved retirement.

## 13. Risks and approval gates

- **R1:** Source at 0005, repo at 0008 — data import must be schema-compatible; verify before cutover.
- **R2:** Role model rename CP1->CP5; bootstrap must be Neon-compatible.
- **R3:** Dump contains auth/session sensitive data; handle as secret.
- **R4:** No write freeze yet; backup can become stale.
- **R5:** asyncpg SSL/connect args may need code/config change for Neon.
- **R6:** Transaction pooling breaks set_config assumptions; use direct connection initially.
- **R7:** No Neon target credentials/project provided; remote steps blocked.

### Gates

- **Gate 1 — Source and backup verified:** COMPLETE (local evidence). Source identified, backup created/checksummed, archive listed, restore rehearsal passed.
- **Gate 2 — Neon compatibility approved:** PENDING. Need actual Neon target capability check (roles, NOLOGIN, definer ownership, SSL, connection limits).
- **Gate 3 — Remote migration authorization:** PENDING OWNER APPROVAL. No Neon writes performed.
- **Gate 4 — Cutover authorization:** PENDING.
- **Gate 5 — Team onboarding:** PENDING after validation.