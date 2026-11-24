# NEON Gate 3 — Final Real-Data Migration Readiness Report

**Date:** 2026-11-24  
**Classification:** **A — READY FOR GATE 4 OWNER AUTHORIZATION**  
**Mode:** Preparation and verification only. **No primary Neon writes, no real backup import, no application cutover, no local source modification, no CP5.4.**

## 1. Review of migration evidence (Phases 3A–3E)

| Artifact | Status | Key finding incorporated |
|---|---|---|
| `docs/deployment/NEON_DATA_MIGRATION_PLAN.md` | Reviewed | Strategy B (Alembic 0008 schema + data-only 0005 import + post-import quota init). No 0005 alembic_version import; no disable-triggers on Neon without capability test. |
| `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md` | Reviewed, current | Includes 3C/3D fixes: owner-executed grants/default privileges (C-001), audited quota init script (C-002), Neon grant semantics (C-003), TLS/sslmode, no session_replication_role/disable-triggers on Neon. |
| `NEON_PHASE_3A_VERIFICATION_REPORT.md` | B | Local clean-room rehearsal passed; F-001 quota init requires privileged admin step. |
| `NEON_PHASE_3B_REMOTE_COMPATIBILITY_REPORT.md` | B | Direct endpoint connectivity, PG18.7, empty target, neondb_owner admin-like/BYPASSRLS - not runtime role; TLS proxy caveat; disable-triggers not safe on Neon. |
| `NEON_PHASE_3C_EXECUTION_REPORT.md` | B | Disposable Neon branch rehearsal passed with conditions C-001..C-005; no primary writes. |
| `NEON_PHASE_3D_REMEDIATION_REPORT.md` | B | C-001..C-005 remediated/validated on rehearsal; R-001 regression noisy. |
| `NEON_PHASE_3E_REGRESSION_RECOVERY_REPORT.md` | A | 210/210 pass twice on clean disposable PG16 after test-harness fixes; no app regression confirmed. |

All 3A–3E findings are incorporated in runbook/procedure below. No primary Neon writes were performed during Gate 3 prep.

## 2. Source and destination identity

### Source (read-only verified 2026-11-24)

| Property | Value |
|---|---|
| Container | `proteus-cp1-postgres` (`postgres:16`) |
| Host:port | `127.0.0.1:55432` |
| Database | `proteus_cp1_test` |
| PostgreSQL | 16.16 (Debian 16.16-1.pgdg13+1) x86_64 |
| Alembic | `0005_persistent_intelligence` |
| Active sessions (excluding check) | none observed |
| Source modified by Gate 3 prep | **No** |

### Destination (read-only verified 2026-11-24)

| Property | Value |
|---|---|
| Neon project | `wandering-sun-72716466` (`proteus-development`, expected) |
| Primary branch | `br-icy-meadow-bg6zkn75` `production` (default=true, protected=false) |
| Endpoint | `ep-floral-wildflower-bgjt7zkh` (direct, pooler=false, matches `NEON_DATABASE_URL`) |
| Rehearsal branch (not target) | `br-lucky-cell-bga0rs8u` / `ep-odd-truth-bg1b79qd` |
| PostgreSQL | 18.7 (84da7d8) |
| Database/user | `neondb` / `neondb_owner` |
| TLS | Client SSL context used (TLS capable); `pg_stat_ssl.ssl=false` observed — Neon proxy-termination caveat; keep `sslmode=verify-full`/cert verification enabled client-side. |
| Public schema | **Empty** (0 tables, 0 objects, 0 functions, no `alembic_version`, no `proteus_*` roles) |
| Admin capability | `neondb_owner`: CREATEROLE, CREATEDB, BYPASSRLS, REPLICATION, NOBYPASSRLS=false; member of neon_superuser chain (per Phase 3B). **Not for app runtime.** |

**Stop condition:** if destination is non-empty, has unexpected PROTEUS objects/roles, or endpoint mapping differs, STOP and report. Current check: PASS.

## 3. Updated source data inventory

| Table | Exact count |
|---|---:|
| `alembic_version` | 1 |
| `users` | 1 |
| `organizations` | 1 |
| `organization_memberships` | 1 |
| `scans` | 1 |
| `scan_findings` | 251 |
| `scan_summaries` | 1 |
| `scan_clusters` | 0 |
| `url_inspections` | 0 |
| `user_sessions` | 1 |
| `invitations` | 1 |
| `organization_invitations` | 0 |
| `password_reset_tokens` | 0 |

- **FK integrity:** key orphan checks returned 0 (`scan_findings.scan_id`, `scans.organization_id`, `scan_summaries.scan_id`, memberships, sessions). FK constraints present and consistent.
- **Tenant ownership:** single org/user/membership; scans/findings/summary tied to org; no orphaned tenant rows detected.
- **Quota rows:** none (0005 source has no `organization_ai_quotas` table). Post-import quota init required by Strategy B.
- **Data changes since original backup:** row counts identical to 2026-11-23 backup; max timestamps observed (users/scans/findings/sessions/orgs) are 2026-11-22. No active app sessions. **Not proof of byte-level identity**; fresh backup required at freeze.

## 4. Backup freshness

| Item | Value |
|---|---|
| Existing backup | `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_20261123-223827.dump` |
| SHA-256 (reverified) | `20CC7B8EEB9A5EE065F47C487F188A347DE35941053274F252CE0EF6FDE3C4B0` |
| Size | 156,318 bytes |
| Content-currency signal | Counts and latest timestamps unchanged since backup window |
| Cutover suitability | **NOT sufficient alone.** A fresh backup after write freeze is mandatory before real import. |

## 5. Final migration procedure (exact, executable sequence)

**All commands below are preparation only until explicit Gate 4 owner authorization. Do not execute remote writes without authorization. Replace `<...>` placeholders via secure env/secret injection; never print or commit secrets.**

### Phase A — Pre-migration controls (authorized operator window)

1. **Confirm approvals & identity (read-only)**
   - Confirm owner Gate 4 authorization for real import/cutover.
   - Reconfirm Neon project/primary branch/endpoint identity via API and read-only SQL. Abort if mismatch or non-empty.
   - Confirm source is `proteus-cp1-postgres:55432/proteus_cp1_test`, alembic 0005.
2. **Source write freeze (cutover boundary start)**
   - Stop FastAPI, background workers, scan processing, reconciliation/maintenance jobs pointing at source.
   - Confirm no active write sessions: `SELECT pid,usename,state,query_start,query FROM pg_stat_activity WHERE datname='proteus_cp1_test' AND state<>'idle';`
   - Record freeze timestamp/operator/ticket.
3. **Fresh source backup (after freeze)**
   ```powershell
   $ts = Get-Date -Format "yyyyMMdd-HHmmss"
   $backup = "C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_final_$ts.dump"
   docker exec proteus-cp1-postgres pg_dump -U postgres -d proteus_cp1_test --format=custom --no-owner --no-acl -f /tmp/proteus_pre_neon_final.dump
   docker cp proteus-cp1-postgres:/tmp/proteus_pre_neon_final.dump $backup
   Get-FileHash $backup -Algorithm SHA256 | Format-List
   docker exec proteus-cp1-postgres pg_restore --list /tmp/proteus_pre_neon_final.dump | Select-Object -First 5
   ```
4. **Source snapshot (read-only, recorded)**
   - Capture exact `COUNT(*)` per table, alembic version, max IDs/timestamps as appropriate, and SHA256. Store evidence outside repo.

### Phase B — Neon bootstrap & schema build (remote writes; Gate 3/4 authorized)

5. **Destination role bootstrap (Section A, Neon admin)**
   - Use `deploy/dev/neon/bootstrap_roles.sql` Section A as Neon admin/project role with secure password vars. No secrets in repo.
   - Verify roles: 9 proteus roles, NOBYPASSRLS, no SUPERUSER/CREATEROLE/CREATEDB; LOGIN/NOLOGIN correct; proteus_owner member of 5 fn-owner roles.
   - Apply Neon-safe hardening handling (skip only if attributes already safe).
6. **Temporary migration window grants**
   - As admin: `GRANT USAGE, CREATE ON SCHEMA public TO proteus_owner` (if needed).
   - Temporary: `GRANT CREATE ON SCHEMA public TO proteus_cp5_quota_fn_owner, proteus_cp5_idempotency_fn_owner, proteus_cp5_reconcile_fn_owner, proteus_cp5_ratelimit_fn_owner, proteus_cp5_recovery_fn_owner;` (revoke after step 7).
7. **Alembic migrations 0001–0008 (proteus_owner)**
   ```powershell
   $env:PROTEUS_MIGRATION_DATABASE_URL = "postgresql+asyncpg://proteus_owner:<SECRET>@<NEON_HOST>/neondb?sslmode=verify-full"
   $env:PYTHONPATH = "C:\Users\hm\PROTEUS"
   .\.venv\Scripts\python.exe -m alembic upgrade head
   .\.venv\Scripts\python.exe -m alembic current  # expect 0008_cp53_quota_admission
   ```
   - Revoke temporary fn-owner CREATE on public after success.
8. **Owner grants/default privileges (Section B, proteus_owner)**
   - Run `deploy/dev/neon/bootstrap_roles.sql` Section B as `proteus_owner`: table DML/sequence/default privileges for `proteus_app`. Do not grant admin/DDL/BYPASSRLS.

### Phase C — Data import & post-import (remote writes; Gate 4 authorized)

9. **Real data import (Strategy B, 0005 data only)**
   - Generate filtered TOC excluding `alembic_version`:
     ```powershell
     pg_restore -l $backup > toc.list
     # remove alembic_version lines -> toc.filtered.list
     ```
   - Import data-only, no owner/acl. **Do not use `--disable-triggers` or `session_replication_role=replica` on Neon without prior authorized capability test.** Preferred: dependency-ordered `pg_restore --data-only --table=...` or equivalent ordered restore respecting FKs.
   - Use controlled admin/maintenance window only if required for RLS/FORCE RLS import constraints; restore normal state immediately; document. Rehearsal used admin window carefully - real import must preserve FORCE RLS and not leave bypass.
10. **Post-import quota initialization (required)**
    - Run `deploy/dev/neon/init_missing_org_quotas.sql` as authorized Neon admin/controlled maintenance role. Approved defaults only; missing rows only; `ON CONFLICT DO NOTHING`; no overwrite. Capture RETURNING rows, operator, timestamp, target.
    - Verify: `SELECT count(*) FROM organizations o LEFT JOIN organization_ai_quotas q ON q.organization_id=o.id WHERE q.organization_id IS NULL;` = 0. Rerun returns 0 rows.
11. **Sequence/identity sanity** - UUID schema: verify no unexpected serial sequences; if any, set to max.

### Phase D — Verification (read-only/controlled checks)

12. **Data integrity comparison** - exact row counts per imported table vs source snapshot; FK integrity checks; alembic == 0008; every org has quota; CP5 event/counter tables empty/default as expected for 0005 source.
13. **RLS/security verification** - as proteus_app: no GUC sees 0 tenant rows; correct tenant GUC sees expected rows; cross-tenant/non-member 0; app cannot insert ai_usage_events/counters, cannot forge markers, cannot execute maint/operator definer functions; definer owners/search_path/EXECUTE correct; FORCE RLS enabled on CP5 tables.
14. **FastAPI smoke (isolated, pre-cutover)** - point disposable app instance to Neon proteus_app with `sslmode=verify-full`; verify `/docs`, auth, org-scoped scan read, Alembic head, no privileged app runtime role. No live AI/email/provider calls.

### Phase E — Cutover (Gate 4 only, after D passes)

15. **Application connection switch** - update runtime env to Neon proteus_app DSN (`sslmode=verify-full`), separate maint/operator/migration creds in secret manager. Do not use neondb_owner as runtime.
16. **Post-cutover verification** - health/select1, login, org scope, scan read, quota config present, no DB errors. Monitor.
17. **Rollback decision point** - if critical failure before/at cutover, execute rollback plan below. Do not delete local source.

## 6. PostgreSQL 16 → 18 compatibility

| Area | Status | Notes |
|---|---|---|
| Alembic 0001–0008 on PG18 | **Validated on Neon PG18 rehearsal** (Phase 3C/3D) | No migration SQL modified; compat fixes in env/bootstrap. |
| asyncpg + Neon | **Validated** | `channel_binding/gssencmode` stripped in `db/config.py`; `migrations/env.py` uses `DatabaseSettings.sqlalchemy_connect_args()`. |
| FORCE RLS / SECURITY DEFINER / GUC tenancy | **Validated** | Core checks passed on rehearsal. |
| SSL/TLS | **Validated client-side** | `verify-full` capable; `pg_stat_ssl.ssl=false` proxy caveat observed. Keep cert verification enabled. |
| Role/privilege semantics | **Neon-specific** | Owner grants/default privileges must be executed by proteus_owner; admin grant on owner tables ineffective. Runbook 4A covers. |
| Disable-triggers/data import | **Caution** | Do not use `--disable-triggers`/`session_replication_role=replica` on Neon without authorized capability test. Use dependency-ordered import. |

## 7. Security validation plan

- **TLS:** `sslmode=verify-full` for app/migration/maint/operator connections; no cert verification disabled. Do not rely on `pg_stat_ssl` alone.
- **Roles:** proteus_app/maint/operator LOGIN NOBYPASSRLS; CP5 fn-owner roles NOLOGIN NOBYPASSRLS; no runtime BYPASSRLS/SUPERUSER/CREATEROLE/CREATEDB.
- **RLS:** FORCE RLS preserved on CP5 tables; no policy weakening. GUC tenant context required.
- **Quota:** post-import init only via controlled admin window; missing rows only; approved defaults; ON CONFLICT DO NOTHING; audited. No admission-time quota creation bypass.
- **Secrets:** no passwords in repo/reports/logs. Neon API creds separate from runtime DB creds.
- **Import safety:** no disable-triggers, no session_replication_role=replica, no FK disabling on Neon unless separately authorized and immediately reverted.
- **Primary branch protection:** recheck Neon branch identity before any write.

## 8. Regression-test readiness (Phase 3E reproducible)

**Exact clean disposable PG16 commands (expected 210 passed):**

```powershell
docker run -d --name proteus-phase3e-clean -e POSTGRES_PASSWORD=test_superuser_pw -e POSTGRES_DB=proteus -p 55434:5432 postgres:16
# Bootstrap roles as in Phase 3E report, then:
$env:PYTHONPATH='C:\Users\hm\PROTEUS'
$env:PROTEUS_TEST_DATABASE_URL='postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL='postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_MAINT_DATABASE_URL='postgresql+asyncpg://proteus_maint:test_maint_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_OPERATOR_DATABASE_URL='postgresql+asyncpg://proteus_operator:test_operator_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_SUPERUSER_DATABASE_URL='postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55434/proteus'
$env:PROTEUS_TEST_DB_SSLMODE='disable'
.\.venv\Scripts\python.exe -m pytest tests/test_db_config.py tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_ai_api.py tests/test_ai_limits.py -q
# Repeat once; expected 210 passed both runs.
```

Do not run destructive tests against 55432 source or primary Neon. Phase 3E result: 210/210 pass twice.

## 9. Rollback and recovery

| Scenario | Action |
|---|---|
| **Before any Neon write** | Stop. No action needed. |
| **After bootstrap/schema build, before data import** | Do not cut over. Drop/recreate Neon dev schema only with owner authorization, or abandon branch DB objects; local source remains authoritative. |
| **Partial/failed data import** | Stop cutover. Do not point app to Neon. Preserve evidence. Restore to known empty 0008 schema on disposable branch or authorized cleanup; re-run from fresh backup. Never delete local source. |
| **RLS/security regression detected** | Block cutover immediately; revert app env to local source if not cut over. If cut over, treat as incident; preserve Neon state, disable writes, owner-approved recovery. |
| **Post-cutover, no authoritative Neon writes** | Revert app env vars to local 55432 source; confirm app healthy; keep Neon for diagnosis. |
| **Post-cutover with authoritative Neon writes** | **Do not discard Neon writes.** Owner-approved reconciliation/recovery required. No split-brain revert. |
| **Rollback verification** | Confirm app points to intended DSN, `SELECT 1`, Alembic/read smoke pass, no dual-write, local source intact. |

Local source DB must be kept intact until explicit owner-approved retirement.

## 10. Remaining risks and limitations

- **R-001 (MEDIUM):** PG16→PG18 delta. Mitigated by Phase 3C/3D PG18 rehearsal; still monitor migration/runtime behavior.
- **R-002 (MEDIUM):** Neon data import method. `--disable-triggers` unsafe on Neon; dependency-ordered import required. Validate on disposable Neon branch before real import if not already covered.
- **R-003 (LOW):** No dedicated quota HTTP admin endpoint; DB/RLS/function verification only (C-R3).
- **R-004 (LOW):** Owner/admin direct DB quota UPDATE bypasses API audit trail but not tenant isolation (R-003 carry-forward).
- **R-005 (LOW):** PUBLIC EXECUTE on some helper functions (R-004 carry-forward).
- **R-006 (PROCEDURAL):** Old backup is content-current by counts/timestamps, but fresh freeze backup is mandatory for Gate 4.

## 11. Exact files changed

- `docs/validation/NEON_GATE_3_FINAL_MIGRATION_READINESS_REPORT.md` (created)

No other files changed by this Gate 3 prep task. Prior dirty/untracked worktree preserved.

## 12. Explicit owner approvals required

1. **Gate 4 authorization** (explicit): approve real source freeze, fresh backup, primary-Neon bootstrap/Alembic/import/quota-init, and cutover sequence. Must name target `br-icy-meadow-bg6zkn75`/`proteus-development`.
2. **Data handling approval**: confirm local dev data (includes auth/session records) may be exported to Neon dev under approved controls.
3. **Import method approval**: approve dependency-ordered data-only import (no disable-triggers/session_replication_role on Neon) or separately authorize/verify alternative.
4. **Cutover approval**: separate explicit approval after verification steps 12-14 pass.
5. **Post-cutover retirement approval**: separate approval before any local source deletion/retirement.

## 13. Decision

**A — READY FOR GATE 4 OWNER AUTHORIZATION**

Readiness basis: source/destination identity verified read-only; destination empty; backup content-current by counts/timestamps but fresh freeze backup required; Phase 3A–3E findings incorporated into runbook; Phase 3C/3D Neon rehearsal validated bootstrap/migrations/quota init/RLS/smoke on PG18; Phase 3E regressions 210/210 pass twice on clean disposable PG16; no blocking defects found. **Gate 4 execution is not authorized by this report.**