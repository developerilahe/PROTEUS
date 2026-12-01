# NEON Gate 4B — Cutover Preflight and Security Verification Report

**Date:** 2026-11-24  
**Classification:** **B — READY WITH CONDITIONS**  
**Mode:** Read-only verification and cutover preparation only. **No application cutover, no DB writes, no bootstrap/grant/revoke, no data deletion, no CP5.4.**

## 1. Gate 4A verification

- Reviewed `docs/validation/NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md` (B — MIGRATION COMPLETED WITH CONDITIONS).
- Gate 4A migrated dev data to Neon primary `br-icy-meadow-bg6zkn75` / `ep-floral-wildflower-bgjt7zkh`, Alembic `0008_cp53_quota_admission`, 210/210 regressions passed, integrity/RLS/smoke verified, no cutover performed.
- Conditions carried: B-001 (resolved, must retain revokes), B-002 (no quota HTTP endpoint), B-003 (owner/admin DB quota update audit boundary), B-004 (helper PUBLIC EXECUTE), B-005 (formal writer shutdown needed for cutover).

## 2. B-001 independent security result

**Method:** Read-only catalog verification on Neon primary as admin (read-only tx). No GRANT/REVOKE/bootstrap executed. Temp `proteus_app` password from Gate 4A was intentionally discarded; live proteus_app login was not performed in this preflight. Catalog evidence is authoritative for table privileges/role attributes; live login smoke should be repeated at cutover.

**Role:** `proteus_app` rolcanlogin=true, rolsuper=false, rolcreaterole=false, rolcreatedb=false, **rolbypassrls=false**.

| Table | SELECT | INSERT | UPDATE | DELETE | TRUNCATE |
|---|---:|---:|---:|---:|---:|
| organization_usage_counters | true | false | false | false | false |
| user_usage_counters | true | false | false | false | false |
| rate_limit_counters | false | false | false | false | false |
| ai_plan_templates | true | false | false | false | false |
| ai_model_prices | true | false | false | false | false |
| ai_usage_events | true | true | true | false | false |
| ai_provider_attempts | true | true | true | false | false |
| ai_quota_audit_events | true | true | false | false | false |
| ai_usage_recovery_audit | false | false | false | false | false |
| organization_ai_quotas | true | true | true | false | false |
| ai_idempotency_records | true | true | true | false | false |

**Result:** B-001 remediated state holds. No direct counter UPDATE, no rate-limit counter modification, no plan/model template write, no recovery-audit app access. Quota config table retains S/I/U for app as per 0006 policy (C-004 design boundary). `deploy/dev/neon/bootstrap_roles.sql` Section B includes mandatory 0006 revokes (verified).

## 3. Source/destination synchronization

Read-only snapshot comparison (2026-11-24):

| Table | Local source 55432 | Neon primary | Match |
|---|---:|---:|---:|
| users | 1 | 1 | Yes |
| organizations | 1 | 1 | Yes |
| organization_memberships | 1 | 1 | Yes |
| scans | 1 | 1 | Yes |
| scan_findings | 251 | 251 | Yes |
| scan_summaries | 1 | 1 | Yes |
| scan_clusters | 0 | 0 | Yes |
| url_inspections | 0 | 0 | Yes |
| user_sessions | 1 | 1 | Yes |
| invitations | 1 | 1 | Yes |
| organization_invitations | 0 | 0 | Yes |
| password_reset_tokens | 0 | 0 | Yes |
| alembic_version | `0005_persistent_intelligence` | `0008_cp53_quota_admission` | Expected (Strategy B) |

- Source max timestamps checked: user_sessions 2026-11-22T12:13:31Z, scans 2026-11-22T12:13:51Z, scan_findings 2026-11-22T12:14:11Z — unchanged from pre-Gate 4A observations.
- **No sync drift detected by counts/timestamps.** This is not proof of byte-level identity; at cutover, perform a fresh freeze, final backup, and count/ID checksum comparison before switching authoritative writes.

## 4. Runtime configuration inventory

| Item | Current state | Cutover requirement |
|---|---|---|
| `PROTEUS_DATABASE_URL` | Unset in current `.env` | Set to Neon proteus_app DSN (asyncpg, `sslmode=require`/`sslmode=verify-full`) via secret manager/env injection. |
| `PROTEUS_DB_SSLMODE` | `verify-full` in `.env` | Keep `verify-full` (or `require` minimum); do not disable cert verification. |
| `PROTEUS_MIGRATION_DATABASE_URL` | Unset | Set only for authorized migration/operator window; not for normal app runtime. |
| `PROTEUS_MAINT_DATABASE_URL` / `PROTEUS_OPERATOR_DATABASE_URL` | Unset | Set only for authorized maintenance/recovery roles. |
| DB driver/config | `db/config.py` requires `postgresql+asyncpg`, strips asyncpg-unsupported channel_binding/gssencmode, maps sslmode to SSL context with verification. | Compatible with Neon. |
| Engine | `db/engine.py` creates async engine at startup, pool_pre_ping, connect args from settings. | Compatible. |
| FastAPI startup | Gate 4A smoke passed against Neon proteus_app (200 on docs/auth/scans/status/results). | Repeat smoke at cutover before enabling writers. |
| Background scan tasks | `app.py` uses `asyncio.create_task` / `BackgroundTasks` for scan jobs in-process (`WORKER_ID`, `_run_scan_job`). | Stop FastAPI process to stop in-process writers; ensure no other instances running. |
| Docker compose dev | `docker-compose.dev.yml` maps local 55432 postgres. | Do not point compose dev at Neon unless explicitly intended; prefer env override in deployment target. |
| Frontend | No direct DB config; uses API. | No frontend DB change required; verify API base URL/env for deployment target. |

## 5. Writer shutdown plan

| Writer | How to stop | Verification |
|---|---|---|
| FastAPI app (uvicorn/gunicorn) | Stop service/process/container. | `Get-Process`/`docker ps`/service status shows stopped. |
| In-process scan background tasks | Stop FastAPI process; tasks are process-bound. | Process exit; no uvicorn PID. |
| Other developer instances | Confirm with owner/team; check 55432 connections. | `SELECT pid,usename,application_name,client_addr,state,query_start,query FROM pg_stat_activity WHERE datname='proteus_cp1_test' AND pid<>pg_backend_pid();` returns no app writers. |
| Maintenance/reconciliation scripts | Do not run cp5/maintenance scripts during freeze/cutover window. | No cron/scheduled task running; operator confirms. |
| Tests | Do not run destructive tests against 55432 or Neon. | CI/local test envs use disposable DBs only. |
| Neon target before cutover | No normal app env points to Neon. | `PROTEUS_DATABASE_URL` not set to Neon in runtime until cutover step. |

**Zero-writer check (source):** `SELECT count(*) FROM pg_stat_activity WHERE datname='proteus_cp1_test' AND pid<>pg_backend_pid() AND state<>'idle';` must be 0 and remain 0 through final backup/sync.

## 6. Rollback plan

| Scenario | Procedure |
|---|---|
| Before cutover | No action. Local source remains authoritative. |
| Cutover failed before Neon accepts authoritative writes | Revert `PROTEUS_DATABASE_URL`/SSL env to local 55432 source, restart app, smoke test. Do not leave Neon as runtime target. |
| After Neon accepts authoritative writes | **Do not switch back by connection string alone.** New Neon writes would diverge from local 55432. Requires owner-approved reconciliation: export/merge Neon changes or declare Neon authoritative and do not replay to stale local. |
| Split-brain prevention | Only one runtime environment may have write-capable `PROTEUS_DATABASE_URL` at a time. Enforce writer shutdown checklist before switch; monitor connections after switch. |
| Backup preservation | Keep Gate 4A backup and create fresh pre-cutover backup. Do not delete local source until explicit owner retirement approval. |
| Rollback validation | `SELECT 1`, Alembic version check, login, org-scoped scan read, no unexpected DB errors, confirm connected DSN host is intended source. |

## 7. Cutover procedure (prepared, not authorized)

1. Obtain explicit owner Gate 4B cutover authorization.
2. Announce freeze; stop all writers (Section 5). Verify zero active non-idle source sessions.
3. Take fresh source backup + SHA-256 + TOC + row-count snapshot.
4. Compare final source snapshot to Neon; if drift, stop and run owner-approved sync procedure (no ad-hoc writes).
5. Run isolated FastAPI smoke against Neon proteus_app (`sslmode=verify-full`) - no AI/email.
6. Set runtime `PROTEUS_DATABASE_URL` to Neon proteus_app DSN via secure env injection; keep `PROTEUS_DB_SSLMODE=verify-full`.
7. Start app; verify auth, org scope, scan read, no DB errors.
8. Monitor. Keep local source read-only/intact.
9. No local source deletion until separate owner approval.

## 8. Remaining conditions

- **C-001 (PROCEDURAL):** Live `proteus_app` login not re-tested in this preflight (temp pw discarded). Re-test at cutover smoke.
- **C-002 (PROCEDURAL):** Final freeze + fresh backup + sync diff required at cutover time.
- **C-003 (CARRIED):** B-002/B-003/B-004 low limitations remain (no quota HTTP endpoint, quota-update audit boundary, helper PUBLIC EXECUTE).
- **C-004 (PROCEDURAL):** Ensure no other dev instance writes to 55432/Neon during cutover.

## 9. Exact files changed

- `docs/validation/NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md` (created)

## 10. Explicit approval required for cutover

Owner must explicitly authorize Gate 4B cutover, naming Neon target `br-icy-meadow-bg6zkn75`/`ep-floral-wildflower-bgjt7zkh`, confirming writer shutdown, and accepting rollback/split-brain constraints. Do not cut over without that approval.

## Decision

**B — READY WITH CONDITIONS**

Security (B-001) holds by catalog evidence; source/Neon counts/timestamps show no detected drift; runtime config is understood; cutover/rollback plans prepared. Conditions C-001..C-004 must be satisfied at cutover. No cutover performed.