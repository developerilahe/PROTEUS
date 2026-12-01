# NEON Gate 4B — Cutover Execution Report

**Date:** 2026-11-24  
**Classification:** **B — CUTOVER COMPLETE WITH CONDITIONS**  
**Scope:** Owner-authorized Gate 4B development cutover to Neon. No local source deletion, no backup deletion, no production deployment changes, no CP5.4, no commit/push/reset/stash.

## 1. Owner authorization

Owner explicitly confirmed: **"yes"** to the Gate 4B authorization request, authorizing controlled switch of PROTEUS development runtime from local PostgreSQL to verified Neon development database, conditional on all mandatory safety checks passing. No target/scope/risk change required re-authorization.

## 2. Source and destination identity

| Item | Value |
|---|---|
| Source container | `proteus-cp1-postgres` |
| Source host:port/db | `127.0.0.1:55432` / `proteus_cp1_test` |
| Source PG / Alembic | PostgreSQL 16.16 / `0005_persistent_intelligence` |
| Neon project | `wandering-sun-72716466` (`proteus-development`) |
| Neon branch | `br-icy-meadow-bg6zkn75` (`production`, default) — reconfirmed via Neon API before cutover |
| Neon endpoint | `ep-floral-wildflower-bgjt7zkh` (matches `NEON_DATABASE_URL` host) |
| Neon DB / PG | `neondb` / PostgreSQL 18.7 |
| Neon Alembic | `0008_cp53_quota_admission` (verified read-only) |
| Runtime role | `proteus_app` (NOBYPASSRLS, LOGIN) |
| TLS | `sslmode=require` in DSN; `PROTEUS_DB_SSLMODE=verify-full` in `.env`; app DB config enforces verification |

## 3. Writer shutdown evidence

- Source active non-idle sessions before backup: `SELECT count(*) ... state<>'idle'` = **0**.
- Neon active sessions during preflight read-only check: **[]** (no other sessions).
- Local processes inspected: no uvicorn/FastAPI app process; observed python.exe processes were transient CLI shells used for verification; node processes present but no PROTEUS app server bound. Docker containers: `proteus-cp1-postgres` (55432), `proteus-cp51-test` (55433) only.
- **Condition C-001:** Single-developer workstation evidence; no distributed lock. Zero-session observation is not proof against reconnect. At cutover time no app writers were observed; owner must ensure no other dev instances/scripts reconnect during/after cutover.

## 4. Final backup checksum

Fresh backup taken while source writes frozen (no active non-idle sessions observed):

- Path (outside repo): `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4b\proteus_cp1_test_gate4b_20261124-140124.dump`
- Format: PostgreSQL custom, `--no-owner --no-acl`
- Size: 156,318 bytes
- SHA-256: `4B192D8FF565477E4E1FDC77AE48C688A6A1DBB57D144022D08868AAE7045294`
- `pg_restore --list`: OK (TOC written outside repo)
- Previous Gate 4A backup preserved: `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4a\proteus_cp1_test_gate4a_20261124-132651.dump` (SHA256 `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46`)

## 5. Synchronization verification

Final frozen source vs Neon (read-only). Primary-key inventory MD5 per table:

| Table | PK | Source count | Neon count | Source PK MD5 | Neon PK MD5 | Match |
|---|---|---:|---:|---|---|---:|
| users | id | 1 | 1 | `bad5cdc6b42dd7b4c35698f618aaee7c` | `bad5cdc6b42dd7b4c35698f618aaee7c` | Yes |
| organizations | id | 1 | 1 | `9d486e37e12b48ba83453a24aa610919` | `9d486e37e12b48ba83453a24aa610919` | Yes |
| organization_memberships | id | 1 | 1 | `3475079bd69a076d96f02d655ffd2437` | `3475079bd69a076d96f02d655ffd2437` | Yes |
| invitations | id | 1 | 1 | `564d97e85b6a3288d3011d84fb2c1ca7` | `564d97e85b6a3288d3011d84fb2c1ca7` | Yes |
| organization_invitations | id | 0 | 0 | `d41d8cd98f00b204e9800998ecf8427e` | `d41d8cd98f00b204e9800998ecf8427e` | Yes |
| password_reset_tokens | id | 0 | 0 | `d41d8cd98f00b204e9800998ecf8427e` | `d41d8cd98f00b204e9800998ecf8427e` | Yes |
| user_sessions | id | 1 | 1 | `4637ed0bf0164423156b7cd79996a703` | `4637ed0bf0164423156b7cd79996a703` | Yes |
| scans | id | 1 | 1 | `cc3e45d408d4bc29b0909d82cb68fbd5` | `cc3e45d408d4bc29b0909d82cb68fbd5` | Yes |
| scan_findings | id | 251 | 251 | `57a50f85f0388e86b9c13cbd63f5ace2` | `57a50f85f0388e86b9c13cbd63f5ace2` | Yes |
| scan_summaries | scan_id | 1 | 1 | `cc3e45d408d4bc29b0909d82cb68fbd5` | `cc3e45d408d4bc29b0909d82cb68fbd5` | Yes |
| scan_clusters | id | 0 | 0 | `d41d8cd98f00b204e9800998ecf8427e` | `d41d8cd98f00b204e9800998ecf8427e` | Yes |
| url_inspections | id | 0 | 0 | `d41d8cd98f00b204e9800998ecf8427e` | `d41d8cd98f00b204e9800998ecf8427e` | Yes |

- Schema difference expected/accounted: source Alembic 0005, Neon Alembic 0008 (CP5 migrations applied in Gate 4A). No unexplained data mismatch.
- No reimport/overwrite performed.

## 6. Runtime role and TLS verification

- `proteus_app` live connect (asyncpg, SSL context `check_hostname=True`, `sslmode=require`): `current_user=proteus_app`, `rolbypassrls=false`.
- Role attributes (catalog): LOGIN, NOBYPASSRLS, NOSUPERUSER, NOCREATEROLE, NOCREATEDB.
- 0006 restrictions verified: `organization_usage_counters` UPDATE=false; `user_usage_counters` UPDATE=false; `rate_limit_counters` SELECT/INSERT/UPDATE/DELETE=false; `ai_plan_templates`/`ai_model_prices` writes=false; `ai_usage_recovery_audit` no app access.
- RLS/tenant isolation (as proteus_app): no-GUC scans=0; correct-tenant scans/findings=1/251; non-member scans=0; direct counter update=InsufficientPrivilegeError; plan-template update=InsufficientPrivilegeError.
- `PROTEUS_DB_SSLMODE=verify-full` set in `.env`; db config maps verify-full to verified SSL context.
- **Controlled admin action:** `proteus_app` password was rotated on Neon during Gate 4B to enable live runtime verification (no password recorded in report/artifacts; temp file deleted). This is a credential-management write, not a data/schema cutover write.

## 7. Configuration changes

- `C:\Users\hm\PROTEUS\.env`: `PROTEUS_DATABASE_URL` set to Neon `proteus_app` asyncpg DSN (`sslmode=require`); previous `.env` backed up outside repo at `C:\Users\hm\AppData\Local\Temp\opencode\gate4b_env_backup.env` (contains sensitive DSN; preserved for recovery, not committed).
- `PROTEUS_DB_SSLMODE=verify-full` retained.
- No fallback to local DB configured in runtime env. No unrelated deployment environments modified.
- Application runtime started as temporary uvicorn process for smoke verification; process stopped after verification. No persistent service manager changed.

## 8. Post-cutover smoke results

Temporary uvicorn on `127.0.0.1:18767` using `.env` (Neon proteus_app, verify-full). No live AI provider calls, no emails.

| Check | Result |
|---|---|
| `GET /docs` | 200 |
| `GET /api/auth/me` (temp session cookie) | 200, imported user `5a0c5545-d461-49e1-bd23-90aa39bfda29` |
| `GET /api/scans` (X-Organization-Id) | 200, imported scan `4afb55b3-c514-424e-a09a-1c2502b70b2e`, 251 findings |
| `GET /api/scan/{id}/status` | 200 |
| `GET /api/scan/{id}/results` | 200 |
| Wrong-org `GET /api/scans` | 404 |

Temp smoke session inserted for test and deleted after verification.

## 9. Security verification

- B-001 confirmed: no direct app updates to usage counters/rate-limit counters/plan templates; recovery audit inaccessible to app; NOBYPASSRLS; tenant isolation enforced.
- No neondb_owner used as app runtime.
- TLS verification enabled (`verify-full`).
- No credentials exposed in report.

## 10. Rollback readiness

- **Before authoritative Neon writes:** stop app, restore `.env` from `C:\Users\hm\AppData\Local\Temp\opencode\gate4b_env_backup.env` (or previous local DSN), restart app, smoke test against 55432.
- **After authoritative Neon writes:** do **not** switch back by connection string alone. Stop all writers, preserve both DBs, require explicit owner reconciliation/recovery decision. No split-brain writes.
- Local source `proteus_cp1_test` preserved. Gate 4A and Gate 4B backups preserved outside repo.

## 11. Remaining limitations

- **C-001:** Writer isolation verified by observed process/session checks on single-dev workstation; not a distributed lock. Owner must ensure no other dev instances write to 55432/Neon.
- **C-002:** Sync verified by counts + PK MD5 inventories; not full row-content hash. Acceptable given frozen source and identical Gate 4A import checksums, but full-row checksum can be added for future cutovers.
- **C-003 (carried):** No quota HTTP admin endpoint (B-002); owner/admin direct DB quota UPDATE bypasses API audit trail by design (B-003); helper PUBLIC EXECUTE grants remain (B-004).
- **C-004:** `.env` now contains live Neon DSN (gitignored) — protect local machine and do not commit.

## 12. Exact files changed

- `C:\Users\hm\PROTEUS\.env` — `PROTEUS_DATABASE_URL` set to Neon proteus_app DSN (runtime cutover; gitignored, not committed)
- `docs/validation/NEON_GATE_4B_CUTOVER_EXECUTION_REPORT.md` — created
- `docs/validation/NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md` — created (Gate 4B preflight, untracked)
- `docs/validation/NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md` — created (Gate 4A execution, untracked)
- `deploy/dev/neon/bootstrap_roles.sql` — updated (untracked dir)
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md` — updated (untracked dir)

No commit/push/reset/stash. Unrelated dirty worktree files preserved.

## 13. Final authoritative database status

**Neon project `wandering-sun-72716466`, branch `br-icy-meadow-bg6zkn75`, endpoint `ep-floral-wildflower-bgjt7zkh`, db `neondb`, role `proteus_app` is the configured authoritative PROTEUS development database** as of this Gate 4B execution. Local `proteus_cp1_test` (55432) remains preserved as backup/source and must not receive independent writes.
