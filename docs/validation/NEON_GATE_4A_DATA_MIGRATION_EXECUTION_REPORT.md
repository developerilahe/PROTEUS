# NEON Gate 4A — Data Migration Execution Report

**Date:** 2026-11-24  
**Classification:** **B — MIGRATION COMPLETED WITH CONDITIONS**  
**Scope:** Authorized development-data migration and verification only. **No application cutover, no DATABASE_URL/deployment switch, no Neon writes enabled for normal app, no local source deletion, no CP5.4.**

## 1. Explicit owner data-handling approval

Owner explicitly approved (recorded as provided in Gate 4A instruction):

> "I explicitly approve transferring the existing PROTEUS development authentication and session data, including users, password hashes, sessions, invitations and any password-reset tokens, from local proteus_cp1_test to Neon project wandering-sun-72716466, branch br-icy-meadow-bg6zkn75, for Gate 4A migration and verification only. I do not authorize application cutover or deletion of the local source."

Approval scope matched execution scope. No scope/target/data-handling change required re-approval.

## 2. Source/destination identity

| Item | Value |
|---|---|
| Source container | `proteus-cp1-postgres` |
| Source host:port/db | `127.0.0.1:55432` / `proteus_cp1_test` |
| Source PG / Alembic | PostgreSQL 16.16 / `0005_persistent_intelligence` |
| Neon project | `wandering-sun-72716466` (`proteus-development`) |
| Neon branch | `br-icy-meadow-bg6zkn75` `production` (default=true) — reconfirmed via Neon API read-only before writes |
| Neon endpoint | `ep-floral-wildflower-bgjt7zkh` (direct, pooler=false, matches `NEON_DATABASE_URL`) |
| Neon PG | 18.7 |
| Destination pre-write state | Empty: 0 public tables, 0 proteus roles, no `alembic_version`, 0 public objects (read-only SQL check) |

## 3. Source write-freeze evidence

- Preflight read-only check: no active non-idle sessions on `proteus_cp1_test` excluding check session (`count=0`).
- Fresh backup taken immediately after preflight in controlled window; pg_dump custom format provides consistent snapshot. No application writer processes were started by this operation.
- **Limitation:** no external application-process shutdown orchestration was performed by this agent beyond verification; operator must ensure no writers during any future cutover/final snapshot. For this Gate 4A snapshot, no active non-idle DB sessions were observed.

## 4. Fresh backup checksum

- Path (outside repo): `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4a\proteus_cp1_test_gate4a_20261124-132651.dump`
- Format: PostgreSQL custom, `--no-owner --no-acl`
- Size: 156,318 bytes
- SHA-256: `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46`
- `pg_restore --list`: OK
- Source row counts at snapshot: users=1, organizations=1, organization_memberships=1, scans=1, scan_findings=251, scan_summaries=1, scan_clusters=0, url_inspections=0, user_sessions=1, invitations=1, organization_invitations=0, password_reset_tokens=0
- Referential integrity/orphan checks: 0 for key FK relationships.
- Previous 2026-11-23 backup not used as final snapshot.

## 5. Regression results

Clean disposable PG16 (`postgres:16` docker, port 55435, fresh roles/bootstrap, destroyed after run):

```powershell
$env:PYTHONPATH='C:\Users\hm\PROTEUS'
$env:PROTEUS_TEST_DATABASE_URL='postgresql+asyncpg://proteus_app:test_app_pw@127.0.0.1:55435/proteus'
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL='postgresql+asyncpg://proteus_owner:test_owner_pw@127.0.0.1:55435/proteus'
$env:PROTEUS_TEST_MAINT_DATABASE_URL='postgresql+asyncpg://proteus_maint:test_maint_pw@127.0.0.1:55435/proteus'
$env:PROTEUS_TEST_OPERATOR_DATABASE_URL='postgresql+asyncpg://proteus_operator:test_operator_pw@127.0.0.1:55435/proteus'
$env:PROTEUS_TEST_SUPERUSER_DATABASE_URL='postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55435/proteus'
$env:PROTEUS_TEST_DB_SSLMODE='disable'
.\.venv\Scripts\python.exe -m pytest tests/test_db_config.py tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_ai_api.py tests/test_ai_limits.py -q
```

Result: **210 passed, 0 failed** (65.38s). No destructive tests run against 55432 source or Neon primary.

## 6. Bootstrap and migration results

- **Section A (Neon admin, controlled):** 9 proteus roles created/hardened (LOGIN/NOLOGIN as appropriate, NOBYPASSRLS, no SUPERUSER/CREATEROLE/CREATEDB). proteus_owner member of 5 CP5 fn-owner roles. Neon ALTER ROLE superuser-attribute restriction handled by safe-skip only when attributes already safe. CONNECT/USAGE/CREATE grants applied per runbook.
- **Temporary migration window:** CREATE on `public` granted to 5 CP5 fn-owner roles for 0006+ ownership transfers; revoked after migration.
- **Alembic:** `upgrade head` as `proteus_owner` with `sslmode=require` succeeded. 0001→0008 applied; head `0008_cp53_quota_admission`.
- **Section B (proteus_owner):** table/sequence/default privileges granted to proteus_app. 
- **Security correction during execution:** blanket `GRANT ... ON ALL TABLES TO proteus_app` re-added 0006-restricted privileges (counters/rate-limit/templates/prices/recovery audit/delete paths). Detected during RLS/security verification, immediately remediated by reapplying 0006 REVOKE statements. Final privileges verified (see section 11). Bootstrap script and runbook updated to include mandatory 0006 revokes after blanket grant.

## 7. Import counts

Dependency-ordered `pg_restore --data-only --no-owner --no-acl --table=...` per table, using authorized admin connection, SSL required. **No `--disable-triggers`, no `session_replication_role=replica`.** Excluded `alembic_version`.

| Table | Result |
|---|---|
| users | 0 exit |
| organizations | 0 exit |
| organization_memberships | 0 exit |
| invitations | 0 exit |
| organization_invitations | 0 exit |
| password_reset_tokens | 0 exit |
| user_sessions | 0 exit |
| scans | 0 exit |
| scan_findings | 0 exit |
| scan_summaries | 0 exit |
| scan_clusters | 0 exit |
| url_inspections | 0 exit |

## 8. Quota initialization results

`deploy/dev/neon/init_missing_org_quotas.sql` logic executed as controlled Neon admin window (FORCE RLS preserved):

- Inserted: 1 row (`c68a95d4-118c-45b2-917a-bb736f4e137a`, `free`, 100, 1000, 25, 2000000, 10000000)
- Rerun inserted: 0
- Missing after: 0
- Total quota rows: 1
- `organization_ai_quotas.relforcerowsecurity`: true
- Existing rows preserved: yes (only missing row inserted)

## 9. Integrity comparisons

| Table | Source snapshot | Neon destination | Match |
|---|---:|---:|---:|
| users | 1 | 1 | Yes |
| organizations | 1 | 1 | Yes |
| organization_memberships | 1 | 1 | Yes |
| invitations | 1 | 1 | Yes |
| organization_invitations | 0 | 0 | Yes |
| password_reset_tokens | 0 | 0 | Yes |
| user_sessions | 1 | 1 | Yes |
| scans | 1 | 1 | Yes |
| scan_findings | 251 | 251 | Yes |
| scan_summaries | 1 | 1 | Yes |
| scan_clusters | 0 | 0 | Yes |
| url_inspections | 0 | 0 | Yes |
| alembic_version | 1 (0005 source) | 1 (`0008_cp53_quota_admission`) | Expected |
| organization_ai_quotas | n/a (0005) | 1 | Expected |

- FK/orphan checks: 0 for scan_findings.scan_id, scans.organization_id, scan_summaries.scan_id, memberships org/user, user_sessions.user_id.
- Representative IDs match: user `5a0c5545-d461-49e1-bd23-90aa39bfda29`, org `c68a95d4-118c-45b2-917a-bb736f4e137a`, scan `4afb55b3-c514-424e-a09a-1c2502b70b2e`.
- `scan_findings` ID-set md5: `57a50f85f0388e86b9c13cbd63f5ace2` (matches Phase 3A rehearsal).

## 10. RLS/security verification

Restricted role checks (verified as `proteus_app`, NOBYPASSRLS):

| Check | Result |
|---|---|
| No GUC org/scans visible | 0 / 0 PASS |
| Correct tenant GUC scans/findings/quotas | 1 / 251 / 1 PASS |
| Non-member scans | 0 PASS |
| App INSERT ai_usage_events (direct) | InsufficientPrivilegeError PASS |
| App UPDATE organization_usage_counters | InsufficientPrivilegeError PASS (after 0006 revoke remediation) |
| App INSERT rate_limit_counters | InsufficientPrivilegeError PASS |
| App UPDATE ai_plan_templates | InsufficientPrivilegeError PASS |
| App EXECUTE reconcile_stale_ai_usage_events | blocked (no privilege) PASS |
| App EXECUTE recover_ai_usage_event | InsufficientPrivilegeError PASS |
| CP5 tables FORCE RLS | ai_usage_events, ai_quota_audit_events, ai_idempotency_records, organization_ai_quotas, organization_usage_counters, user_usage_counters all RLS+FORCE PASS |

## 11. FastAPI smoke results

Temporary uvicorn on localhost:18766, `PROTEUS_DATABASE_URL` = Neon `proteus_app` (sslmode=require), isolated env, no normal app config changed. No live AI provider calls, no emails.

| Check | Result |
|---|---|
| `GET /docs` | 200 |
| `GET /api/auth/me` (temp session) | 200, imported user returned |
| `GET /api/scans` (X-Organization-Id) | 200, imported scan returned |
| `GET /api/scan/{id}/status` | 200 |
| `GET /api/scan/{id}/results` | 200 |
| Wrong-org `GET /api/scans` | 404 |

Temp smoke session deleted from Neon after test. Uvicorn stopped.

## 12. Remaining limitations / conditions

- **B-001 (CONDITION, resolved in execution):** Section B blanket `GRANT ... ON ALL TABLES TO proteus_app` re-added 0006-restricted privileges. Remediated by reapplying 0006 revokes on Neon; bootstrap script and runbook updated. **Future Neon bootstrap/refresh must include the 0006 revokes after blanket grant.**
- **B-002 (LOW):** No dedicated quota HTTP admin endpoint in current app surface; quota verified by DB/RLS/function checks.
- **B-003 (LOW):** Owner/admin direct DB quota UPDATE remains RLS-permitted by design (C-004) but bypasses API audit trail; not tenant-isolation defect.
- **B-004 (LOW):** PUBLIC EXECUTE on some helper functions remains as previously observed.
- **B-005 (PROCEDURAL):** Gate 4A freeze was verified by no active non-idle DB sessions; a formal app-writer shutdown should be part of Gate 4B cutover.

## 13. Rollback state

- Local source `proteus_cp1_test` on 55432 preserved, unchanged, authoritative.
- Fresh backup preserved outside repo (SHA-256 recorded above).
- Neon primary now contains migrated dev data and 0008 schema. No application cutover performed; normal app config untouched.
- If Gate 4B not approved, Neon dev branch can remain as migrated dev copy; do not delete local source without separate approval.

## 14. Cutover readiness

**Ready for separate Gate 4B cutover authorization**, subject to conditions B-001..B-005. Do not switch app DATABASE_URL/deployment config, do not enable normal app writes to Neon, do not delete local source, do not start CP5.4 without separate authorization.

## 15. Exact files changed

- `docs/validation/NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md` (updated)
- `deploy/dev/neon/bootstrap_roles.sql` (updated: add 0006 least-privilege revokes to Section B)
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md` (updated: Section B includes 0006 revokes)

No historical migrations modified. No commit/push/reset/stash.