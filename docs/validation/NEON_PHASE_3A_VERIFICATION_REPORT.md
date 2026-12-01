# NEON Phase 3A — Read-Only Verification & Full Migration Rehearsal Report

**Date:** 2026-11-23  
**Classification:** **B — LOCAL REHEARSAL PASSED, REMOTE COMPATIBILITY PENDING**  
**Mode:** Read-only Neon verification (remote portion blocked by missing env) + full disposable local migration rehearsal. No Neon writes performed.

## 1. Repository baseline

- Branch: `main`
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`
- `git status --short` captured: `C:\Users\hm\AppData\Local\Temp\opencode\neon-phase3a-status.txt` (pre-existing dirty/untracked worktree preserved; no stash/reset/clean/checkout).
- Alembic head: `0008_cp53_quota_admission`
- Current DB config inspected: `db/config.py`, `db/engine.py`, `alembic.ini`, `migrations/env.py`, `deploy/dev/neon/bootstrap_roles.sql`, migrations 0001–0008.
- No historical migrations or historical validation reports modified.

## 2. Verified source baseline (reverified)

| Property | Value |
|---|---|
| Container | `proteus-cp1-postgres` (`postgres:16`) |
| Host/port | `127.0.0.1:55432 -> 5432` |
| Source DB | `proteus_cp1_test` |
| PostgreSQL | 16.16 (Debian 16.16-1.pgdg13+1) |
| Alembic | `0005_persistent_intelligence` |
| Repo head | `0008_cp53_quota_admission` |
| Disposable CP5 test container | `proteus-cp51-test` port 55433, DB `proteus`, alembic 0008 (not source) |
| Source counts (exact) | users=1, orgs=1, memberships=1, scans=1, scan_findings=251, scan_summaries=1, scan_clusters=0, url_inspections=0, user_sessions=1, invitations=1, org_invitations=0, password_reset_tokens=0 |
| Existing backup | `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_20261123-223827.dump` |
| Backup size | 156,318 bytes |
| Backup SHA-256 | `20CC7B8EEB9A5EE065F47C487F188A347DE35941053274F252CE0EF6FDE3C4B0` (reverified) |

Source unchanged at recheck (same revision/counts). Backup not relied on for final cutover without fresh freeze/backup.

## 3. Neon read-only verification

- `NEON_DATABASE_URL`: **not set** in process env (also no `*NEON*` env vars; no NEON_DATABASE_URL in `.env*` files scanned).
- Remote read-only verification: **NOT EXECUTED** (no credentials/target).
- No Neon connection invented. No Neon writes attempted.

### Owner setup required for remote verification
1. Provide `NEON_DATABASE_URL` as a **direct** (non-pooled) Neon connection string in secure env/secret channel; do not commit it.
2. Confirm target is `proteus-development` (PG16), intended dev DB, and data-handling approved.
3. Use SSL (`sslmode=verify-full` recommended). Ensure endpoint is direct, not PgBouncer transaction pool.
4. After set, rerun Phase 3A remote read-only checks only.

## 4. Full local migration rehearsal

**Environment:** fresh disposable `postgres:16` container `proteus-neon-rehearsal` on `127.0.0.1:55434` (created, used, removed). No persistent source DB modified.

### Step A — Fresh target/bootstrap/Alembic 0008
- Created disposable DB `proteus_rehearsal`.
- Executed rehearsal bootstrap (01_roles equivalent + CP5 roles, memberships, USAGE grants, NOBYPASSRLS/NOSUPERUSER/NOCREATEROLE/NOCREATEDB). Exit 0.
- Ran `alembic upgrade head` with `PROTEUS_MIGRATION_DATABASE_URL` pointing to disposable DB. Result: 0001→0008 applied cleanly, final head `0008_cp53_quota_admission`.

### Step B — Source 0005 data import into 0008 schema
- Copied verified backup into disposable container.
- Generated TOC, filtered out `alembic_version` (0005) to preserve target 0008.
- `pg_restore -U postgres -d proteus_rehearsal --data-only --no-owner --no-acl --disable-triggers -L toc.filtered.list source.dump` completed (no errors in output).
- Post-import: `alembic_version=0008_cp53_quota_admission`; source table counts matched exactly.

### Step C — Post-import quota initialization
- Finding: imported org had no `organization_ai_quotas` row (0006 backfill ran on empty DB before data import). `proteus_owner` INSERT returned 0 rows under FORCE RLS (0006 dropped owner backfill policies). **Privileged/admin step required.**
- Executed auditable idempotent init as postgres (local rehearsal admin only):
  - Inserted missing rows with approved defaults: `plan_code='free'`, daily=100, monthly=1000, user_daily=25, monthly_tokens=2000000, monthly_cost_micros=10000000, `ON CONFLICT DO NOTHING`.
  - Result: 1 row inserted for org `c68a95d4-118c-45b2-917a-bb736f4e137a`.
  - Rerun check: 0 missing. All orgs covered 1/1.

### Step D — Data integrity

| Table | Source | Target | Match | Notes |
|---|---:|---:|---:|---|
| users | 1 | 1 | Yes | ID match |
| organizations | 1 | 1 | Yes | ID match |
| organization_memberships | 1 | 1 | Yes | |
| invitations | 1 | 1 | Yes | |
| organization_invitations | 0 | 0 | Yes | |
| password_reset_tokens | 0 | 0 | Yes | |
| user_sessions | 1 | 1 | Yes | |
| scans | 1 | 1 | Yes | ID match |
| scan_findings | 251 | 251 | Yes | ID-set md5 match `57a50f85f0388e86b9c13cbd63f5ace2` |
| scan_summaries | 1 | 1 | Yes | |
| scan_clusters | 0 | 0 | Yes | |
| url_inspections | 0 | 0 | Yes | |

- Alembic target: `0008_cp53_quota_admission`.
- CP5 tables present: ai_plan_templates seeded (1), organization_ai_quotas initialized (1), other CP5 tables empty as expected for 0005 source.
- No public sequences found (UUID schema).

## 5. Security verification (disposable rehearsal)

| Check | Result | Evidence |
|---|---|---|
| FORCE RLS on CP5 key tables | PASS | ai_usage_events, organization_ai_quotas, org counters, recovery audit, scan_findings, scan_summaries, scan_clusters, organizations = RLS+FORCE |
| 0005-era RLS/FORCE | NOTE | `scans`, `organization_memberships`, `url_inspections` have RLS enabled but `relforcerowsecurity=false` (pre-existing 0004/0005 schema). App role still sees 0 without context. |
| App no-context tenant visibility | PASS | organizations/scans/scan_findings = 0 as proteus_app without GUCs |
| Tenant-context visibility | PASS | with correct org/user GUCs in tx: orgs=1, scans=1, findings=251, quotas visible |
| Non-member/cross-user | PASS | unknown user GUC sees 0 orgs/scans/findings |
| Direct counter insert by app | PASS (denied) | `insufficient_privilege` / denied as proteus_app |
| Definer owners/search_path | PASS | 6 CP5 definers owned by dedicated NOLOGIN fn owners; `search_path=pg_catalog, public`; guard is proteus_owner invoker |
| Function EXECUTE | PASS | restricted to expected roles; no PUBLIC execute on CP5 definers/guard |
| Table grants | PASS | no unintended PUBLIC grants observed; app has no DML on counters/rate-limit/recovery audit as per 0006 |
| Marker guard trigger | PASS | `guard_ai_quota_marker` present on ai_usage_events |

## 6. Application compatibility smoke tests (disposable target)

| Check | Result |
|---|---|
| FastAPI TestClient startup | PASS (app started; `/health` returned 404 in this smoke script path, not treated as DB failure) |
| SQLAlchemy/asyncpg connectivity | PASS (fresh engine connect/query succeeded) |
| Alembic revision recognition | PASS (`0008_cp53_quota_admission`) |
| Existing users/orgs/scans/quotas visible under tenant context | PASS (1/1/1/1; quota `free,100,1000,25`) |
| Live Gemini/provider calls | NOT MADE (keys unset) |

Not fully exercised: end-to-end authenticated scan retrieval via API, full quota admission ledger flow, browser flows. These require fuller app test harness; core DB/app compatibility is positive.

## 7. Blocking findings / corrections

### F-001 — Post-import quota init requires privileged admin step (MEDIUM, procedure blocker)
- **Observed:** `proteus_owner` cannot insert missing `organization_ai_quotas` rows after data import because FORCE RLS is enabled and 0006 dropped temporary owner backfill policies. Rehearsal required postgres/admin.
- **Impact:** Remote Strategy B runbook must include an authorized admin-window step for quota init (or a reviewed temporary audited policy). Not a code defect in 0006; an operational migration constraint.
- **Fix:** Runbook section 9 documents auditable idempotent SQL; execute as authorized Neon admin during migration window, verify, do not leave permissive policy behind.

### F-002 — Remote Neon capabilities unverified (MEDIUM, gate blocker)
- **Observed:** `NEON_DATABASE_URL` not configured; no read-only Neon catalog/privilege/SSL verification performed.
- **Impact:** Cannot classify as A. Role creation, membership, function ownership transfer, `session_replication_role`/disable-triggers equivalent, schema ownership behavior on Neon remain unproven.
- **Fix:** Provide direct Neon URL; run read-only Phase 3A checks.

### F-003 — 0005-era tables with RLS but not FORCE RLS (INFO, pre-existing)
- **Observed:** `scans`, `organization_memberships`, `url_inspections` have `relrowsecurity=true, relforcerowsecurity=false`.
- **Impact:** Table owner can bypass RLS on these tables unless separately constrained. Pre-existing 0004/0005 design; proteus_owner is NOBYPASSRLS but table-owner bypass is different from rolbypassrls. Not introduced by Phase 3A.
- **Fix:** Track as security hardening review if desired; do not change during migration.

## 8. Exact files created/modified (Phase 3A)

**Created:**
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`
- `docs/validation/NEON_PHASE_3A_VERIFICATION_REPORT.md`

**Modified:** none by Phase 3A (pre-existing dirty worktree preserved). Earlier phases created/modified files as previously reported.

**Outside repo artifacts:** rehearsal logs, TOC files, smoke scripts, phase3a status capture under `C:\Users\hm\AppData\Local\Temp\opencode\`. Disposable container `proteus-neon-rehearsal` created and removed.

## 9. Acceptance decision

**B — LOCAL REHEARSAL PASSED, REMOTE COMPATIBILITY PENDING**

Local clean-room rehearsal passed through bootstrap → Alembic 0008 → 0005 data import → quota init → integrity/security/smoke checks. Remote Neon read-only verification not completed due missing `NEON_DATABASE_URL`; Neon-specific privilege/ownership/import capabilities remain unproven.

## 10. Next owner authorization required

1. Provide secure direct `NEON_DATABASE_URL` for `proteus-development` (PG16) and authorize read-only verification.
2. After read-only verification passes, provide explicit **Gate 3** authorization for remote bootstrap/Alembic/import on Neon (writes). Do not infer from project existence.
3. Provide explicit **Gate 4** authorization for write freeze/final backup/cutover.

## 11. Confirmation

No Neon database writes, schema changes, role creation, Alembic upgrades, data imports, or cutover occurred. The persistent source `proteus_cp1_test` was not modified. Rehearsal used a disposable local PG16 container which was removed after verification.