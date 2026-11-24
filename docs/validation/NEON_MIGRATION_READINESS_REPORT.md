# Neon Migration Readiness Report

**Date:** 2026-11-23  
**Classification:** **B — PREPARATION COMPLETE WITH LIMITATIONS**  
**Mode:** Phased preparation only. Stopped at Gate 3. No Neon writes, no remote role modification, no credential replacement, no application cutover, no local data deletion.

## 1. Repository baseline

- Branch: `main`
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`
- Status: pre-existing dirty/untracked worktree preserved; status captured to `C:\Users\hm\AppData\Local\Temp\opencode\neon-prep-status.txt`.
- Current repo migration head: `0008_cp53_quota_admission` (`alembic heads`).
- Migration chain present: 0001–0008 under `migrations/versions/`.
- No commits, pushes, resets, stashes, clean, or checkout performed.

## 2. Source database identity

| Item | Value |
|---|---|
| Container | `proteus-cp1-postgres` (local Docker) |
| Image | `postgres:16` |
| Port mapping | `127.0.0.1:55432 -> 5432/tcp` |
| Database | `proteus_cp1_test` |
| PostgreSQL version | 16.16 (Debian 16.16-1.pgdg13+1) |
| Size | 11 MB |
| Alembic revision | `0005_persistent_intelligence` |
| Roles (non-pg) | `postgres` (superuser), `proteus_cp1_owner` (LOGIN), `proteus_cp1_app` (LOGIN) |
| Extensions | `plpgsql 1.0` |

**Excluded as source:** `proteus-cp51-test` port 55433, DB `proteus`, alembic 0008 — disposable test container. No Windows postgres service detected.

## 3. Pre-migration data inventory (read-only)

Exact counts:

| Table | Rows |
|---|---:|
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
| alembic_version | 1 |

Schema/RLS/functions/constraints/triggers/grants inventoried outside repo: `C:\Users\hm\AppData\Local\Temp\opencode\neon_source_inventory.txt`. No passwords, session tokens, API keys, or private row data exported into reports.

## 4. Backup verification

| Item | Value |
|---|---|
| Backup file | `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration\proteus_cp1_test_pre_neon_20261123-223827.dump` |
| Format | custom, `--no-owner --no-acl` |
| Timestamp (archive) | 2026-11-23 18:38:28 UTC |
| Size | 156,318 bytes |
| SHA-256 | `20CC7B8EEB9A5EE065F47C487F188A347DE35941053274F252CE0EF6FDE3C4B0` |
| pg_dump version | 16.16 (Debian 16.16-1.pgdg13+1) |
| pg_dump exit | 0 |
| pg_restore --list | PASS (151 TOC entries) |
| Restore rehearsal | PASS — fresh disposable DB, exit 0, alembic 0005, counts users=1/scans=1/scan_findings=251; temp DB dropped; source untouched |

Backup contains sensitive auth/session data; stored outside repo, not uploaded. Owner should confirm data-handling before remote export.

## 5. Neon compatibility findings

- **Static review only; no Neon target tested.**
- PG16 target recommended (source 16.16).
- Neon admin is not unrestricted superuser; CP5 bootstrap (`02_cp5_roles.sh`) requires CREATEROLE/superuser assumptions and role memberships for function ownership transfer — must be adapted/verified on Neon.
- NOLOGIN function-owner roles, SECURITY DEFINER, FORCE RLS, trigger, GRANT/REVOKE must be verified on actual target.
- asyncpg/SQLAlchemy: current engine has no explicit SSL; Neon requires SSL (`ssl=require` or connect arg). Small config change needed before cutover.
- `set_config(..., true)` / transaction-local tenant context: avoid PgBouncer transaction pooling until verified; prefer direct connection initially.
- Extensions: only plpgsql required.

## 6. Proposed restore strategy

**Strategy B — Migration-built schema plus data-only import** (recommended, not executed). Build 0008 schema on Neon via Alembic after role bootstrap, then data-only import 0005-era tables in dependency order, reset sequences, validate. Avoids restoring CP1-era role/ownership artifacts. Source is 0005; repo is 0008 — direct 0005 schema restore is higher risk.

## 7. Required database roles

`proteus_owner` (LOGIN, migration), `proteus_app` (LOGIN, runtime), `proteus_maint` (LOGIN), `proteus_operator` (LOGIN), and five NOLOGIN CP5 function-owner roles: `proteus_cp5_quota_fn_owner`, `proteus_cp5_idempotency_fn_owner`, `proteus_cp5_reconcile_fn_owner`, `proteus_cp5_ratelimit_fn_owner`, `proteus_cp5_recovery_fn_owner`. Separate credentials; no Neon admin for app runtime.

## 8. Exact files created/modified

**Created by this preparation:**
- `docs/deployment/NEON_DATA_MIGRATION_PLAN.md`
- `docs/validation/NEON_MIGRATION_READINESS_REPORT.md`

**Modified:** none (repo code/config/tests/migrations unchanged by this task). Pre-existing dirty/untracked files remain untouched.

**Outside repo artifacts:** backup dump, checksum, pg_restore list, inventory, status capture under `C:\Users\hm\AppData\Local\Temp\opencode\neon-migration` and `...\opencode\`.

## 9. Tests performed

| Check | Result |
|---|---|
| Repo baseline / git status capture | PASS (recorded) |
| Docker/source identity inspection | PASS (cp1-postgres 55432/proteus_cp1_test identified; cp51-test excluded) |
| Read-only source inventory queries | PASS |
| pg_dump custom backup | PASS (exit 0) |
| SHA-256 checksum | Recorded |
| pg_restore --list | PASS (151 TOC entries) |
| Restore rehearsal to disposable local DB | PASS (exit 0; counts verified; temp DB dropped) |
| Neon target connectivity/bootstrap | NOT RUN (no authorized target) |
| Application smoke against Neon | NOT RUN |

## 10. Blockers / limitations

- **B1 (Gate 2):** No actual Neon target verified. Role creation, NOLOGIN/SECURITY DEFINER ownership transfer, SSL, connection limits untested on Neon.
- **B2 (Gate 3):** Owner has not authorized Neon project/database, remote role creation, restore, or remote writes.
- **B3:** Source schema is 0005 while repo is 0008; data-only import compatibility needs validation on a Neon/PG16 0008 target before cutover.
- **B4:** Source contains auth/session data; owner must confirm data-handling/remote export acceptability.
- **B5:** Write freeze/cutover procedure not executed; backup may become stale.
- **B6:** asyncpg SSL config adjustment likely needed; not implemented (no cutover authorized).

## 11. Security risks

- Backup dump includes password hashes/session tokens — treat as secret, restricted access, no Git/third-party upload.
- Neon admin credentials must never be used by app runtime.
- Do not weaken RLS/FORCE RLS/SECURITY DEFINER/search_path to make restore pass.
- Transaction pooling before verification can break tenant isolation assumptions.
- Dual-write after cutover risks divergence/data loss.

## 12. Outstanding owner actions

1. Confirm source `proteus_cp1_test` on 55432 is the intended development data to migrate and that its data may be exported to Neon.
2. Provide/authorize Neon project target (PG16, `proteus-development`) and confirm acceptable data-handling.
3. Approve Gate 2 compatibility verification on Neon (role bootstrap/definer/SSL test).
4. Approve Gate 3 remote migration execution after Gate 2 passes.
5. Approve Gate 4 write freeze/cutover only after validation.

## 13. Final readiness classification

**B — PREPARATION COMPLETE WITH LIMITATIONS**

Source identified, read-only inventory collected, backup created/verified/checksummed, restore rehearsal passed, and migration plan/readiness report prepared. Actual Neon compatibility and remote migration remain blocked pending owner authorization and target verification.