# CP5.4 — Neon `0009` Final Deployment Readiness Report

**Date:** 2026-11-24
**Mode:** DEPLOYMENT PREPARATION ONLY — no authoritative Neon writes, no backup/restore execution, no application config changes
**Final decision:** **B — DEPLOYMENT RUNBOOK READY WITH CONDITIONS**

## 1. Protected branch identity (read-only verified)

| Field | Value |
|---|---|
| Project | `wandering-sun-72716466` (`proteus-development`) |
| Branch | `br-icy-meadow-bg6zkn75` (name `production`, `default=true`, state `ready`) |
| Endpoint | `ep-floral-wildflower-bgjt7zkh` / `ep-floral-wildflower-bgjt7zkh.c-9.eu-central-1.aws.neon.tech` (`read_write`, pooler disabled) |
| Database / PostgreSQL | `neondb` / 18.7 |
| Connection identity | `neondb_owner` (read-only inspection only) |

Verified via Neon API v2 plus direct SQL; no writes performed. Rehearsal branch `br-lucky-cell-bga0rs8u` / `ep-odd-truth-bg1b79qd` is distinct and must not be used for authoritative deployment.

## 2. Current migration revision and state

- Authoritative branch: `SELECT version_num FROM alembic_version;` → **`0008_cp53_quota_admission`**.
- `reserve_ai_idempotency_key` absent; 0009 policies absent; `has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE') = false`.
- Existing definer functions `reserve_ai_request_quota` (owner `proteus_cp5_quota_fn_owner`) and `cleanup_ai_idempotency_records` (owner `proteus_cp5_idempotency_fn_owner`) present, SECURITY DEFINER, `search_path=pg_catalog, public`.
- Repository migration file hash: `BB144F9059798BA15F7FD3946A674CFAC49B94C205E91ED6C60EA383D3BDEE32` (matches remediation report); `down_revision = 0008_cp53_quota_admission`; `0006`/`0008` untouched.

## 3. Successful rehearsal evidence

| Evidence | Result |
|---|---|
| PG16 disposable: downgrade/upgrade/re-upgrade, privilege audit, `31 passed` CP5.4 tests, `164 passed` CP5.1–5.3 regressions | PASS |
| Neon PG18 disposable: identity gated migration `0008 → 0009` as `proteus_owner` with audited temp admin CREATE grant/revoke | PASS |
| Effective ownership `proteus_cp5_idempotency_fn_owner`, SECURITY DEFINER, pinned search_path, RESET identity verified | PASS |
| Security audit: PUBLIC EXECUTE revoked, `proteus_app` only runtime EXECUTE, fn-owner NOLOGIN/NOBYPASSRLS, RLS/FORCE RLS, temp CREATE removed | PASS |
| Role-correct behavioral harness | **18/18 passed** (T1–T6, representative N classes, missing event, invalid context/hash, cross-tenant, rollback) |
| Genuine 5-way concurrency | exactly 1 winner, 4 conflicts |
| Downgrade `0009 → 0008` and re-upgrade | PASS; 0006 baseline objects/grants preserved |
| App smoke with mocked provider | **7/7 passed** (200/409/400/429, no provider calls on conflict/denial) |
| Protected branch integrity | unchanged at `0008` throughout rehearsal |

Source: `docs/validation/CP5_4_NEON_PG18_REMEDIATION_AND_REREHEARSAL_REPORT.md`. Original failure report retained unchanged as historical evidence.

## 4. Runbook completeness

Created `docs/operations/CP5_4_NEON_0009_DEPLOYMENT_RUNBOOK.md` covering all 19 required items: owner authorization gate; control-plane + SQL identity verification; revision 0008 gate; SHA-256 gate; fresh backup/restore verification; writer isolation and maintenance procedure; privilege baseline capture; audited temporary admin CREATE grant; migration as `proteus_owner`; revision 0009 verification; mandatory CREATE cleanup (success and failure); effective ownership, PUBLIC EXECUTE, RLS/FORCE, runtime permissions, schema cleanup, quota-function checks; app compatibility/smoke; failure/recovery decision tree; independent acceptance; go/no-go. Read-only PG18 verification queries are included. No deploy execution steps were run.

## 5. Backup prerequisites (not satisfied — blocker until completed)

- Existing dumps (`neon-migration/`, `neon-gate4a/`, `neon-gate4b/`) are **local source** (`proteus_cp1_test`) backups, not a pre-0009 backup of `br-icy-meadow-bg6zkn75`.
- Required: fresh full dump of authoritative `neondb` + role/schema ACL catalog snapshot, secure encrypted destination outside repo, SHA-256, `pg_restore --list` verification, and **restoration rehearsal on a disposable target**.
- No backup or restore was executed in this task. A dump file alone is explicitly not accepted as proof of restorability.
- RTO/RPO remain unmeasured; Neon PITR/branch-restore boundaries must be confirmed by the operator.

## 6. Writer-isolation prerequisites (not yet executed)

Freeze all applications/workers pointed at the authoritative branch, confirm no active write sessions via `pg_stat_activity`, record freeze timestamp/operator/ticket, and migrate from a single explicitly selected DSN. No dual writes. Application restart only after §7–§8 gates pass.

## 7. Security verification plan

Apply the runbook §12–§15 read-only queries and compare against the captured §7 baseline. Mandatory outcomes: owner `proteus_cp5_idempotency_fn_owner`; `SECURITY DEFINER`; `search_path=pg_catalog, public`; `PUBLIC EXECUTE=false`; `proteus_app EXECUTE=true`, `proteus_maint EXECUTE=false`; fn-owner NOLOGIN/NOBYPASSRLS/non-superuser/non-CREATEROLE; RLS+FORCE on `ai_idempotency_records`/`ai_usage_events`; both reserve policies present; `fnowner_create` equal to pre-migration baseline; quota/cleanup definer functions and grants unchanged. No SUPERUSER/BYPASSRLS/CREATEROLE, no broad PUBLIC grants, no extra `proteus_app` permissions, no lingering schema CREATE.

## 8. Rehearsal condition dispositions

| Condition | Disposition | Deployment impact |
|---|---|---|
| Admin-side temporary CREATE grant/revoke | **Mandatory deployment prerequisite / hard gate** — reproduced in runbook §8/§11 with prior-state capture, effective-privilege check, and mandatory cleanup on success or failure. Not silently resolved. | Blocks deployment if omitted or cleanup unconfirmed. |
| Role-correct Neon test harness | **Condition for post-deployment acceptance** — unchanged pytest file assumes a superuser DSN that lacks EXECUTE on Neon (21/31 role-related failures in rehearsal). Use the role-correct harness or an updated harness. | Blocks acceptance sign-off, not the migration itself. |
| N4–N6 Neon coverage gap | **Accepted limitation** — Neon harness covered representative N classes + missing-event quarantine; full N1–N6 is covered by the 31 passing PG16 tests and the independent acceptance review. | Not a deployment blocker; record in acceptance evidence. |

L-001–L-006, F-001/F-002/C-003/C-004, and C-001..C-007 remain as previously accepted/open items; this report does not close them.

## 9. Required owner approvals

1. **Explicit deployment authorization** naming project `wandering-sun-72716466`, branch `br-icy-meadow-bg6zkn75`, endpoint `ep-floral-wildflower-bgjt7zkh`, migration `0009`, operator, and window.
2. Approval of fresh backup scope, destination, encryption/retention, and restoration rehearsal.
3. Approval of writer freeze / maintenance window and rollback owner.
4. Approval of the audited admin-side temporary CREATE grant/revoke window (§8/§11).
5. Separate approval for any application restart/cutover and for post-deployment acceptance sign-off.

## 10. Exact files changed

- Created: `docs/operations/CP5_4_NEON_0009_DEPLOYMENT_RUNBOOK.md`.
- Created: `docs/validation/CP5_4_NEON_0009_FINAL_DEPLOYMENT_READINESS.md` (this file).
- No migration, application, test, configuration, or database file changed. No authoritative Neon write, backup, restore, grant, or revoke executed. No rehearsal branch deletion, CP5.5, commit/push/reset/stash.

## 11. Final decision

**B — DEPLOYMENT RUNBOOK READY WITH CONDITIONS**

The runbook is complete and every safety gate is specified; authoritative identity, revision `0008`, migration hash, and rehearsal evidence are verified. Conditions remain: owner deployment authorization, fresh verified backup + restoration rehearsal, writer freeze, audited temporary CREATE grant/revoke with confirmed cleanup, and role-correct post-deployment verification. N4–N6 Neon coverage is accepted as a non-blocking limitation.

---

**Confirmation:** Authoritative Neon branch unchanged at `0008_cp53_quota_admission`; no authoritative writes; no backup/restore executed; no credentials printed; deployment not performed.
