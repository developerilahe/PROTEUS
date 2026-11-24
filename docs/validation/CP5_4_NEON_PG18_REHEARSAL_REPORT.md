# CP5.4 — Neon PostgreSQL 18 Disposable-Branch Migration Rehearsal Report

**Date:** 2026-11-24
**Checkpoint:** CP5.4 — Idempotency and Concurrency Handling
**Rehearsal branch:** `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`)
**Final decision:** **C — CP5.4 NEON PG18 REHEARSAL FAILED; DEPLOYMENT BLOCKED**

## 1. Repository baseline

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `bc245cd` (pre-existing dirty/untracked worktree preserved; no commit/push/reset/stash/amend performed in this task) |
| Alembic head (repo) | `0009_cp54_idempotency` |
| Migration under rehearsal | `0008_cp53_quota_admission` → `0009_cp54_idempotency` |

## 2. Owner authorization

- Owner explicitly authorized (2026-11-24): "CP5.4 migration 0009 rehearsal on an isolated disposable Neon PostgreSQL 18 branch only. Do not write to or migrate the authoritative Neon development branch. Preserve the existing working tree, do not commit/push, and do not start CP5.5. Prepare the execution prompt with identity checks, security verification, rollback testing, and a formal report."
- Mode: **AUTHORIZED DISPOSABLE NEON REHEARSAL — NO AUTHORITATIVE DEVELOPMENT DEPLOYMENT.**

## 3. Protected branch identity

| Property | Value |
|---|---|
| Neon project | `wandering-sun-72716466` (name `proteus-development`) |
| Protected branch | `br-icy-meadow-bg6zkn75` (name `production`) |
| Protected endpoint | `ep-floral-wildflower-bgjt7zkh.c-9.eu-central-1.aws.neon.tech` (id `ep-floral-wildflower-bgjt7zkh`) |
| Database | `neondb` |
| PostgreSQL | 18.7 |
| Expected Alembic baseline | `0008_cp53_quota_admission` |

**Forbidden operations on the protected branch were not performed.** Final read-only integrity check (via `NEON_DATABASE_URL` → protected endpoint): Alembic version `0008_cp53_quota_admission`; CP5.4 reservation function absent; PostgreSQL 18.7; user `neondb_owner`.

## 4. Disposable branch identity

| Property | Value |
|---|---|
| Neon project | `wandering-sun-72716466` (name `proteus-development`) |
| Rehearsal branch | `br-lucky-cell-bga0rs8u` (name `proteus-migration-rehearsal`) |
| Rehearsal endpoint | `ep-odd-truth-bg1b79qd.c-9.eu-central-1.aws.neon.tech` (id `ep-odd-truth-bg1b79qd`) |
| Database | `neondb` |
| PostgreSQL | 18.7 |
| Initial Alembic revision | `0008_cp53_quota_admission` |

- Branch verified via Neon Management API v2 (`NEON_API_KEY`): branch not default, not protected, `current_state = ready`, `creation_source = console`, parented to protected branch `br-icy-meadow-bg6zkn75`.
- Endpoint verified: id `ep-odd-truth-bg1b79qd`, branch `br-lucky-cell-bga0rs8u`, type `read_write`, state `idle`, pooler disabled.
- Reused pre-provisioned rehearsal branch (`proteus-migration-rehearsal`) after verifying disposable ownership/purpose via API + prior rehearsal artifacts (`NEON_REHEARSAL_DATABASE_URL` → `ep-odd-truth-bg1b79qd`; prior rehearsal scripts/logs).
- Suggested branch name `cp54-0009-rehearsal-20261124` was not created; the existing isolated rehearsal branch was used.

## 5. Identity verification evidence

| Check | Protected branch | Disposable rehearsal branch |
|---|---|---|
| Neon project | `wandering-sun-72716466` | `wandering-sun-72716466` (same, expected) |
| Branch ID | `br-icy-meadow-bg6zkn75` | `br-lucky-cell-bga0rs8u` (**different**) |
| Endpoint ID | `ep-floral-wildflower-bgjt7zkh` | `ep-odd-truth-bg1b79qd` (**different**) |
| Database | `neondb` | `neondb` (same name, different branch — allowed) |
| PostgreSQL major | 18 | 18 (verified) |
| Alembic revision | `0008_cp53_quota_admission` | `0008_cp53_quota_admission` (initial, as required) |
| Target is not local PG source | Yes | Yes (writes were against Neon rehearsal endpoint only) |

- Connection isolation: `NEON_DATABASE_URL` (protected) → `ep-floral-wildflower-bgjt7zkh...`; `NEON_REHEARSAL_DATABASE_URL` (rehearsal) → `ep-odd-truth-bg1b79qd...`. Distinct endpoints confirmed via Neon API and connection strings.
- All migration/test writes in this task targeted the rehearsal endpoint only.

## 6. Initial database state (disposable rehearsal branch, pre-migration)

- PostgreSQL `18.7 (84da7d8) on aarch64-unknown-linux-gnu ...`
- Alembic version: `0008_cp53_quota_admission`
- Current user/database: `neondb_owner` / `neondb`
- CP5 table row counts: `ai_idempotency_records=0`, `ai_usage_events=0`, `ai_quota_audit_events=0`, `organization_usage_counters=0`, `user_usage_counters=0`, `rate_limit_counters=0`, `ai_provider_attempts=0`, `ai_usage_recovery_audit=0`, `ai_plan_templates=1`, `ai_model_prices=0`, `organization_ai_quotas=2`
- RLS enabled + FORCE on `ai_idempotency_records`, `ai_usage_events`, `organization_ai_quotas`
- Functions present: `cleanup_ai_idempotency_records(uuid, integer)` (SECURITY DEFINER, pinned `search_path=pg_catalog, public`, owner `proteus_cp5_idempotency_fn_owner`); `reserve_ai_request_quota(uuid, uuid, text, uuid)` (SECURITY DEFINER, pinned search_path, owner `proteus_cp5_quota_fn_owner`)
- Roles present: `neondb_owner`, `proteus_app`, `proteus_maint`, `proteus_operator`, and five `proteus_cp5_*_fn_owner` NOLOGIN roles.

## 7. Migration upgrade results — **FAILED**

Migration: `0008_cp53_quota_admission` → `0009_cp54_idempotency`.

### Attempt 1 — migration user `neondb_owner`
- Command: alembic `upgrade head` with `PROTEUS_MIGRATION_DATABASE_URL` = rehearsal DSN (asyncpg form).
- Failure: `asyncpg.exceptions.InsufficientPrivilegeError: must be able to SET ROLE "proteus_cp5_idempotency_fn_owner"`.
- Transaction state: rolled back cleanly (verified: Alembic version `0008_cp53_quota_admission`; CP5.4 reservation function absent).

### Attempt 2 — migration user `proteus_owner`
- Migration URL user: `proteus_owner` (password from `phase3c_rehearsal_pw.json` → `owner_pw`), rehearsal endpoint.
- Failure: `sqlalchemy.exc.ProgrammingError: permission denied for schema public` at `ALTER FUNCTION public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval) OWNER TO proteus_cp5_idempotency_fn_owner`.
- Transaction state: rolled back cleanly (verified: Alembic version `0008_cp53_quota_admission`; CP5.4 reservation function absent).

### Reproduction
- Manual sequence as `proteus_owner` on PG18.7, transaction rolled back:
  - `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner` → OK
  - `CREATE FUNCTION public.reserve_ai_idempotency_key(...) ...` → OK
  - `ALTER FUNCTION public.reserve_ai_idempotency_key(...) OWNER TO proteus_cp5_idempotency_fn_owner` → **FAILED** (`permission denied for schema public`)
- Final state after failures: Alembic version `0008_cp53_quota_admission`; reservation function absent; cleanup function present.

## 8. PostgreSQL 18 schema and function verification

- Pre-migration (PG18.7, disposable): verified as above (function/privilege baseline).
- Post-migration state: **not established** — migration did not reach head (see §7).
- Function/privilege audit: performed pre-migration on PG18.7; the migration's target function did not exist at failure time (rolled back), so post-migration function-level verification is **NOT EXECUTED**.

## 9. Security verification

- Performed on disposable PG18.7 (pre-migration baseline): SECURITY DEFINER `cleanup_ai_idempotency_records` with pinned `search_path=pg_catalog, public`; owner `proteus_cp5_idempotency_fn_owner` (NOLOGIN, NOBYPASSRLS); RLS + FORCE RLS on CP5 tables; memberships verified.
- **Post-migration security verification NOT EXECUTED** — blocked by migration failure (§7).

## 10. CP5.4 behavioral rehearsal

- **NOT EXECUTED** — blocked by the failed migration prerequisite (the `migrated` test fixture runs `alembic upgrade head` before behavioral tests).
- No behavioral test counts or results are claimed for this rehearsal.

## 11. Concurrency verification

- **NOT EXECUTED** — blocked by the failed migration prerequisite.

## 12. Rollback and re-upgrade results

- **Not executed** — migration never advanced past `0008`, so a `0009 → 0008` downgrade and re-upgrade could not be performed here.
- State verified clean at `0008` after failed upgrade attempts.

## 13. Application compatibility

- **NOT EXECUTED** — no migration success, no post-migration runtime checks.

## 14. Protected branch integrity evidence

- Read-only check via protected connection: Alembic version `0008_cp53_quota_admission`; CP5.4 reservation function absent; PostgreSQL 18.7; user `neondb_owner`.
- **No writes of any kind were issued to the protected branch.**

## 15. Failures and deviations

1. Migration `0008 → 0009` failed on disposable Neon PG18.7 branch at the function-owner transfer step:
   - As migration user `neondb_owner`: `permission denied to set role "proteus_cp5_idempotency_fn_owner"`.
   - As migration user `proteus_owner`: `permission denied for schema public` at `ALTER FUNCTION public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval) OWNER TO proteus_cp5_idempotency_fn_owner`.
   - Manual replication confirmed failure at the same step (`GRANT CREATE → CREATE FUNCTION → ALTER FUNCTION OWNER`).
2. Transactional rollback verified clean after each failed attempt (Alembic version and function state restored to `0008`/baseline).
3. PG16 (disposable local PostgreSQL 16) had already passed the identical migration chain during CP5.4 closure evidence; the PG18.7 (Neon) owner-transfer step now fails → **PG18-specific migration behavior deviation to be investigated before any authoritative deployment.**

## 16. Residual risks

- CP5.4 migration 0009 not yet demonstrably applicable on PG18.7 via the approved migration path.
- All post-migration phases (behavioral, concurrency, rollback, re-upgrade, app smoke) not executed.

## 17. Branch cleanup recommendation

- Keep disposable rehearsal branch `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`) as evidence/cleanup target; deletion requires separate explicit owner approval.

## 18. Authoritative development deployment prerequisites

- Remediate/resolve the PG18 function-owner-transfer permission failure before retrying migration 0009 on a rehearsal branch.
- Re-run upgrade → verify → security → behavioral → concurrency → rollback → re-upgrade → smoke.
- Only then proceed to owner-authorized deployment to the authoritative Neon development branch.

## 19. Acceptance criteria status

- Branch identity unambiguous: **PASS** (§5).
- Protected and disposable branches different: **PASS**.
- Initial migration revision 0008: **PASS**.
- PostgreSQL major version 18: **PASS**.
- Migration 0009 upgrades successfully: **FAIL** (§7) → blocks subsequent criteria.

## 20. Final decision

- **C — CP5.4 NEON PG18 REHEARSAL FAILED; DEPLOYMENT BLOCKED**

## 21. Exact files changed

- Created: `docs/validation/CP5_4_NEON_PG18_REHEARSAL_REPORT.md` (this file).

## 22. Final response must include

- Branch identity evidence: protected `br-icy-meadow-bg6zkn75` / `ep-floral-wildflower-bgjt7zkh`; rehearsal `br-lucky-cell-bga0rs8u` / `ep-odd-truth-bg1b79qd`.
- Migration upgrade/downgrade results: upgrade **FAILED** (owner-transfer permission denied); downgrade/re-upgrade **NOT EXECUTED**.
- Security verification: pre-migration baseline verified on PG18.7; post-migration not executed.
- Test counts: behavioral/concurrency tests **NOT EXECUTED** (no counts claimed).
- Concurrency results: **NOT EXECUTED**.
- Protected branch status: **UNCHANGED** (Alembic `0008_cp53_quota_admission`, no CP5.4 fn, PG18.7).
- Residual risks: migration 0009 not PG18-validated; rehearsal incomplete.
- Exact files changed: `docs/validation/CP5_4_NEON_PG18_REHEARSAL_REPORT.md`.
- Required next owner authorization: remediation of migration owner-transfer capability/PG18 behavior, then re-attempt rehearsal; later, explicit authorization for authoritative dev deployment.

## 23. Sanitized verification queries / state

- Rehearsal branch final state: `SELECT version_num FROM alembic_version;` → `0008_cp53_quota_admission`; `SELECT proname FROM pg_proc ... WHERE proname LIKE 'ai_%' OR proname LIKE 'cleanup_ai%'` → cleanup fn only.
- Protected branch final state: identical read-only result (Alembic `0008_cp53_quota_admission`; cleanup fn only).

## 24. Confirmation

- Authoritative Neon development branch: **UNCHANGED**, no writes performed.
- Disposable rehearsal branch: **UNCHANGED since failure** (clean rollback to `0008`).
- No credentials printed in this report; sanitized evidence only.

## 25. Next actions

1. Diagnose/repair the PG18 function-owner-transfer permission behavior on the disposable rehearsal branch (or via migration-owner capability).
2. Re-run migration `0008 → 0009` on the rehearsal branch.
3. Complete security, behavioral, concurrency, rollback, re-upgrade, and app-smoke phases.
4. Re-run protected-branch integrity check.
