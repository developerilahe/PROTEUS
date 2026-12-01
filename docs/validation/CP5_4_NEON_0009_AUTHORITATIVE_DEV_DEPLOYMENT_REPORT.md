# CP5.4 — Migration 0009 Authoritative Neon Development Deployment Report

**Date:** 2026-11-24
**Mode:** AUTHORIZED CONTROLLED DEVELOPMENT DATABASE DEPLOYMENT
**Target:** `wandering-sun-72716466` / `br-icy-meadow-bg6zkn75` / `ep-floral-wildflower-bgjt7zkh` / `neondb` (PG18.7)
**Final decision:** **A — CP5.4 MIGRATION 0009 DEPLOYED TO AUTHORITATIVE NEON DEVELOPMENT; INDEPENDENTLY ACCEPTED**

---

## 1. Owner authorization

Owner explicitly authorized: "the controlled CP5.4 migration 0009 deployment to the authoritative Neon development branch, conditional on all runbook prerequisites including a fresh verified backup, isolated restoration rehearsal, writer isolation, temporary privilege cleanup, and independent acceptance. Do not start CP5.5 or commit/push."

Scope respected: no production deployment, no CP5.5, no unrelated schema changes, no privilege escalation, no destructive recovery, no backup deletion, no commit/push/reset/stash/amend.

## 2. Repository preflight

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `bc245cd06d1a372671845616279dc95bcb2e400f` |
| Worktree | Pre-existing dirty/untracked files preserved; no unrelated cleanup |
| Runbook | `docs/operations/CP5_4_NEON_0009_DEPLOYMENT_RUNBOOK.md`, version 2026-11-24 |
| Migration SHA-256 | `BB144F9059798BA15F7FD3946A674CFAC49B94C205E91ED6C60EA383D3BDEE32` (full value compared to rehearsal report; match) |
| Alembic chain | `0006` → `0007` → `0008` → `0009`; `0006`/`0008` untouched |

## 3. Protected target identity (Gate 1)

Verified through both Neon control-plane API v2 and direct SQL:

- Project `wandering-sun-72716466`; branch `br-icy-meadow-bg6zkn75` (name `production`, `default=true`, state `ready`).
- Endpoint `ep-floral-wildflower-bgjt7zkh` → correct branch, `read_write`, pooler disabled.
- Database `neondb`; PostgreSQL `18.7 (84da7d8)`; current SQL identity `neondb_owner` for inspection, migration identity `proteus_owner` obtained via a branch/role-scoped Neon connection URI.
- Explicitly distinguished from disposable rehearsal `br-lucky-cell-bga0rs8u` / `ep-odd-truth-bg1b79qd`, local PG16 test `127.0.0.1:55433`, and preserved local source `127.0.0.1:55432`.

## 4. Starting revision and baseline (Gate 2)

Read-only baseline: Alembic `0008_cp53_quota_admission`; reservation function absent; 0009 policies absent; CP5.3 quota tables (6) and definer functions (`reserve_ai_request_quota` owner `proteus_cp5_quota_fn_owner`; `cleanup_ai_idempotency_records` owner `proteus_cp5_idempotency_fn_owner`) present with pinned `search_path`; expected roles and memberships present; RLS+FORCE on `ai_idempotency_records`, `ai_usage_events`, `organization_ai_quotas`; `public` owner `pg_database_owner`, ACL baseline recorded; fn-owner `CREATE=false`; no unexplained drift.

## 5. Fresh backup evidence (Gate 3)

| Item | Value |
|---|---|
| Timestamp (UTC) | `20261124T143554Z` |
| Mechanism | PostgreSQL 18 `pg_dump --format=custom --no-owner --no-acl`, TLS `verify-full` with supplied CA bundle |
| Source | authoritative branch/endpoint/database as verified in §3 |
| Artifact | `cp54_authoritative_pre_0009_20261124T143554Z.dump` (outside repo, restricted location) |
| Size / SHA-256 | 248,091 bytes / `1CCA5F7AA029CC3DE0458775BD2673FDAD12BB5D4966A8B04309F0DC0FB78B1D` |
| Integrity | `pg_restore --list` exit 0, 271 TOC entries |
| Companion | sanitized catalog snapshot `cp54_authoritative_pre_0009_20261124T143554Z_catalog.json` (roles, memberships, ACL, function definitions, policies, grants, RLS) |
| Limitations | Logical dump excludes cluster-level role definitions and ACLs by design; captured separately in the catalog snapshot. RTO/RPO not measured. Two 0-byte artifacts from failed connection attempts were preserved and are explicitly **not** recovery artifacts. Existing local-source dumps were not used. |

## 6. Isolated restoration rehearsal (Gate 4)

- Recovery target created via Neon control plane: branch `br-divine-glitter-bgd21gk0` (`cp54-restore-rehearsal-20261124`), `default=false`, parent authoritative, endpoint `ep-rough-lab-bg1ro33i`, database `neondb_restore`. Distinct from authoritative and from the CP5.4 rehearsal branch.
- Restore: PG18 `pg_restore --no-owner --no-acl --exit-on-error` exit 0.
- Verified after restore: Alembic `0008_cp53_quota_admission`; 24 public tables; 62 policies; 16 RLS tables; `users=1`, `organizations=1`, `organization_ai_quotas=1`; reservation function absent; quota definer present.
- Grants replayed from authoritative as `proteus_owner` (70 table-level, 660 column-level grants) and schema USAGE restored; a tenant-scoped `proteus_app` query then returned `orgs=1, quotas=1` — required application queries work.
- No authoritative writes occurred during restoration; authoritative revision remained `0008` (re-verified in Gate 7).

## 7. Writer isolation (Gate 5)

Three successive `pg_stat_activity` samples showed only the verifier's own read-only session; a local process scan found no application/background process referencing the authoritative endpoint; running Docker containers were the local PG16 test and preserved local source only. A documented maintenance window was observed; no application restart was needed because no writer processes were found. Limitation: no visibility into external deployments; isolation is evidenced by database session state and local process inventory, not by an external deployment inventory.

## 8. Privilege baseline and temporary grant (Gate 6)

- Baseline artifact: `cp54_authoritative_priv_baseline_20261124T145021Z.json`.
- Prior state: `has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE') = false`; fn-owner `NOLOGIN/NOBYPASSRLS/non-superuser/non-CREATEROLE`; `proteus_app` USAGE-only on `public` (no CREATE).
- Cleanup command defined **before** granting: `REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner`.
- As `neondb_owner`, applied the single minimum grant; verified effective `CREATE=true`; no SUPERUSER/BYPASSRLS/CREATEROLE/PUBLIC grants.

## 9. Migration execution (Gate 7)

- Pre-execution repeat: identity gates, revision `0008`, migration hash, no writers, effective temporary `CREATE=true`.
- Migration identity `proteus_owner`, DSN obtained from a branch/role-scoped Neon control-plane URI (never printed); `migrations/env.py` uses one `NullPool` connection via `run_sync`, so `SET LOCAL ROLE` and `RESET ROLE` ran on the same physical connection.
- Window: start `2026-11-24T14:51:08Z`, end `2026-11-24T14:51:13Z`; `python -m alembic upgrade head` exited 0; log shows only `0008 → 0009`.
- No migration edits, no retries, no manual DDL during deployment.

## 10. Mandatory privilege cleanup (Gate 8)

Executed in a `finally` path so it would run on success or failure:

- `REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner` as `neondb_owner`.
- Verified `has_schema_privilege(...,'CREATE') = false`.
- Verified `public` schema ACL string is **identical** to the captured baseline (no unintended grants).
- Verified reservation function count = 1 and Alembic revision = `0009_cp54_idempotency`.

## 11. Final Alembic revision and function ownership (Gate 9)

- `0009_cp54_idempotency`, single head.
- `public.reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)` exists; owner `proteus_cp5_idempotency_fn_owner`; `SECURITY DEFINER=true`; `proconfig={search_path=pg_catalog, public}`.
- Function definition MD5 `df838905b154ce639637f833d3c04eca` matches the successfully rehearsed branch exactly.

## 12–15. PG18 security verification (Gate 9)

- `PUBLIC EXECUTE=false`; `proteus_app EXECUTE=true`; `proteus_maint=false`; quota-fn-owner `EXECUTE=false`.
- Owner role `NOLOGIN`, `NOBYPASSRLS`, not superuser, not CREATEROLE; runtime `proteus_app` NOBYPASSRLS and not an object owner.
- RLS + FORCE RLS enabled on `ai_idempotency_records` and `ai_usage_events`; `organization_ai_quotas` unchanged; `cp5_idemp_reserve_insert` and `cp5_idemp_reserve_event_update` present.
- Temporary CREATE removed; no PUBLIC table grants; schema ACL equals baseline.
- CP5.3 definer functions and their MD5s unchanged.
- Grant comparison to rehearsal: authoritative grants are a **strict subset** of rehearsal grants (rehearsal carries legacy extra `proteus_app` grants on `ai_model_prices` and similar from earlier Phase 3C/3D work: 26 table / 117 column entries). There are **zero authoritative-only grants** — no privilege expansion attributable to this deployment.

## 16. Application smoke (Gate 10)

Against the authoritative database with `proteus_app`, TLS `verify-full`, mocked `core.ai_analyst._generate_once` (no real provider calls), using a newly created, isolated synthetic tenant (retained; no unrelated records modified):

| Check | Result |
|---|---|
| Runtime connectivity / login | PASS (200) |
| Valid Idempotency-Key first request | PASS (200) |
| Duplicate active key | PASS (409) |
| No provider call on conflict | PASS |
| Invalid key | PASS (400) |
| Quota denial | PASS (429, CP5.3 headers preserved) |
| No provider call after denied admission | PASS |
| **Total** | **7/7 passed** |

Cross-tenant assertion requiring a second shared organization was not executed on authoritative (no suitable org exists); it is covered by the role-correct rehearsal harness (cross-org same-key isolation PASS).

## 17. Independent post-deployment acceptance (Gate 11)

A separate verifier session performed 18 independent read-only live-state checks on the authoritative branch (identity, Alembic `0009`, function existence/owner/SECURITY DEFINER/search_path, PUBLIC/app/maint EXECUTE, fn-owner attributes, RLS+FORCE, both new policies, temp CREATE removal, schema ACL and role-membership equality with baseline, runtime privileges, both CP5.3 definer definitions unchanged) — **18/18 PASS, no FAIL**. Independent `Get-FileHash` checks of the migration (`BB144F90…DE32`) and backup (`1CCA5F7A…8B1D`) also passed. No unexplained privilege expansion was found.

Initial verdict: `ACCEPT WITH CONDITIONS` (audited grant/revoke record and role-correct harness results). Those records were supplied from `cp54_gate6_out.txt`, `cp54_gate78_out.txt`, `cp54_gate10_out.txt`, and `neon_harness_out9.txt`; the verifier re-read them and issued final verdict: **`ACCEPT — all conditions satisfied`**. N4–N6 was explicitly restated as an accepted, unresolved-on-Neon limitation.

## 18. Failure / recovery events

No migration failure, no privilege-cleanup failure, no downgrade, no restore onto authoritative, and no destructive recovery occurred. The only non-success events were backup connection attempts that produced two 0-byte artifacts (superseded by the verified fresh dump) and a rehearsal-only grant-set difference investigation that concluded with no authoritative privilege expansion.

## 19. Remaining limitations

1. Admin-side temporary CREATE grant/revoke — **executed, logged, and independently verified** for this deployment (end state CREATE=false, schema ACL equals baseline). It remains a mandatory runbook prerequisite for future deployments; it is not silently resolved globally.
2. Role-correct Neon test harness — **used for authoritative Gate 10 smoke (7/7) and evidenced to the independent verifier**. The repository's unchanged pytest file still assumes a superuser DSN with EXECUTE on Neon and is not directly usable there; this is a tooling follow-up, not an open condition for this deployment.
3. N4–N6 Neon coverage gap — **accepted limitation, explicitly not resolved**; representative N classes verified on Neon, full N1–N6 covered by the 31 passing PG16 tests and the independent acceptance review.
4. RTO/RPO not measured; external-deployment writer inventory unavailable (see §7).
5. Accepted CP5.4/CP5.3 limitations L-001–L-006, F-001/F-002/C-003/C-004, C-001..C-007 remain as previously recorded.

## 20. Final operational state

Authoritative development branch at `0009_cp54_idempotency`; reserved function present with approved ownership/security; temporary privileges removed; synthetic smoke tenant retained; no application services were paused (none found), so normal writes remain available. Final read-only check: authoritative at `0009` and rehearsal branch still at `0009` from the prior rehearsal; the only non-idle session observed was the verifier's own read-only connection. Independent acceptance: **`ACCEPT — all conditions satisfied`**. CP5.5 not started; production deployment not performed; rehearsal and recovery branches retained (not deleted); no git commit/push.

## 21. Exact files changed in this task

- Created: `docs/validation/CP5_4_NEON_0009_AUTHORITATIVE_DEV_DEPLOYMENT_REPORT.md` (this file).
- No repository migration, application, test, or configuration file modified during this deployment task. Pre-existing dirty/untracked files preserved.
- Evidence artifacts (outside repo): fresh dump + catalog snapshot + privilege baseline under `C:\Users\hm\AppData\Local\Temp\opencode\neon-authoritative-backup\`; isolated recovery branch `br-divine-glitter-bgd21gk0`.

## 22. Required next owner decision

1. Accept the authoritative development deployment and record final CP5.4 deployment closure.
2. Decide whether to update the repository test harness for Neon role semantics (accepted limitation 2) in a later authorized task.
3. Authorize any subsequent CP5.5 work separately; production deployment requires separate explicit authorization.

---

**Confirmation:** No secrets or full DSNs printed in this report; historical rehearsal/RCA reports preserved unchanged; no authoritative writes beyond the authorized backup, isolated restore target, temporary grant/revoke, migration, and synthetic smoke tenant.
