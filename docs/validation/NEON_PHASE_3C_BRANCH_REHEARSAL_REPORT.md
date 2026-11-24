# NEON Phase 3C — Isolated Neon Branch Migration & Security Rehearsal Report

**Date:** 2026-11-23  
**Classification:** **D — INCONCLUSIVE (DISPOSABLE BRANCH ISOLATION NOT ESTABLISHED)**  
**Mode:** Preflight/read-only only. **No Neon writes performed.** Stopped before any remote write because disposable branch isolation could not be proven.

## 1. Verified project and branch identity

- **Git:** branch `main`, HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`; pre-existing dirty/untracked worktree preserved.
- **Local source DB (unchanged):** `proteus-cp1-postgres`, `127.0.0.1:55432`, DB `proteus_cp1_test`, PostgreSQL 16.16, Alembic `0005_persistent_intelligence`.
- **Current Neon connection (from masked .env metadata / Phase 3B read-only):** direct endpoint (not pooler), db `neondb`, role `neondb_owner`, PostgreSQL 18.7, public schema empty, `alembic_version` absent. Project name `proteus-development` not SQL-confirmable.
- **Disposable rehearsal branch:** **NOT VERIFIED**. No NEON_API_KEY/NEON_PROJECT_ID/NEON_BRANCH_ID configured; `neonctl`/`neon` CLI not available. Current `NEON_DATABASE_URL` appears to target the primary/dev Neon endpoint, not a confirmed disposable rehearsal branch.

**Isolation gate:** FAILED TO PROVE. Per Phase 3C authorization, a different DB name on same primary branch is insufficient if role changes affect shared role state. No remote writes attempted.

## 2. TLS evidence

Not re-tested in this phase. Phase 3B observed `pg_stat_ssl.ssl=false` for backend while connecting through asyncpg SSL context; result ambiguous (possible proxy termination). Secure transport must be independently established before any data import. No TLS-negative test executed.

## 3. Role bootstrap results

Not executed (blocked by isolation gate).

## 4. Alembic migration results

Not executed (blocked by isolation gate).

## 5. Synthetic import results

Not executed (blocked by isolation gate).

## 6. Quota initialization results

Not executed (blocked by isolation gate).

## 7. Security test results

Not executed (blocked by isolation gate).

## 8. Application smoke tests

Not executed (blocked by isolation gate).

## 9. PostgreSQL 18 compatibility findings

Phase 3B identified target PG 18.7 vs local PG16.16 baseline — major-version delta remains a compatibility risk requiring disposable PG18/Neon rehearsal. Unverified.

## 10. Blocking defects

- **B-001 (BLOCKING):** Disposable Neon branch isolation cannot be established. No Neon API/CLI credentials or tooling; current connection targets primary/dev endpoint.
- **B-002 (CARRIED):** TLS/pg_stat_ssl ambiguity unresolved.
- **B-003 (CARRIED):** Post-import quota init privileged path unverified on Neon.
- **B-004 (CARRIED):** PG18 migration/import compatibility unverified by write rehearsal.

## 11. Exact files changed

- Created: `docs/validation/NEON_PHASE_3C_BRANCH_REHEARSAL_REPORT.md`
- Modified: none. Pre-existing dirty/untracked worktree preserved.

## 12. Remaining migration risks

- Neon role/branch isolation semantics for role creation/membership.
- PG18 behavior for 0001–0008, SECURITY DEFINER, FORCE RLS, trigger/ownership transfer.
- Data import without `--disable-triggers` / `session_replication_role`.
- Quota init under FORCE RLS with admin-only path.
- TLS verification evidence.

## 13. Next authorization required

1. Owner creates a disposable Neon branch (suggested: `proteus-migration-rehearsal`) in `proteus-development`, confirms it is isolated and starts from intended empty dev state.
2. Owner provides a **direct** `NEON_DATABASE_URL` for that disposable branch only (secure env, no chat paste), and confirms branch identity/isolation.
3. Optionally provide NEON_API_KEY/NEON_PROJECT_ID or neonctl for authoritative branch verification (read-only metadata checks only).
4. After isolation is proven, authorize Phase 3C limited-write rehearsal on the disposable branch only.

## Manual branch creation instructions (Neon Console)

1. Neon Console -> Project `proteus-development` -> Branches -> **Create branch**.
2. Name: `proteus-migration-rehearsal` (or equivalent clearly disposable name).
3. Parent: intended empty development branch/state (confirm with owner; do not branch from production).
4. After creation, open branch -> **Connect** -> select **Direct connection**, disable pooling, copy connection string.
5. Set locally (do not paste in chat):
   ```powershell
   $env:NEON_DATABASE_URL = "postgresql://<USER>:<PASSWORD>@<DIRECT-BRANCH-HOST>/<DB>?sslmode=verify-full"
   ```
6. Confirm branch is disposable and can be deleted after rehearsal. Do not point to primary branch.

## Confirmation

Primary Neon development branch/DB and original local PostgreSQL database (`proteus_cp1_test`, 55432) remain unchanged. No Neon writes were performed.