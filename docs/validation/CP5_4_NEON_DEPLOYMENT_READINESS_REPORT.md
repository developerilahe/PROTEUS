# CP5.4 — Neon Deployment Readiness Report

**Date:** 2026-11-24  
**Checkpoint:** CP5.4 — Idempotency and Concurrency Handling  
**Decision:** **B — CP5.4 NEON DEPLOYMENT READY FOR OWNER-AUTHORIZED DEV MIGRATION — CONDITIONS APPLIED**  
**Mode:** Readiness assessment only. No migration applied, no DB write, no deployment performed, no app change, no rehearsal performed.

## 1. Purpose and scope

This report assesses, against verified evidence, what a deployment of the CP5.4 forward migration (`0009_cp54_idempotency`) to the authoritative Neon development database would require, and whether the deployment is ready.

The CP5.4 formal closure decision is recorded in `docs/validation/CP5_4_FORMAL_CLOSURE_REPORT.md` (**B — CP5.4 ACCEPTED WITH DOCUMENTED LIMITATIONS**; owner-accepted L-001–L-006). The independent acceptance review's deployment-readiness section is recorded in `docs/validation/CP5_4_INDEPENDENT_ACCEPTANCE_REVIEW.md` (§13).

**No Neon migration deployment was performed during this task.** No Neon writes of any kind were executed. No CP5.5+ work started.

## 2. Verified repository baseline

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `bc245cd` |
| Working tree | Dirty; pre-existing changes preserved; no commit/push/reset/stash/amend |
| Alembic head (repo) | `0009_cp54_idempotency` (new forward migration; down_revision `0008_cp53_quota_admission`) |
| Prior head (Neon baseline) | `0008_cp53_quota_admission` (authoritative dev DB — untouched) |
| Migration chain | `0006_ai_usage_quotas_rate_limits` → `0007_cp52_ledger_rls_isolation` → `0008_cp53_quota_admission` → `0009_cp54_idempotency` |

- Migrations `0006`, `0007`, `0008` were NOT modified by CP5.4; `0009` is additive.
- Authoritative Neon dev DB: project `wandering-sun-72716466` (`proteus-development`), branch `br-icy-meadow-bg6zkn75` (branch name `production`, development environment scope only), endpoint `ep-floral-wildflower-bgjt7zkh`, db `neondb`, PostgreSQL 18.7, Alembic `0008_cp53_quota_admission`, runtime role `proteus_app`, TLS `verify-full`. **No writes applied during CP5.4.**

## 3. Expected migration path

- Current authoritative Neon state: Alembic `0008_cp53_quota_admission`.
- Expected deployment action: `alembic upgrade head` → applies exactly revision `0009_cp54_idempotency` (single-step upgrade from current head).
- Migration mechanics already proven on Neon during Gates 3/4 (bootstrap, fn ownership transfers via `proteus_owner` + fn-owner role membership, SECURITY DEFINER fn patterns); `0009` follows the identical pattern for the new reservation function.

## 4. Migration content assessment (0008 → 0009)

`migrations/versions/0009_cp54_idempotency.py` adds:

1. `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner` (temporary ownership-transfer window; revoked after).
2. `CREATE FUNCTION public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval) RETURNS TABLE(...)` — `LANGUAGE plpgsql`, `SECURITY DEFINER`, `SET search_path = pg_catalog, public`; tenant context validation (org/user must equal current GUCs); input validation (NULL, hash format, TTL); idempotency row `FOR UPDATE`; first-insert `INSERT ... ON CONFLICT DO NOTHING RETURNING`; lost-race re-read + classification; strict expiry (`expires_at >= clock_timestamp()` → `conflict_active`); linked event `FOR UPDATE`; missing event → `preserve_missing_event`; independent T1–T6 eligibility; expired-eligible atomic reuse update with exact-row identity + strict expiry recheck; lost reuse race → fail-closed `40001`.
3. Function owner transfer (`ALTER FUNCTION ... OWNER TO proteus_cp5_idempotency_fn_owner`), `REVOKE CREATE ON SCHEMA public FROM owner`, `REVOKE ALL ON FUNCTION ... FROM PUBLIC`, `GRANT EXECUTE ON FUNCTION ... TO proteus_app`.
4. Fn-owner column grants: INSERT on `ai_idempotency_records` columns; UPDATE on `ai_idempotency_records` columns (request_id, previous_request_id, created_at, expires_at) and UPDATE on `ai_usage_events` columns (required for `FOR UPDATE` under RLS — verified necessary).
5. New policies: `cp5_idemp_reserve_insert` (INSERT, fn owner, org-scoped WITH CHECK) on `ai_idempotency_records`; `cp5_idemp_reserve_event_update` (UPDATE, fn owner, org-scoped) on `ai_usage_events`.
6. Downgrade: drops new policies/grants/function; restores `0006` baseline fn-owner grants.

Verified on disposable PostgreSQL 16: upgrade 0008→0009 PASS, downgrade 0009→0008 PASS, re-upgrade PASS; fn-owner baseline grants restored after downgrade; no CP5.1–CP5.3 objects removed.

## 5. PG16 vs Neon PG18 (18.7) compatibility assessment

| Compatibility aspect | Assessment |
|---|---|
| PL/pgSQL runtime, `interval` arithmetic, `timestamptz`, `ON CONFLICT`, `FOR UPDATE`, `SKIP LOCKED`, RLS, SECURITY DEFINER | Standard features; **no PG16-specific behavior identified** in `0009` |
| Risk level for 0009 on PG18 | **LOW** — but not yet executed on live PG18 |

- The only prior live-database migration executions (Gates 3/4) already ran fn/SECURITY DEFINER patterns and RLS on Neon PG18; `0009` is additive and mirrors those patterns.
- **Unverified:** execution of `0009` against live Neon PG18 (disposable PG16 evidence only).

## 6. Required schema / function / grant changes for deployment (satisfied by 0009)

- Function `public.reserve_ai_idempotency_key(...)` created, `SECURITY DEFINER`, pinned `search_path = pg_catalog, public`, NOLOGIN/NOBYPASSRLS owner `proteus_cp5_idempotency_fn_owner`, not superuser.
- `REVOKE ALL ON FUNCTION ... FROM PUBLIC`; `GRANT EXECUTE ... TO proteus_app`.
- RLS ENABLED + FORCE on `ai_idempotency_records` and `ai_usage_events` (from 0006; 0009 adds fn-owner policies that operate under the same forced RLS via NOBYPASSRLS owner).
- Fn-owner INSERT/UPDATE policies tenant-scoped via `current_organization_id()` GUCs; fn validates tenant context before any operation.
- Runtime role (`proteus_app`) permissions: EXECUTE on reservation fn only (added by 0009); no blanket DML re-grant required for this migration (0006 least-privilege revocations already in force; `0009` grants only to fn-owner, not to `proteus_app`, except EXECUTE).

## 7. RLS / FORCE RLS implications for deployment

- New fn-owner INSERT policy (`cp5_idemp_reserve_insert`) WITH CHECK org-scoped; new fn-owner UPDATE policy (`cp5_idemp_reserve_event_update`) FOR UPDATE, org-scoped — required for `FOR UPDATE` under FORCE RLS (verified necessary during security review; revoking the column-level UPDATE grants caused permission-denied).
- Fn owner is NOLOGIN NOBYPASSRLS, so RLS applies; tenant context cannot be forged because fn rejects context mismatch (`invalid_context`).
- Downgrade removes the new policies/grants and restores `0006` baseline — verified on disposable PG16.

## 8. Backup / recovery prerequisites

- Before any deployment of `0009`: fresh pre-migration backup of the authoritative Neon dev DB (currently at `0008_cp53_quota_admission`), SHA-256 recorded, stored outside repo with restricted access (runbook §7; existing Gate 4A/Gate 4B dump artifacts preserved at `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4a\` and `...\neon-gate4b\`).
- C-006 (sensitive backups in temporary storage) remains OPEN — backup retention addressed separately.
- C-007 (local PostgreSQL retirement) remains OPEN — local source preserved.

## 9. Migration execution isolation

- Run as `proteus_owner` via migration DB URL (`PROTEUS_MIGRATION_DATABASE_URL`), not as `proteus_app`, not admin credentials in app runtime (runbook §5, §4A).
- Source write-freeze window before migration execution (runbook §6) is recommended for the dev environment.
- Temporary `CREATE ON SCHEMA public` to fn-owner during ownership transfer is included in `0009` and revoked immediately (runbook §4 step 5).
- No `--disable-triggers` / `session_replication_role=replica` usage planned/authorized for this migration.

## 10. Post-migration verification queries (read-only, for use after authorized deployment)

```sql
SELECT version_num FROM alembic_version;
SELECT p.proname, p.prosecdef, p.proconfig
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.proname = 'reserve_ai_idempotency_key';
SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcanlogin
FROM pg_roles r
WHERE r.rolname IN ('proteus_owner','proteus_app','proteus_maint','proteus_operator','proteus_cp5_idempotency_fn_owner');
SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname IN ('ai_idempotency_records','ai_usage_events');
SELECT polname, polcmd FROM pg_policies
WHERE schemaname = 'public' AND tablename IN ('ai_idempotency_records','ai_usage_events');
```

Expected post-upgrade state: version `0009_cp54_idempotency`; fn `SECURITY DEFINER` with `proconfig = {search_path=pg_catalog, public}`; `proteus_app` has function EXECUTE (no PUBLIC EXECUTE); fn-owner NOLOGIN/NOBYPASSRLS; RLS + FORCE RLS on both tables; `cp5_idemp_reserve_insert` POLICY for fn owner and `cp5_idemp_reserve_event_update` POLICY for fn owner present.

## 11. Application compatibility / coordinated rollout

- Application code implementing the reservation contract (`persistence/ai_usage.py`, `persistence/ai_deps.py`, `app.py` handlers) is already in place and covered by CP5.4 tests (31 passed) on disposable PG16.
- Coordinated rollout for dev: apply `0009` (migration owner) → restart app against Neon runtime (env already configured at Neon per Gate 4B) → smoke.
- No app-side schema/model change required for `0009`.

## 12. Rollback / forward-recovery options

| State | Option | Evidence |
|---|---|---|
| Pre-deployment | Abort; no action; local source remains preserved | — |
| Post-deployment (migration applied) | `alembic downgrade 0008_cp53_quota_admission` → drops fn/policies/grants, restores `0006` baseline fn-owner grants; stop app first (app now references the fn) | downgrade PASS on disposable PG16 |
| Forward recovery | `alembic upgrade head` re-applies `0009` (re-upgrade PASS on disposable PG16) | — |

## 13. Deployment failure handling

- Alembic DDL is transactional in PostgreSQL; `0009` downgrade path verified on disposable PG16 (upgrade/downgrade/re-upgrade).
- If migration execution fails: stop; preserve evidence; use downgrade where partial-state consistency allows; do not hand-edit grants as workaround (runbook §4A rollback guidance: revoke specific privileges / re-apply as `proteus_owner`; never grant broad PUBLIC/admin privileges).

## 14. Independent post-deployment acceptance checks (for use after authorized deployment)

1. Alembic `current` → `0009_cp54_idempotency`; single head.
2. Read-only SQL verification queries (§10) on Neon.
3. Runtime check via `proteus_app` context (no tenant GUC → zero rows; with tenant GUC → correct scoping) — mirroring independent security review.
4. App smoke on Neon: startup, `SELECT 1`, auth/org-scoped reads, AI quota config present; no live provider calls in automated smoke.
5. Re-run CP5.4 G8/G9/G10 suites against disposable PG16 (completed during closure; post-deployment re-execution against Neon dev not required and not performed here).

## 15. Disposable Neon branch rehearsal — required before authorized authoritative deployment?

- **Assessment: YES — a disposable Neon branch rehearsal of the `0008 → 0009` migration is required (recommended/expected) before any authoritative development-database migration deployment.**
- Basis: CP5.4 migration and behavior verified only on disposable **local** PG16; live Neon PG18 execution of `0009` not yet performed; prior phases used disposable Neon branch rehearsals (Phase 3C branch rehearsal) for migration-chain validation.
- This task performed **no rehearsal** (no Neon branch creation/use, no migration execution). Rehearsal must be conducted under a separate, explicit owner authorization and before any deployment to the authoritative development DB.

## 16. Authorization boundary

- CP5.4 formal closure and this readiness assessment were documentation/readiness only.
- **Separate explicit owner authorization is required before any Neon migration deployment (`0008 → 0009`).**
- No production deployment occurred; no Neon writes; no rehearsal; no deployment performed in this task.

## 17. Residual risks / unverified items

- L-001–L-006 remain accepted limitations (see formal closure report / follow-up register).
- PG18 live execution of `0009` and post-deployment runtime behavior — unverified until an authorized deployment + post-deployment checks.
- C-001..C-007 Neon migration limitations remain OPEN.
- F-001/F-002/C-003/C-004 remain OPEN-accepted per CP5.3 closure.

## 18. Final readiness decision

- **B — CP5.4 NEON DEPLOYMENT READY FOR OWNER-AUTHORIZED DEV MIGRATION (CONDITIONAL / CONDITIONS APPLIED).**
- Conditions precedent: fresh backup, authorized migration operator, rollback owner, post-deployment read-only verification, post-deployment acceptance checks.
- **Not yet authorized. No deployment performed. No rehearsal performed. No Neon writes performed.**

**Next owner action:** explicit authorization to proceed with (a) optional disposable Neon branch rehearsal of `0008 → 0009`, then (b) owner-authorized migration deployment to the authoritative Neon development DB, followed by post-migration verification (§10), app smoke, and independent post-deployment checks (§14).

---

## Final disposition

- CP5.4 formal closure: **FORMALLY CLOSED WITH ACCEPTED LIMITATIONS** (owner-accepted L-001–L-006).
- CP5.4 → Neon migration (`0009`) readiness: **B — READY FOR OWNER-AUTHORIZED DEPLOYMENT — CONDITIONS SATISFIED BY MIGRATION CONTENT**.
- Neon migration deployment: **NOT AUTHORIZED / NOT PERFORMED IN THIS TASK**.
- CP5.5+: **NOT STARTED**. CP5 overall: **INCOMPLETE**. Production readiness: **NOT DECLARED**.
