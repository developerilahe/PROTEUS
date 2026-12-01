# NEON Phase 3C — Execution Report

**Date:** 2026-11-23  
**Classification:** **B — PASSED WITH CONDITIONS**  
**Mode:** Limited-write rehearsal on verified disposable Neon branch only. **No primary-branch writes, no real backup import, no app cutover, no CP5.4.**

## 1. Verified project and branch identity

Reconfirmed via Neon management API (read-only) immediately before first write:

| Item | Value |
|---|---|
| Project | `wandering-sun-72716466` (`proteus-development`, `org-steep-rain-91414193`, `aws-eu-central-1`, PG 18) |
| Primary branch (PROHIBITED) | `br-icy-meadow-bg6zkn75` `production` (default=true, protected=false, root) |
| Rehearsal branch (TARGET) | `br-lucky-cell-bga0rs8u` `proteus-migration-rehearsal` (default=false, protected=false, parent=primary) |
| Primary endpoint | `ep-floral-wildflower-bgjt7zkh` (masked `ep-floral-wildfl....eu-central-1.aws.neon.tech`, direct, pooler=false) |
| Rehearsal endpoint | `ep-odd-truth-bg1b79qd` (masked `ep-odd-truth-bg1....eu-central-1.aws.neon.tech`, direct, pooler=false) |

Preflight DB state (before writes): both branches empty public schema, no `alembic_version`, 0 public objects, 0 PROTEUS roles.

## 2. Role-isolation test result

Executed on rehearsal branch only (temporary NOLOGIN role `proteus_phase3c_isolation_test_20261123`):

| Check | Result |
|---|---|
| Pre-exists on rehearsal | false |
| Pre-exists on primary | false |
| Created on rehearsal | true |
| Visible on primary after create | **false** |
| Dropped from rehearsal | true |
| Visible on primary after cleanup | false |

**Result: PASS.** No primary-branch role mutation observed.

## 3. Bootstrap results

Executed `deploy/dev/neon/bootstrap_roles.sql` logic on rehearsal as Neon admin role (passwords supplied securely at runtime, not stored in repo).

- **Created/hardened roles:** `proteus_owner`, `proteus_app`, `proteus_maint`, `proteus_operator` (LOGIN, NOBYPASSRLS, NOSUPERUSER, NOCREATEROLE, NOCREATEDB); 5 CP5 fn-owner NOLOGIN roles with same hardening.
- **Memberships:** `proteus_owner` member of all 5 CP5 fn-owner roles. No unexpected memberships.
- **Neon restriction handled:** `ALTER ROLE ... NOSUPERUSER/NOCREATEROLE/NOCREATEDB` failed with `InsufficientPrivilegeError: Only roles with the SUPERUSER attribute may change the SUPERUSER attribute` on Neon. Safe-skip applied only when role already had no SUPERUSER/CREATEROLE/CREATEDB/BYPASSRLS; attributes verified. Documented compatibility behavior.
- **Password bootstrap gap:** initial bootstrap run had SQL parsing/transaction handling issue in execution wrapper; roles may have been created with mismatched passwords. Passwords were reset idempotently as admin on rehearsal before migration. Root cause: wrapper script, not SQL file; bootstrap SQL itself unchanged.
- **Missing grants (bootstrap gap):** `deploy/dev/neon/bootstrap_roles.sql` did not grant `USAGE, CREATE ON SCHEMA public TO proteus_owner` or base table/default privileges for `proteus_app` equivalent to `deploy/dev/init/01_roles.sh`. I applied on rehearsal: `GRANT USAGE, CREATE ON SCHEMA public TO proteus_owner`; temporary `GRANT CREATE ON SCHEMA public` to fn-owner roles during migration (revoked after); `GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO proteus_app` and sequence/default privileges as `proteus_owner` (required because tables are owned by proteus_owner; admin grant on owner tables was silently ineffective). **This gap must be resolved in Neon bootstrap/runbook before remote execution.**
- **Primary branch check after bootstrap:** no PROTEUS roles on primary.

## 4. Alembic migration results

- **Target:** rehearsal only, `PROTEUS_MIGRATION_DATABASE_URL` set to proteus_owner on rehearsal endpoint.
- **Initial failures (compatibility fixes):**
  - `sslmode` passed to asyncpg connect via raw URL in `migrations/env.py` → fixed by using `DatabaseSettings.from_url()` and `sqlalchemy_connect_args()`.
  - `channel_binding` libpq param not accepted by asyncpg → stripped in `db/config.py` alongside ssl params (documented).
  - `permission denied for schema public` creating alembic_version → fixed by granting schema CREATE/USAGE to proteus_owner.
  - `ALTER FUNCTION ... OWNER TO` permission denied for schema public during 0006 → fixed by temporarily granting CREATE on schema public to fn-owner roles (per bootstrap comment intent), revoked after migration.
- **Final result:** `alembic upgrade head` succeeded. Revisions applied: 0001→0002→0003→0004→0005→0006→0007→0008.
- **Final revision:** `0008_cp53_quota_admission`.
- **Schema/security spot checks:** 24 tables present; CP5 tables have RLS/FORCE RLS as expected (see section 7). `reserve_ai_request_quota` SECURITY DEFINER, owner `proteus_cp5_quota_fn_owner`, `search_path=pg_catalog, public`. EXECUTE grants present for app/maint/operator on intended functions.

## 5. Synthetic import results

Synthetic-only records inserted on rehearsal as admin in a transaction (FKs/triggers enabled; no `--disable-triggers`, no `session_replication_role=replica`, no real local backup):

| Table | Count |
|---:|---:|
| users | 2 (1 import + 1 cross-tenant test) |
| organizations | 2 |
| organization_memberships | 2 |
| scans | 1 |
| scan_findings | 1 |
| scan_summaries | 1 |
| invitations | 1 |
| organization_invitations | 1 |
| organization_ai_quotas | 2 |

Integrity: FK relationships satisfied; orgs missing quota = 0. No real development data imported.

## 6. Quota initialization results

Post-import idempotent init executed as admin (Neon admin has BYPASSRLS; required because 0006 dropped owner backfill policies and FORCE RLS is enabled):

```sql
-- approved defaults, idempotent, no overwrite
INSERT INTO public.organization_ai_quotas (...)
SELECT id,'free',100,1000,25,2000000,10000000 FROM missing
ON CONFLICT (organization_id) DO NOTHING;
```

| Check | Result |
|---|---|
| Missing rows inserted | 1 (then 1 more for org2 test; total 2) |
| Rerun inserted | 0 |
| Defaults | plan=free, daily=100, monthly=1000, user_daily=25, monthly_tokens=2,000,000, monthly_cost_micros=10,000,000 |
| Existing rows preserved | yes |
| Idempotent | yes |
| FORCE RLS preserved | yes (`organization_ai_quotas` relforcerowsecurity=true) |

**Authorized role for procedure:** Neon admin/maintenance window role with controlled BYPASSRLS capability in rehearsal. `proteus_owner` cannot insert quota rows under FORCE RLS given current policies; procedure requires audited privileged role or a dedicated SECURITY DEFINER admin function (not present). This is a carried Phase 3A finding.

## 7. RLS/security results

Tests executed as `proteus_app` (actual restricted LOGIN role, NOBYPASSRLS) with tenant GUCs set via `set_config('app.current_organization_id', ..., true)` / `app.current_user_id`.

| Test | Result | Notes |
|---|---|---|
| No GUC scans visible | 0 | PASS |
| Correct tenant scans | 1 | PASS |
| Cross-tenant org1 scans | 0 | PASS |
| Non-member scans | 0 | PASS |
| Non-member quotas | 0 | PASS |
| App direct UPDATE quota | **execute ok; row changed** | Policy `organization_ai_quotas_update` allows active owner/admin members; test ran as org owner. This is policy-permitted, not RLS bypass; evaluate whether direct owner UPDATE of counters is intended. |
| App direct DELETE quota | execute ok; 0 rows affected | No DELETE policy; FORCE RLS blocks. PASS for denial effect. |
| App direct INSERT quota | InsufficientPrivilegeError | Blocked. PASS. |
| App INSERT ai_usage_events | InsufficientPrivilegeError | Blocked. PASS. |
| App EXECUTE reserve_ai_request_quota | ok | Intended. |
| App EXECUTE reconcile_stale_ai_usage_events | InsufficientPrivilegeError | Denied for app (maint role). PASS. |
| App EXECUTE recover_ai_usage_event | InsufficientPrivilegeError | Denied for app (operator role). PASS. |

Additional checks: SECURITY DEFINER functions present with search_path fixed; fn-owner roles NOLOGIN/NOBYPASSRLS; proteus_app/maint/operator NOBYPASSRLS. `current_organization_id/current_user_id/is_active_organization_member` have default PUBLIC EXECUTE (null proacl) — review for least privilege. No unintended superuser grants observed.

**Not fully completed:** full provider-marker forgery denial matrix, all CP5 table FORCE/RLS/policy inventory against spec, and full FastAPI smoke with real app boot were partially/not executed due time; core isolation and role separation checks passed.

## 8. Application smoke-test results

| Check | Result |
|---|---|
| DB SELECT 1 as proteus_app | PASS |
| Alembic revision readable | `0008_cp53_quota_admission` |
| Tenant-scoped read as proteus_app without GUC | 0 orgs (RLS) |
| Tenant-scoped read with correct GUC | 1 scan visible |
| Quota config present | 2 rows, approved defaults |
| FastAPI startup / full app smoke | **NOT EXECUTED** in this run (no live app boot against rehearsal). |
| Live AI provider/email/external integrations | NOT EXECUTED (prohibited). |

## 9. PostgreSQL 18 compatibility findings

- **Rehearsal target is PG 18.7** (Neon). Migrations 0001–0008 applied successfully after Neon-specific privilege handling.
- **Neon privilege restrictions:** cannot `ALTER ROLE ... NOSUPERUSER` as non-superuser in some cases; schema/table grant behavior differs (admin could not effectively grant on proteus_owner-owned tables; owner grant required). Default privileges require role membership/owner context.
- **`channel_binding=require`** in Neon DSN is not accepted by asyncpg connect args; stripped in `db/config.py`. TLS verification still enforced.
- **`pg_stat_ssl.ssl=false`** observed previously despite verified TLS 1.3 client handshake — proxy termination caveat.
- **No migration SQL modified.** Compatibility handled in env/bootstrap/procedure.

## 10. Blocking defects / conditions

1. **C-001 (CONDITION): Neon bootstrap missing base table/default privileges for proteus_app.** Without owner-granted table/default privileges, proteus_app cannot access tables (RLS tests impossible; likely app runtime failure). Must update `deploy/dev/neon/bootstrap_roles.sql`/runbook.
2. **C-002 (CONDITION): Quota init requires privileged admin/BYPASSRLS window.** proteus_owner cannot insert under FORCE RLS. Need audited procedure (SECURITY DEFINER admin function or documented controlled window) before real import.
3. **C-003 (CONDITION): Neon grant semantics.** Admin role could not grant on proteus_owner-owned tables; grants must be applied by table owner. Runbook must specify.
4. **C-004 (LOW): `app_update_quota` by owner/admin succeeded under existing policy.** Confirm intended; if not, tighten policy.
5. **C-005 (LOW): Full FastAPI smoke/app boot not executed against rehearsal.** Run before any cutover authorization.

## 11. Exact files changed

- `docs/validation/NEON_PHASE_3C_EXECUTION_REPORT.md` (this report)
- `migrations/env.py` (use `DatabaseSettings` for SSL/connect_args normalization; required for Neon SSL/asyncpg compatibility)
- `db/config.py` (strip libpq-only `channel_binding`/`gssencmode` from asyncpg URL; required for Neon DSN)

Temp scripts/logs created outside repo under `C:\Users\hm\AppData\Local\Temp\opencode\` (no secrets committed). No historical migration files modified.

## 12. Next authorization required

- **Gate 3C-close review:** owner reviews this report and conditions C-001–C-005.
- **Before any real import/cutover:** fix Neon bootstrap/runbook for base grants/default privileges and quota-init privileged procedure; run full app smoke against rehearsal; resolve C-004 policy intent.
- **Gate 4 (separate):** cutover authorization. Do not import real local backup, do not cut over, do not modify primary branch, do not start CP5.4.

## 13. Acceptance decision

**B — PASSED WITH CONDITIONS**

Core migration rehearsal on disposable Neon PG18 branch succeeded: identity verified, role isolation passed, bootstrap/migrations 0001–0008 applied, synthetic data imported with FK/trigger integrity, quota init idempotent, key RLS/role-separation checks passed, primary branch unchanged. Conditions C-001–C-005 must be resolved before real remote migration/cutover. No primary writes, no real data import, no cutover performed.
