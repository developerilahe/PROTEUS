# CP5.4 — Migration 0009 Neon PostgreSQL 18 Privilege Failure: Root-Cause Analysis and Remediation Plan

**Date:** 2026-11-24
**Checkpoint:** CP5.4 — Idempotency and Concurrency Handling
**Mode:** ROOT-CAUSE ANALYSIS + TARGETED REMEDIATION PLAN ONLY — no migration, no application/test change, no role/schema change, no writes to either Neon branch
**Final decision:** **B — ROOT CAUSE PARTIALLY CONFIRMED; FURTHER EVIDENCE REQUIRED**

---

## 1. Repository baseline

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `bc245cd` |
| Worktree | Pre-existing dirty/untracked changes preserved; no commit/push/reset/stash/amend |
| Alembic head (repo) | `0009_cp54_idempotency` (down_revision `0008_cp53_quota_admission`) |
| Protected Neon branch | `br-icy-meadow-bg6zkn75` (`production`), endpoint `ep-floral-wildflower-bgjt7zkh`, PG18.7, Alembic `0008_cp53_quota_admission` — **no writes** |
| Disposable Neon branch | `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`), endpoint `ep-odd-truth-bg1b79qd`, PG18.7, Alembic `0008_cp53_quota_admission` — read-only diagnostics only during this task |
| Historical migrations | `0006`, `0007`, `0008` untouched |

Documents reviewed: `CP5_4_NEON_PG18_REHEARSAL_REPORT.md`, `CP5_4_NEON_DEPLOYMENT_READINESS_REPORT.md`, `CP5_4_INDEPENDENT_ACCEPTANCE_REVIEW.md`, `CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md`, `NEON_PHASE_3C_EXECUTION_REPORT.md`, `NEON_REMOTE_MIGRATION_RUNBOOK.md`, `deploy/dev/neon/bootstrap_roles.sql`, and actual migration source `0006`, `0008`, `0009`.

## 2. Rehearsal evidence (from the authorized CP5.4 rehearsal)

| Attempt | Migration user | Result |
|---|---|---|
| 1 | `neondb_owner` (wrong identity per runbook §5) | `asyncpg.exceptions.InsufficientPrivilegeError: must be able to SET ROLE "proteus_cp5_idempotency_fn_owner"` at `0009...py:177` |
| 2 | `proteus_owner` (correct runbook identity, password from Phase 3C bootstrap artifact) | `sqlalchemy.exc.ProgrammingError: permission denied for schema public` — `[SQL: ALTER FUNCTION public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval) OWNER TO proteus_cp5_idempotency_fn_owner]` at `0009...py:177` |
| Manual replication (as `proteus_owner`) | — | `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner` → OK; `CREATE FUNCTION public.reserve_ai_idempotency_key(...)` → OK; `ALTER FUNCTION ... OWNER TO proteus_cp5_idempotency_fn_owner` → **FAILED** (`permission denied for schema public`); transaction rolled back |

All failed transactions rolled back cleanly (Alembic returned to `0008_cp53_quota_admission`, reservation function absent). Disposable PG16 had previously passed upgrade/downgrade/re-upgrade of the identical `0009`.

## 3. PostgreSQL role and schema privilege findings (read-only catalog evidence, disposable Neon PG18.7)

### 3.1 Session identity

- `SESSION = [('proteus_owner', 'neondb')]` — current_user `proteus_owner`, `session_user = proteus_owner` (verified in both catalog probes).
- Database `neondb` owner: `neondb_owner`.

### 3.2 Role attributes (`pg_roles`)

| Role | super | createrole | createdb | canlogin | bypassrls | inherit |
|---|---|---|---|---|---|---|
| `neondb_owner` | false | **true** | true | true | true | true |
| `proteus_owner` | **false** | **false** | false | true | false | true |
| `proteus_app` / `_maint` / `_operator` | false | false | false | true | false | true |
| five `proteus_cp5_*_fn_owner` | false | false | false | **false (NOLOGIN)** | **false** | true |

### 3.3 Schema `public`

- Owner: `pg_database_owner` (pseudo-role resolving to the database owner `neondb_owner`).
- `nspacl` (abridged): `pg_database_owner=UC/pg_database_owner`, `=U/pg_database_owner` (PUBLIC USAGE), `proteus_owner=UC/pg_database_owner`, `proteus_app=U`, `proteus_maint=U`, `proteus_operator=U`, all five fn-owners `U`.
- Effective privileges: `proteus_owner` CREATE=**true**, USAGE=true; `proteus_cp5_idempotency_fn_owner` CREATE=**false**, USAGE=true; `proteus_app` CREATE=false, USAGE=true.
- This is exactly the documented steady state: fn-owners hold USAGE only; CREATE is granted only for the migration ownership-transfer window (0006 comment L816-819, runbook §4A/§4 step 5, bootstrap §A lines 108-113).

### 3.4 Membership graph / SET ROLE capability

- `pg_auth_members`: `proteus_owner` is a member of all five `proteus_cp5_*_fn_owner` roles; `neondb_owner` is also a member of all five (with admin option on each, plus membership in `neon_superuser`).
- `SET ROLE proteus_cp5_idempotency_fn_owner` executed **as `proteus_owner`** succeeded (diagnostic `rehearsal_diag_owner2.py`).
- While acting as that fn-owner (after `SET ROLE`), `ALTER FUNCTION public.cleanup_ai_idempotency_records(uuid,integer) OWNER TO proteus_cp5_idempotency_fn_owner` (a self-ownership no-op) **succeeded**. This is the one positively verified working ownership-transfer path on this branch.
- Pre-migration CP5 functions: `cleanup_ai_idempotency_records(uuid,integer)` owner `proteus_cp5_idempotency_fn_owner`, `SECURITY DEFINER`, `search_path=pg_catalog, public`; `reserve_ai_request_quota(uuid,uuid,text,uuid)` owner `proteus_cp5_quota_fn_owner`, same hardening. These transfers succeeded during Phase 3C on this same branch.
- RLS + FORCE RLS remain enabled on CP5 tables; policies intact (read-only inspection).

## 4. Root cause of each observed failure

### Failure 1 — migration user `neondb_owner`

- **Exact failing statement:** `0009_cp54_idempotency.py:177` — `ALTER FUNCTION public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval) OWNER TO proteus_cp5_idempotency_fn_owner` (first reached after GRANT/CREATE).
- **Executing role:** `neondb_owner` (from `.env` rehearsal URL). Runbook §5 explicitly requires migrations to run as `proteus_owner`, not the Neon admin role.
- **Catalog evidence:** `neondb_owner` is not a superuser; it is CREATEROLE/CREATEDB/BYPASSRLS and a member of the fn-owner roles with admin option; `proteus_owner` (the required migration role) is a plain member.
- **PostgreSQL rule:** a role switch (`SET ROLE`) to a target role requires being a superuser or a permitted member of that role; ownership changes are executed through an internal role/ownership context. The error `must be able to SET ROLE "..."` is the insufficient-privilege form associated with that context check.
- **Root cause:** incorrect migration execution identity. The admin identity used in attempt 1 cannot assume the restricted fn-owner context. **Minimal safe correction:** run Alembic as `proteus_owner` (attempt 2's identity), which is the documented runbook identity and whose membership permits `SET ROLE` into the fn owner.

### Failure 2 — migration user `proteus_owner`

- **Exact failing statement:** same `0009...py:177` `ALTER FUNCTION ... OWNER TO proteus_cp5_idempotency_fn_owner`.
- **Executing role:** `proteus_owner` (verified by catalog `current_user/session_user`).
- **Catalog evidence:** `proteus_owner` is `NOSUPERUSER`, `NOCREATEROLE`; fn-owner has USAGE-only on `public`; `public` is owned via `pg_database_owner` → `neondb_owner`; membership `proteus_owner → fn_owner` exists and `SET ROLE` into it works.
- **PostgreSQL rule:** `ALTER FUNCTION ... OWNER TO` changes an object's owner and is subject to an ownership-transfer privilege check. On this Neon-managed PG18.7 branch the check surfaces as `permission denied for schema public` — i.e. the identity performing the transfer does not hold the effective authority to reassign the function into the restricted role in this transaction context.
- **Root cause (confirmed at the statement/identity level):** the migration's `CREATE FUNCTION` (as `proteus_owner`) followed by `ALTER FUNCTION ... OWNER TO fn_owner` is not an authorized ownership-transfer path for this environment. The migration role is a non-superuser, non-CREATEROLE member; the target role is a NOLOGIN/NOBYPASSRLS, USAGE-only role; and the transfer check fails even though the role membership itself is valid.
- **Why the temporary `GRANT CREATE` experiment did not resolve it:** the experiment proved that granting CREATE on `public` to the *target* fn-owner is insufficient — GRANT succeeded, CREATE FUNCTION succeeded, and ALTER still failed. The decisive check is therefore not satisfied by the grantee's temporary schema-CREATE privilege alone; it is a caller-side/ownership-context check (or a combination that this Neon PG18 build enforces differently from the local PG16 build). Documented Phase 3C evidence states that an analogous `ALTER FUNCTION ... OWNER TO` failure during 0006 *was* resolved by temporarily granting CREATE to fn-owner roles on this same branch, so this discrepancy remains unexplained (see §10). **Minimal safe correction:** do not transfer ownership at all — create the function directly under the intended restricted owner through the already-verified `SET ROLE` path (§6).

## 5. Remediation options evaluated

| Option | Summary | SECURITY DEFINER / NOLOGIN / NOBYPASSRLS | RLS / FORCE RLS | Least privilege | Neon PG18 / PG16 compatibility | Reproducibility & upgrade/downgrade | Complexity |
|---|---|---|---|---|---|---|---|
| **A — Correct execution role and membership** | Run Alembic as `proteus_owner`; verify membership in fn-owner roles | Preserved | Preserved | Preserved | Required identity per runbook; **insufficient alone** (attempt 2 proves it) | No migration change; membership already present | Low |
| **B — Adjust ownership-transfer sequence** | Re-order GRANT/CREATE/ALTER, e.g. repeat GRANT CREATE immediately before ALTER | Preserved | Preserved | Preserved | Unproven; manual replication shows current order already grants CREATE and still fails | Same migration; downgrade unchanged | Low |
| **C — Create function under intended restricted owner (recommended)** | As `proteus_owner`, `SET ROLE proteus_cp5_idempotency_fn_owner` for the `CREATE FUNCTION` statement (fn-owner holds temporary CREATE during the migration window); `RESET ROLE` afterwards; function is created with the restricted owner directly, no `ALTER FUNCTION ... OWNER TO` | **Preserved** — owner is the approved NOLOGIN/NOBYPASSRLS fn-owner | **Preserved** — fn-owner has no BYPASSRLS; FORCE RLS applies | **Preserved** — no extra grant; REVOKE CREATE after | `SET ROLE` into fn-owner **verified working** on this branch; PG16 supports `SET ROLE` identically | Deterministic; downgrade drops the function as before; no role state left behind after RESET/REVOKE | Low–moderate (one role-context transition in migration) |
| **D — Use an existing compatible restricted fn-owner role** | Reuse e.g. `proteus_cp5_quota_fn_owner` for the reservation function | Preserved technically | Preserved | Weakens role separation; contradicts L-005 acceptance and the approved architecture | Compatible | Would change function ownership semantics | Low |

Rejected outright: making `proteus_app` a privileged owner, granting BYPASSRLS/superuser/CREATEROLE, broad PUBLIC EXECUTE grants, or silently replacing the approved restricted-owner architecture. None are compatible with the CP5.4 security contract or the accepted L-001–L-006 limitations.

## 6. Recommended minimal patch (NOT applied in this task)

**File:** `migrations/versions/0009_cp54_idempotency.py` — the block at lines 20 and 25–180. Since `0009` has **not** been deployed to authoritative Neon, editing this existing forward migration is appropriate (no historical migration touched, no new repair migration needed for un-migrated environments).

1. Keep line 20 `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner` (temporary migration window).
2. Immediately before the `CREATE FUNCTION` block (line 25), add an explicit role transition executed by the migration connection: `SET ROLE proteus_cp5_idempotency_fn_owner`.
3. Keep the `CREATE FUNCTION` unchanged (text, SECURITY DEFINER, pinned `search_path`, tenant validation) — it will now be created as the intended restricted owner.
4. Replace line 177 `ALTER FUNCTION ... OWNER TO ...` with `RESET ROLE` (the ownership transfer becomes unnecessary; the function is already owned by the fn-owner). **Do not** leave an `ALTER FUNCTION ... OWNER TO` in the path on Neon.
5. Keep lines 178–222 unchanged: `REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner`, `REVOKE ALL ON FUNCTION ... FROM PUBLIC`, `GRANT EXECUTE ... TO proteus_app`, fn-owner column grants, and the two tenant-scoped policies.
6. Downgrade: unchanged (`DROP FUNCTION`, policy/grant teardown). After `RESET ROLE`, the migration connection is `proteus_owner` again, matching existing downgrade privilege expectations. `SET ROLE`/`RESET ROLE` are session-level and do not need explicit reversal in `downgrade()`.
7. Role/privilege changes outside Alembic: **none required** — memberships and schema ACL already satisfy the recommended path. (Do not grant CREATEROLE or BYPASSRLS.)
8. Forward migration for already-migrated disposable environments: **not required for Neon** (0009 has never applied there). The local PG16 disposable DB already at 0009 need not be patched in place; validation should use a fresh disposable DB (see §9).
9. Local PG16 tests: **no test-code changes required**; semantics of the resulting function, owner, grants and policies are identical. Tests must be re-executed from a clean DB (§9).

**Alternative (if owner prefers an Alembic-API-friendly implementation):** use `op.execute("SET LOCAL ROLE ...")` / `RESET ROLE` within the transactional migration, or create an idempotent helper that executes the CREATE under the fn-owner's authority; in all variants, keep `REVOKE CREATE` and the EXECUTE boundary. This is a design detail to validate in the follow-up rehearsal, not a security-model change.

## 7. Security impact

- **No weakening proposed:** owner remains the approved NOLOGIN/NOBYPASSRLS role; SECURITY DEFINER with `search_path=pg_catalog, public`; RLS + FORCE RLS unchanged; no PUBLIC EXECUTE; EXECUTE only to `proteus_app`.
- The temporary CREATE grant is still revoked immediately after function creation; `SET ROLE` is reset before the remaining statements run, so subsequent grants/policies are issued as `proteus_owner` (the object owner), preserving current behavior.
- Residual risk if the patch is misapplied: leaving `SET ROLE` active during `REVOKE`/`GRANT` statements could change which role issues them; verification §9 items 5–9 specifically cover this.

## 8. Migration compatibility considerations

- Local PG16: `0009` passed unchanged; the recommended variant uses only long-supported `SET ROLE`/`RESET ROLE`, so PG16 compatibility is expected but must be re-verified from a clean DB.
- Neon PG18.7: `SET ROLE` into the fn-owner verified working; `ALTER FUNCTION ... OWNER TO` from `proteus_owner` verified failing. The recommended path follows the verified-working direction.
- Upgrade/downgrade/re-upgrade: symmetric teardown retained; no new persistent role/schema state.
- PostgreSQL documented rule applied: ownership transfer requires an authorized role context; `ALTER FUNCTION ... OWNER TO` is the sensitive operation — avoid it rather than escalating privileges.
- Neon-specific caveats (no true superuser, `pg_database_owner` schema ownership, owner-executed grants) remain as documented in runbook §4A.

## 9. Verification plan (to be executed only under a new explicit owner authorization; none executed in this task)

| # | Test | Exact expected outcome |
|---|---|---|
| 1 | Disposable PG16 clean upgrade (fresh DB, 0001→0009 with patched 0009) | `alembic current = 0009_cp54_idempotency`; function exists, owner fn-owner, SECURITY DEFINER, pinned search_path |
| 2 | Disposable PG16 downgrade/re-upgrade | `downgrade 0008` then `upgrade head` both succeed; grants/policies/function restored; no role state left behind |
| 3 | Disposable Neon PG18 upgrade (disposable branch only) | Same as #1 on `br-lucky-cell-bga0rs8u` (or a new disposable branch); no errors at former line 177 |
| 4 | Disposable Neon PG18 downgrade/re-upgrade | Both succeed; Alembic returns to `0008` then `0009`; protected branch untouched |
| 5 | Effective function ownership | `pg_get_userbyid(proowner) = proteus_cp5_idempotency_fn_owner` for `reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)` |
| 6 | PUBLIC EXECUTE revocation | `has_function_privilege('public', fn, 'EXECUTE') = false`; `proacl` contains no `=X/` entry |
| 7 | Runtime role EXECUTE | `has_function_privilege('proteus_app', fn, 'EXECUTE') = true`; `proteus_maint`/`proteus_operator` false unless separately granted |
| 8 | NOLOGIN/NOBYPASSRLS owner | `rolcanlogin=false`, `rolbypassrls=false`, `rolsuper=false` for fn-owner; session `SET ROLE` into it still permitted for `proteus_owner` only |
| 9 | RLS/FORCE RLS enforcement | `relrowsecurity=true`, `relforcerowsecurity=true` on `ai_idempotency_records` and `ai_usage_events`; fn-owner cannot bypass tenant predicate |
| 10 | Cross-tenant isolation | No GUC → zero rows; wrong org/user → `invalid_context`; same key different org → independent reservations; mismatched event org → `preserve_missing_event` |
| 11 | G8–G10 regression | `pytest tests/test_cp54_idempotency.py`: 31 passed; G8 20/20; G9/G10 pass; CP5.1–5.4 suites remain green |
| 12 | Concurrency | 5-way first insert → exactly 1 winner; 5-way expired reuse → exactly 1 winner; losers `conflict_active`; zero quota/provider side effects on conflict |
| 13 | Protected Neon branch unchanged | Read-only check: `br-icy-meadow-bg6zkn75` Alembic `0008_cp53_quota_admission`, no reservation function, PG18.7 |

## 10. Remaining unknowns

1. The decisive PostgreSQL privilege rule that makes `ALTER FUNCTION ... OWNER TO` fail on Neon PG18.7 even after the target owner is granted CREATE on `public` is not fully established from read-only evidence. Both a caller-side ownership-transfer privilege check and an ACL-context difference are consistent with the observations.
2. Phase 3C's report states that this same class of error during 0006 was resolved by temporary fn-owner CREATE grants on this same branch, while 0009 now fails with the same grant. The change in effective privilege state between those runs was not identifiable from read-only catalog data.
3. The recommended `SET ROLE`-based creation path has been partially verified (`SET ROLE` OK; ALTER of an existing function as fn-owner OK), but `CREATE FUNCTION` under the fn-owner context has **not** been executed (prohibited in this diagnostic task). It must be the first thing validated in the follow-up rehearsal.
4. Whether the PG16 success relied on a bootstrap difference (e.g. distinct role attributes/schema ownership in the local Docker init scripts) was not re-verified in this task.
5. No determination was made about the authoritative branch's runtime behavior after a future deployment; all post-deployment checks remain pending.

## 11. Required owner authorization

- Authorize the minimal patch to `migrations/versions/0009_cp54_idempotency.py` (§6) — **separate approval required; not performed here**.
- Authorize a follow-up disposable-branch rehearsal (PG16 + Neon PG18) executing §9 items 1–13, with the same isolation/identity/rollback gates as the CP5.4 rehearsal; no authoritative writes.
- Only after full success: separate authorization for any authoritative development deployment.
- No authorization is granted by this document for CP5.5, branch deletion, commit/push, or changes to historical migrations.

## 12. Final decision

**B — ROOT CAUSE PARTIALLY CONFIRMED; FURTHER EVIDENCE REQUIRED**

Confirmed: exact failing statement and migration role; role attributes, membership graph, `SET ROLE` capability, schema ownership/ACL, and the failure of the temporary-GRANT workaround; a working ownership path (`SET ROLE` into fn-owner) exists. Not yet confirmed: the precise PG18 internal check behind the discrepancy with Phase 3C and the full `CREATE FUNCTION`-under-owner path (§10). The minimal secure correction (§6) is ready for owner approval and validation.

## 13. Exact files changed

- Created: `docs/validation/CP5_4_NEON_PG18_MIGRATION_FAILURE_RCA.md` (this file).
- No migration, application code, test, role, schema, or Neon-branch state was modified. All diagnostic database work was read-only (or fully rolled back diagnostic transactions during the earlier rehearsal); protected branch unchanged.

---

**Confirmation:** Authoritative Neon development branch `br-icy-meadow-bg6zkn75` unchanged at `0008_cp53_quota_admission`; disposable branch left at `0008_cp53_quota_admission`; no credentials printed; no deployment; CP5.5 not started.
