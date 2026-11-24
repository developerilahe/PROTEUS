# CP5.4 — Migration 0009 Remediation and Neon PG18 Re-Rehearsal Report

**Date:** 2026-11-24
**Checkpoint:** CP5.4 — Idempotency and Concurrency Handling
**Mode:** TARGETED MIGRATION REMEDIATION + DISPOSABLE DATABASE VERIFICATION
**Final decision:** **B — CP5.4 MIGRATION REMEDIATED; REHEARSAL PASSED WITH CONDITIONS**

---

## 1. Owner authorization

Owner explicitly authorized: "a minimal security-preserving patch to migration 0009_cp54_idempotency.py and verification on disposable PostgreSQL 16 and the existing verified disposable Neon PostgreSQL 18 rehearsal branch only. Do not write to the authoritative Neon development branch, start CP5.5, or commit/push."

- No authoritative Neon writes, no deployment, no CP5.5, no branch deletion, no commit/push/reset/stash/amend.
- The original failed rehearsal report (`docs/validation/CP5_4_NEON_PG18_REHEARSAL_REPORT.md`) is preserved unchanged as historical evidence; this report does not rewrite it as a success.

## 2. Repository baseline

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `bc245cd06d1a372671845616279dc95bcb2e400f` |
| Worktree | Pre-existing dirty/untracked files preserved; no unrelated cleanup |
| Alembic head (repo) | `0009_cp54_idempotency` (`down_revision = 0008_cp53_quota_admission`) |
| Historical migrations | `0006`, `0007`, `0008` untouched |
| Application/frontend/tests | No changes |

## 3. Migration 0009 hashes and exact patch

| State | SHA-256 |
|---|---|
| Before patch | `382A934C18EB9CE793225DB9C6F47673B5DA56091277AF6D9F6358038E2935F2` |
| After patch | `BB144F9059798BA15F7FD3946A674CFAC49B94C205E91ED6C60EA383D3BDEE32` |

File: `migrations/versions/0009_cp54_idempotency.py`. Only the ownership-creation sequence changed; function body, T1–T6/N1–N6 logic, TTL/hash behavior, grants, policies, and downgrade are unchanged.

Exact changes:
1. Added `from sqlalchemy import text`.
2. Captured prior `public` CREATE state for `proteus_cp5_idempotency_fn_owner` via `has_schema_privilege`; GRANT CREATE only when absent; added a fail-fast check of the **effective** privilege (a silent no-op GRANT now aborts with an explicit message).
3. Replaced `CREATE FUNCTION ...` executed as `proteus_owner` + `ALTER FUNCTION ... OWNER TO proteus_cp5_idempotency_fn_owner` with:
   - `SET LOCAL ROLE proteus_cp5_idempotency_fn_owner` (transaction-scoped; verified same physical connection because Alembic uses one `NullPool` connection via `run_sync`),
   - `CREATE FUNCTION` under that identity (owner is created directly, no transfer),
   - `RESET ROLE`,
   - verification that `pg_get_userbyid(proowner)` is the approved owner and that `current_user == session_user` again,
   - conditional `REVOKE CREATE ON SCHEMA public` (only if the migration introduced the grant).
4. `REVOKE ALL FROM PUBLIC`, `GRANT EXECUTE TO proteus_app`, column grants, and the two tenant-scoped policies remain unchanged. Downgrade unchanged.

## 4. Root-cause findings

The RCA's statement-level conclusion was confirmed; execution revealed the deeper mechanism:

- On Neon PG18.7, `proteus_owner` holds `CREATE` on `public` **without grant option** (`nspacl: proteus_owner=UC/pg_database_owner`). Its `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner` is a **silent no-op** — no error, but `has_schema_privilege(fn_owner,'public','CREATE')` stays `false`.
- `neondb_owner` (schema-owner side, via `pg_database_owner`) can grant CREATE effectively, but cannot `SET ROLE` into the NOLOGIN fn-owner (`permission denied to set role`).
- `proteus_owner` can `SET ROLE` into the fn-owner and can `CREATE FUNCTION` once an effective CREATE grant exists.
- Therefore: the original `ALTER FUNCTION ... OWNER TO` failed because the temporary CREATE grant was ineffective; a naive "create under owner" patch also failed for the same reason. The working sequence is an **audited temporary admin-side CREATE grant**, migration as `proteus_owner` with `SET LOCAL ROLE`, then admin revoke. The patch's effective-privilege check now makes any recurrence fail fast instead of failing obscurely.

## 5. Stage A — disposable PostgreSQL 16 results

Target verified before every write: container `proteus-cp51-test`, `127.0.0.1:55433/proteus`, PG16.16, migration user `proteus_owner`, Alembic revision checked against expectation; preserved source port 55432 explicitly excluded.

| Check | Result |
|---|---|
| Downgrade `0009 → 0008` (pre-state 0009) | PASS |
| Upgrade `0008 → 0009` with patched migration | PASS |
| Downgrade/re-upgrade second cycle | PASS |
| Function owner / SECURITY DEFINER / pinned `search_path` | PASS (`proteus_cp5_idempotency_fn_owner`, true, `{search_path=pg_catalog, public}`) |
| Owner role NOLOGIN / NOBYPASSRLS / non-super / non-CREATEROLE | PASS |
| PUBLIC EXECUTE revoked; `proteus_app` EXECUTE only | PASS |
| Temporary schema CREATE removed after migration | PASS (`fnowner_create=false`) |
| RLS + FORCE RLS on CP5 tables; reserve policies present | PASS |
| `pytest tests/test_cp54_idempotency.py -q --tb=short` | **31 passed in 10.55s** |
| CP5.1–CP5.3 regressions (`test_cp51_database_foundation.py`, `test_cp52_ai_usage.py`, `test_cp52_remediation.py`, `test_cp53_quotas.py`) | **164 passed in 69.86s** |
| Final re-audit after CP5.1 downgrade/re-upgrade test | PASS; Alembic `0009_cp54_idempotency` |

Stage A gate: **PASS** — proceeded to Neon PG18.

## 6. Stage B — Neon PG18 branch identity

Verified via Neon Management API v2 and direct SQL before every write:

| Property | Value |
|---|---|
| Project | `wandering-sun-72716466` (`proteus-development`) |
| Rehearsal branch | `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`), default=false, protected=false, state=ready, parent `br-icy-meadow-bg6zkn75` |
| Rehearsal endpoint | `ep-odd-truth-bg1b79qd.c-9.eu-central-1.aws.neon.tech` (id `ep-odd-truth-bg1b79qd`, read_write, no pooler) |
| Database / PostgreSQL | `neondb` / 18.7 |
| Starting Alembic revision | `0008_cp53_quota_admission` |
| Migration identity | `proteus_owner` (explicit DSN; authoritative DSN asserted absent) |

Temporary privilege window (audited): prior `fnowner_create=false`; admin grant applied → `true`; migration executed; admin revoke applied → `false`. No privilege was granted or revoked that existed beforehand.

## 7. Neon PG18 migration and effective ownership

| Check | Result |
|---|---|
| Upgrade `0008 → 0009` with patched migration | **PASS** (Alembic `0009_cp54_idempotency`) |
| Function exists; `prosecdef=true`; `proconfig={search_path=pg_catalog, public}` | PASS |
| Effective owner `proteus_cp5_idempotency_fn_owner` (verified inside migration and re-audited) | PASS |
| `session_user == current_user` after `RESET ROLE` (verified inside migration) | PASS |
| No lingering restricted-owner session state / no new schema privileges | PASS |

## 8. Security and privilege audit (Neon PG18, post-upgrade)

- Owner role: `rolcanlogin=false`, `rolbypassrls=false`, `rolsuper=false`, `rolcreaterole=false`, `rolcreatedb=false` — PASS.
- `has_function_privilege('public', fn, 'EXECUTE')=false`; `proteus_app=true`; `proteus_maint=false` — PASS.
- `has_schema_privilege(fn_owner,'public','CREATE')=false`, `USAGE=true` — PASS.
- RLS + FORCE RLS enabled on `ai_idempotency_records`, `ai_usage_events`, `organization_ai_quotas` — PASS.
- Policies `cp5_idemp_reserve_insert` and `cp5_idemp_reserve_event_update` present; 0006 baseline fn-owner column grants preserved — PASS.
- No unexplained privilege expansion; baseline privileges identical to pre-migration apart from the intended 0009 grants — PASS.

## 9. Behavioral verification (Neon PG18)

The repository's `tests/test_cp54_idempotency.py` assumes its "superuser" DSN can call the reservation function; on Neon `neondb_owner` has no EXECUTE (only `proteus_app` and the fn-owner do), so 21 of 31 tests could not be used as-is. A dedicated harness was used instead: fixture rows created by `neondb_owner` (BYPASSRLS), **every reservation invoked by `proteus_app` with tenant GUCs**, no provider calls.

| Scenario | Result |
|---|---|
| New key reserved | PASS |
| Active duplicate → `conflict_active` with original request id | PASS |
| Completed duplicate within TTL → `conflict_active` | PASS |
| Strict expiry, T1–T6 eligible expired reuse (6 cases) | PASS (6/6, `previous_request_id` returned) |
| N1–N3 unresolved preservation + missing-event quarantine | PASS (4/4, `preserve_*`) |
| Wrong org / invalid hash → `invalid_context` / `invalid_input` | PASS |
| Same key across two orgs → independent reservations | PASS |
| Reservation rollback leaves no row | PASS |
| **Total** | **18/18 passed** |

## 10. Concurrency verification (Neon PG18)

Five genuinely overlapping `proteus_app` connections (asyncio gather, separate sessions) called the reservation function with the same new key. Result: **exactly 1 winner (`reserved=true`), 4 losers (`conflict_active`)**. Isolation: each connection's own tenant GUCs; final DB state has a single idempotency row for the key. No quota charge or provider call occurs in the function path (verified via app smoke below). No sequential mock was used as concurrency evidence.

## 11. Downgrade / re-upgrade (Neon PG18)

- Downgrade `0009 → 0008`: PASS. Reservation function absent; both 0009 policies absent; 0006/0008 baseline functions (`cleanup_ai_idempotency_records`, `reserve_ai_request_quota`) intact with original owners; 0006 baseline column grants intact (verified as `proteus_owner`); schema ACL unchanged.
- Re-upgrade `0008 → 0009` with the same audited temporary admin grant: PASS; grant revoked after; full post-upgrade security audit re-run: PASS.

## 12. Application smoke (Neon PG18)

FastAPI `TestClient` configured with the rehearsal `proteus_app` DSN, `PROTEUS_DB_SSLMODE=require`, mocked `core.ai_analyst._generate_once` (no real provider calls):

| Check | Result |
|---|---|
| App startup + login | PASS (200) |
| Valid Idempotency-Key first request | PASS (200) |
| Duplicate active key | PASS (409) |
| No extra provider call on conflict | PASS |
| Invalid key | PASS (400) |
| Quota denial (daily quota set to 0 via audited admin window, restored after) | PASS (429) |
| No provider call after denied admission | PASS |
| **Total** | **7/7 passed** |

## 13. Protected branch integrity

Read-only check on `br-icy-meadow-bg6zkn75` / `ep-floral-wildflower-bgjt7zkh`, PG18.7: Alembic `0008_cp53_quota_admission`; reservation function absent; no 0009 policies; fn-owner `public` CREATE `false`. **UNCHANGED — no writes of any kind.**

## 14. Remaining limitations

- Deployment of `0009` to Neon requires an **audited temporary admin-side CREATE grant** on `public` for `proteus_cp5_idempotency_fn_owner` immediately before migration, revoked immediately after. The migration now fails fast if this prerequisite is missed; the runbook must include it.
- N4–N6 non-eligible classes were verified on PG16's full 31-test suite; the Neon harness used three representative non-eligible classes plus missing-event quarantine.
- The repository's pytest suite is not directly executable against Neon with its current "superuser DSN" assumption (21/31 role-related failures); those scenarios were covered by the dedicated role-correct harness and by the 31 passing PG16 tests.
- L-001–L-006 (accepted CP5.4 limitations), F-001/F-002/C-003/C-004 (accepted CP5.3 limitations), and C-001..C-007 remain as previously recorded.

## 15. Deviations from the approved plan

1. **Temporary admin grant outside Alembic** — required after diagnosing the silent no-op GRANT; prior state established and privilege revoked after migration; no credentials in code/repo.
2. **Neon behavioral tests used a dedicated harness** rather than the unchanged pytest file, because the file's harness role lacks EXECUTE on Neon. No test was modified to hide a migration defect.
3. **Application smoke used `TestClient` with mocked provider**; no real AI calls, exactly as required.
4. The original failed rehearsal report is retained unchanged; the first patched Neon attempt (which failed at `CREATE FUNCTION` for the ineffective-grant reason) is recorded in §4 as diagnostic evidence.

## 16. Exact files changed

- Modified: `migrations/versions/0009_cp54_idempotency.py` (minimal ownership-sequence correction, §3).
- Created: `docs/validation/CP5_4_NEON_PG18_REMEDIATION_AND_REREHEARSAL_REPORT.md` (this file).
- No other repository file changed. All pre-existing dirty/untracked files preserved; no commit/push/reset/stash/amend.

## 17. Authoritative deployment prerequisites

1. Apply the minimal 0009 patch (already in working tree) and record hashes.
2. Update the Neon migration runbook with the audited temporary admin CREATE grant/revoke window and the effective-privilege fail-fast check.
3. Fresh pre-deployment backup of the authoritative dev branch; identity re-verification; write freeze; rollback owner.
4. Execute `alembic upgrade head` as `proteus_owner` only after the temporary grant; revoke immediately; run post-upgrade read-only verification and app smoke.
5. Separate explicit owner authorization for authoritative deployment (not granted by this report).

## 18. Final decision

**B — CP5.4 MIGRATION REMEDIATED; REHEARSAL PASSED WITH CONDITIONS**

All mandatory phases were executed and passed on disposable databases (PG16: migration cycle + 31 + 164 tests; Neon PG18: migration, security, 18/18 behavioral+concurrency, downgrade/re-upgrade, 7/7 app smoke; protected branch unchanged). Conditions: the documented admin temporary-grant prerequisite must be incorporated into the deployment runbook, and Neon test execution must use the role-correct harness (or an updated test harness) rather than the current superuser-assuming pytest configuration.

---

**Confirmation:** Authoritative Neon development branch unchanged at `0008_cp53_quota_admission`; disposable rehearsal branch left at `0009_cp54_idempotency` (not deleted); no secrets printed; no CP5.5; no production deployment.
