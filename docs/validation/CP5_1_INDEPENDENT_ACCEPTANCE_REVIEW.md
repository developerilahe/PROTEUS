# CP5.1 Independent Acceptance & Security Audit

## 1. Executive Summary

**Independent classification: B — ACCEPT CP5.1 WITH CONDITIONS**

CP5.1 database foundation is substantially implemented and the core schema/RLS/definer/privilege hardening is present on disposable PostgreSQL 16 with executed evidence. I independently verified the reported CP5.1 and CP1-CP4 regression suites (13 passed, 17 passed). Fresh install, 0005->0006 upgrade, bootstrap rerun, and disposable downgrade evidence reported by implementation is consistent with migration/script inspection and with my own spot checks.

However, the reported recovery RLS deviation is **not fully justified as written**: a narrower policy alternative exists. I reproduced the PG16 RLS self-blocking behavior on a disposable DB and demonstrated a narrower GUC-scoped SELECT policy that preserves the approved recovery behavior. The current `cp5_recovery_select` policy is broader than necessary (allows SELECT on all finalized succeeded/failed rows to the recovery fn owner) and deviates from Spec §10.1.5/§28.4. This is a **MEDIUM, acceptance-blocking condition** before CP5.2.

No CRITICAL or HIGH findings were confirmed. CP5.2 may be recommended for owner authorization **only after** the conditions in §13 are satisfied.

## 2. Repository Baseline and Preservation

- Branch: `main`
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`
- `git status --short` at audit start: 4 modified, 16 untracked (prior CP5 artifacts; this audit report added as the only repo file created by audit).
- Alembic heads: `0006_ai_usage_quotas_rate_limits (head)`.
- `alembic current` could not be queried locally without `PROTEUS_MIGRATION_DATABASE_URL`; migration chain verified by files: `0001_initial -> 0002_tenancy -> 0003_scans -> 0004_scan_persistence -> 0005_persistent_intelligence -> 0006_ai_usage_quotas_rate_limits`.
- Disposable PG16: `proteus-cp51-test` Up, `0.0.0.0:55433->5432/tcp`.
- Audit mode: read-only. No implementation/migration/test edits. Disposable DBs created/dropped only for experiments (`cp51_audit`, `cp51_audit2` created and dropped).

## 3. Scope and Methodology

Read in full: `CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`, `CP5_IMPLEMENTATION_SPEC.md`, `CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md`, `CP5_FINAL_IMPLEMENTATION_READINESS_REPORT.md`, `CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md`. Inspected: `migrations/versions/0006_ai_usage_quotas_rate_limits.py`, `deploy/dev/init/02_cp5_roles.sh`, `deploy/dev/init/01_roles.sh`, `docker-compose.dev.yml`, `deploy/dev/.env.example`, `db/models.py`, `tenancy/service.py`, `tests/test_cp51_database_foundation.py`, relevant CP3/CP4 migration and PG tests.

Executed independently on disposable PG16 (`127.0.0.1:55433`): `pytest tests/test_cp51_database_foundation.py -q` => **13 passed**; `pytest tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q` => **17 passed**. Read-only catalog/policy/grant inspection on `proteus` DB. Disposable recovery-policy experiments performed in newly created/dropped DBs only.

## 4. CP5.1 Requirement-by-Requirement Matrix

| Requirement (Spec §30 CP5.1 / §13.1 / §10 / §3) | Status | Evidence | Notes |
|---|---|---|---|
| Privileged bootstrap separate from Alembic; idempotent; no CREATEROLE in Alembic | IMPLEMENTED AND VERIFIED | `02_cp5_roles.sh` creates 2 LOGIN + 5 NOLOGIN roles with NOBYPASSRLS/NOSUPERUSER/NOCREATEROLE/NOCREATEDB; grants fn-owner memberships to `proteus_owner`; schema USAGE only. CP5.1 report shows bootstrap rerun rc 0 on fresh/upgrade DBs. | Repeat run reasserts attributes but does not rotate passwords - acceptable, document. |
| All CP5 tables (Spec §30 includes recovery audit) | IMPLEMENTED AND VERIFIED | Migration creates CP5 tables including `ai_usage_recovery_audit`, `ai_plan_templates`, `ai_model_prices`, `rate_limit_counters`; G1 checks presence; fresh install evidence confirms. | Report text said "10 CP5 tables" in places; actual set includes recovery audit/reference/global tables as required. Minor wording issue only. |
| PKs/FKs/composite tenant constraints/UNIQUE/CHECK/indexes | IMPLEMENTED BUT INSUFFICIENTLY VERIFIED (exhaustive) | Migration contains constraints/indexes; spot review confirms key state-machine CHECKs, no FK on idempotency request_id/previous_request_id, composite attempts FK. | Not every CHECK/FK/index compared line-by-line by automated assertion. |
| Timestamp/lifecycle semantics | IMPLEMENTED BUT INSUFFICIENTLY VERIFIED | State/ordering CHECKs in `ai_usage_events`; full runtime transitions largely CP5.2. | DB constraints provide base. |
| RLS + FORCE RLS on CP5 tenant tables | IMPLEMENTED AND VERIFIED | ENABLE+FORCE RLS on 8 tenant tables; `rate_limit_counters`, `ai_plan_templates`, `ai_model_prices` correctly no RLS per §10.2. | G1/fresh install confirm. |
| RLS policies | IMPLEMENTED WITH DEVIATION | Policies present for app/fn owners/maint/operator. Recovery SELECT broadened beyond spec (see §5). | Condition required. |
| 6 SECURITY DEFINER functions | IMPLEMENTED AND VERIFIED (core) | All 6 present; `prosecdef=t`; `search_path=pg_catalog, public`; owners match; PUBLIC revoked; EXECUTE scoped. | Behavioral matrix not exhaustive. |
| Function ownership transfer | IMPLEMENTED AND VERIFIED | Temp CREATE on schema granted, functions created, ALTER OWNER, CREATE revoked. | Matches §13.1. |
| Privilege revocations / default DML hardening | IMPLEMENTED AND VERIFIED (spot) | App DML revoked on counters, rate limit, idempotency delete, quota audit update/delete, recovery audit all, usage/attempt/quota deletes. Spot checks pass. | F-002 notes reference-table app writes remain. |
| Seed data | IMPLEMENTED AND VERIFIED | Free plan seeded `ON CONFLICT DO NOTHING`; fresh install 1; idempotent. | OK. |
| Existing-org quota backfill | IMPLEMENTED AND VERIFIED | Temp owner policies created/dropped; ON CONFLICT DO NOTHING. 0005->head disposable upgrade backfilled 2 orgs; idempotent rerun no-op. | Backfill INSERT-only temp policy bug fixed to FOR ALL. |
| Atomic org-creation quota init | IMPLEMENTED AND VERIFIED | `tenancy/service.py` inserts `OrganizationAiQuota` in same tx after membership flush for personal/shared orgs; G2 test passes. | OK. |
| Upgrade/downgrade behavior | IMPLEMENTED AND VERIFIED (disposable) | Fresh upgrade, 0005->0006, disposable downgrade evidenced; downgrade drops only CP5 objects; CP5 roles retained. | No persistent DB downgrade performed. |

## 5. Recovery RLS Deviation Investigation (Priority)

### 5.1 Facts

- **Current policy**: `cp5_recovery_select` on `ai_usage_events` FOR SELECT TO `proteus_cp5_recovery_fn_owner` USING states 4/6 **OR finalized succeeded/failed**. Migration and live disposable DB match.
- **UPDATE policy**: USING states 4/6 only; WITH CHECK finalized succeeded/failed and `finalized_at IS NOT NULL` (matches Spec §28.4).
- **Function**: `recover_ai_usage_event` is SECURITY DEFINER, owner `proteus_cp5_recovery_fn_owner`, `search_path=pg_catalog, public`, schema-qualified, no dynamic SQL. Checks `session_user='proteus_operator'`; validates inputs; locks event `FOR UPDATE`; enforces allowed transitions and durable attempt evidence; writes `ai_usage_recovery_audit` in same transaction; returns stable status.
- **Grants**: recovery owner has column-level SELECT/UPDATE on `ai_usage_events`, column-level SELECT on `ai_provider_attempts`, INSERT on `ai_usage_recovery_audit`. No PUBLIC/app/maint EXECUTE.

### 5.2 PG16 experiment (disposable DBs, created/dropped)

On disposable `cp51_audit` (migrated to head, bootstrap applied):

| Case | SELECT policy shape | Result |
|---|---|---|
| Narrow (states 4/6 only) | Spec-like | `InsufficientPrivilegeError: new row violates row-level security policy for table "ai_usage_events"` |
| Broad (+ finalized succeeded/failed) | Current implementation | `recovered` |
| Narrow + table-level SELECT grant | Spec-like + broader grant | same RLS failure |

On disposable `cp51_audit2`, narrower alternative: SELECT policy allowed states 4/6 OR `id::text = current_setting('app.cp5_recovery_event_id', true)`, and function set that GUC before lock/update. Result: **`recovered`**.

### 5.3 Assessment

- PG16 RLS self-blocking is real and reproducible. For UPDATE under RLS, the updated row must be visible through the table's SELECT policies for the command to succeed; the current narrow SELECT prevents visibility of the post-update finalized row.
- The claim that broadening is required is **overstated**: broadening is sufficient, but a narrower GUC-scoped per-event SELECT alternative exists (demonstrated).
- Current impact is bounded: recovery fn owner is NOLOGIN/NOBYPASSRLS and has column-limited grants; no PUBLIC/app/maint direct access; no unauthorized transition demonstrated. Still deviates from Spec §10.1.5/§28.4 RLS guarantee.

### 5.4 Verdict

**REMEDIATION REQUIRED (bounded, pre-CP5.2 condition).**

Broader than necessary; narrower safe alternative demonstrated. Not a CRITICAL/HIGH exploit, but a spec security-model deviation requiring remediation or explicit owner acceptance before CP5.2.

## 6. Complete Privilege and RLS Matrix (CP5 Tables)

Roles inspected: `proteus_app`, `proteus_owner`, `proteus_maint`, `proteus_operator`, 5 CP5 fn owners, `PUBLIC`. Evidence: `information_schema.role_table_grants`, `pg_policy`, `pg_class` on disposable `proteus` DB.

| Table | RLS/FORCE | proteus_app | proteus_owner | proteus_maint | proteus_operator | Fn owners / PUBLIC | Effective note |
|---|---|---|---|---|---|---|---|
| `ai_usage_events` | t/t | SELECT,INSERT,UPDATE | full DDL/DML | no table DML | no table DML | quota/reconcile/idemp/recovery scoped column grants; PUBLIC none | RLS constrains app/fn owners as policies define |
| `ai_provider_attempts` | t/t | SELECT,INSERT,UPDATE | full | no | no | recovery owner SELECT cols; PUBLIC none | app UPDATE constrained by started->terminal policy |
| `organization_ai_quotas` | t/t | SELECT,INSERT,UPDATE | full | no | no | quota owner SELECT; PUBLIC none | owner/admin policy for writes |
| `organization_usage_counters` | t/t | SELECT only | full | no | no | quota owner SELECT,INSERT,UPDATE(requests,updated_at); PUBLIC none | direct app DML revoked |
| `user_usage_counters` | t/t | SELECT only | full | no | no | quota owner SELECT,INSERT,UPDATE(requests,updated_at); PUBLIC none | direct app DML revoked |
| `ai_quota_audit_events` | t/t | SELECT,INSERT | full | no | no | PUBLIC none | app UPDATE/DELETE revoked |
| `ai_idempotency_records` | t/t | SELECT,INSERT,UPDATE | full | no | no | idemp owner SELECT cols,UPDATE(expires_at),DELETE; PUBLIC none | app DELETE revoked |
| `ai_usage_recovery_audit` | t/t | no privileges | full | no | SELECT | recovery owner INSERT; PUBLIC none | append-only by grants/policy |
| `rate_limit_counters` | no RLS (global) | ALL revoked | full | no | no | ratelimit owner SELECT,INSERT,UPDATE,DELETE; PUBLIC none | definer-only by grants |
| `ai_plan_templates` | no RLS (reference) | SELECT,INSERT,UPDATE,DELETE | full | no | no | PUBLIC none | **F-002 least-privilege gap** |
| `ai_model_prices` | no RLS (reference) | SELECT,INSERT,UPDATE,DELETE | full | no | no | PUBLIC none | **F-002 least-privilege gap** |

No cross-tenant leakage demonstrated in executed tests/spot checks. FORCE RLS on tenant tables confirmed.

## 7. SECURITY DEFINER Audit

| Function | Owner | NOLOGIN | SECURITY DEFINER | search_path | Dynamic SQL | PUBLIC EXECUTE | EXECUTE grant | Key checks | Verdict |
|---|---|---|---:|---|---:|---:|---|---|---|
| `reserve_ai_request_quota` | `proteus_cp5_quota_fn_owner` | yes | yes | `pg_catalog, public` | none | revoked | `proteus_app` | context/membership/role checks; event binding/lock; fixed lock order; subtransaction rollback | PASS WITH LIMITATIONS |
| `consume_rate_limit` | `proteus_cp5_ratelimit_fn_owner` | yes | yes | fixed | none | revoked | `proteus_app` | scope/hash/limit validation; invalid window no write | PASS WITH LIMITATIONS |
| `cleanup_rate_limit_counters` | `proteus_cp5_ratelimit_fn_owner` | yes | yes | fixed | none | revoked | `proteus_maint` | `session_user` maint check; batch bounds; SKIP LOCKED | PASS |
| `cleanup_ai_idempotency_records` | `proteus_cp5_idempotency_fn_owner` | yes | yes | fixed | none | revoked | `proteus_maint` | maint identity; org required; batch bounds; org context set; T1-T6 SQL predicate | PASS WITH LIMITATIONS |
| `reconcile_stale_ai_usage_events` | `proteus_cp5_reconcile_fn_owner` | yes | yes | fixed | none | revoked | `proteus_maint` | maint identity; arg validation; org context; stale 1/2 only | PASS WITH LIMITATIONS |
| `recover_ai_usage_event` | `proteus_cp5_recovery_fn_owner` | yes | yes | fixed | none | revoked | `proteus_operator` | operator identity; input bounds; evidence/transition checks; audit in same tx | PASS WITH CONDITIONS (F-001) |

All inspected functions are schema-qualified with no dynamic SQL. `session_user` used for maint/operator identity checks where specified.

## 8. Concurrency and Transaction Assessment

| Guarantee | Status | Rationale |
|---|---|---|
| Quota reserve atomic multi-counter + rollback | PARTIALLY VERIFIED | Subtransaction rollback on exhaustion; admit/idempotent/exhaust smoke tested; no concurrent N-race test. |
| Reserve event binding / FOR UPDATE | VERIFIED (static + smoke) | SQL locks event row; idempotent already_reserved. |
| Rate-limit atomic upsert | PARTIALLY VERIFIED | Single CTE upsert; smoke test only. |
| Multi-tier rate-limit rollback | DEFERRED — LATER CHECKPOINT | CP5.5/API integration scope. |
| Reconciliation SKIP LOCKED/idempotent | PARTIALLY VERIFIED (static) | No concurrent worker race test. |
| Recovery vs reconciliation races | NOT VERIFIED | No race test. |
| Idempotency 20-case matrix (Spec §3.9.1) | DEFERRED — LATER CHECKPOINT | Requires CP5.2/4 admission orchestration. |
| Cleanup vs active ops | NOT VERIFIED | No race test. |

Unverified CP5.1 DB-level concurrency items are acceptance-relevant caveats; they should be addressed before production reliance on enforcement and before/with CP5.2+ gates.

## 9. Migration and Bootstrap Assessment

- **Fresh install**: bootstrap + `alembic upgrade head` on disposable DB evidenced by CP5.1 report and consistent with migration/script review.
- **Upgrade from 0005**: disposable 0005->head succeeded; representative orgs preserved; quota backfill exact/idempotent. CP1-CP4 PG regressions pass.
- **Existing Docker volumes**: init scripts mount into `/docker-entrypoint-initdb.d` and run only on empty data volume (compose comment). `02_cp5_roles.sh` documents manual rerun for existing installations - required operational step.
- **Downgrade**: disposable downgrade removed CP5 tables/functions only; CP5 cluster roles retained (bootstrap-managed), intentional/documented. No persistent DB downgrade executed.

## 10. Test Evidence Assessment

| Test | Reported | Independently executed | Assessment |
|---|---:|---:|---|
| CP5.1 foundation | 13 passed | **13 passed (5.25s)** | Covers key G1-G4 and smoke definer behavior; not exhaustive. |
| CP1-CP4 PG regressions | 17 passed | **17 passed (10.80s)** | Relevant and passing. |
| Full pytest suite | 226 passed, 1 warning | Not fully rerun | Warning appears non-CP5.1 (asyncio teardown unraisable); not blocking. |
| Fresh/upgrade/downgrade/bootstrap rerun | Passed | Not fully rerun; inspected + experiments support viability | Prior evidence acceptable with caveats. |

Coverage gap: tests prove core happy paths, not exhaustive security/concurrency matrices.

## 11. Security Findings

| ID | Severity | File / Lines | Spec Ref | Root cause | Impact | Evidence | Remediation | Blocks CP5.1? |
|---|---|---|---|---|---|---|---|---|
| F-001 | MEDIUM | `migrations/versions/0006_ai_usage_quotas_rate_limits.py:782-787` | §10.1.5, §28.4 | Recovery SELECT broadened to finalized succeeded/failed; narrower GUC-scoped alternative exists | Recovery fn owner can SELECT all finalized succeeded/failed `ai_usage_events` rows under RLS (column grants limited; role NOLOGIN). Spec RLS guarantee deviated. | Disposable PG16 repro: narrow fails, broad succeeds, GUC-scoped narrow succeeds. | Narrow policy to states 4/6 OR recovery-event GUC bound to `p_event_id` set by function; add regression test; or obtain explicit owner acceptance. | **Yes (condition)** |
| F-002 | LOW | `migrations/versions/0006_ai_usage_quotas_rate_limits.py:366-389` and privilege defaults | §10.2 | Default app DML retained on reference tables | `proteus_app` can write `ai_plan_templates`/`ai_model_prices`; least-privilege gap, no tenant RLS impact. | Grant matrix shows app INSERT/UPDATE/DELETE. | Revoke app writes, grant SELECT only. | No (recommended) |
| F-003 | LOW | `tests/test_cp51_database_foundation.py` | §31 G21/G22/G5 | Missing exhaustive grant/policy matrix and concurrency coverage | Unverified edges may regress. | Test inspection. | Add matrix/concurrency tests before/with CP5.2. | No (track) |

## 12. G1–G26 Acceptance Matrix

| Gate | CP5.1 applicability | Evidence | Gaps | Status |
|---|---|---|---|---|
| G1 | Yes | bootstrap/migration/ownership transfer; disposable fresh/upgrade/downgrade evidence | existing-volume ops; production-representative run | PASS WITH LIMITATIONS |
| G2 | Yes | backfill/atomic init tests and upgrade evidence | none material | PASS |
| G3 | Yes | FORCE RLS, cross-tenant, owner FORCE RLS checks | not exhaustive | PASS WITH LIMITATIONS |
| G4 | Yes | role separation/execute grants/identity checks | F-001 deviation; full grant diff artifact missing | PASS WITH CONDITIONS |
| G5 | Partial | reserve definer checks | no concurrent last-unit/membership rejection matrix | NOT VERIFIED — CP5.1 GAP |
| G6 | CP5.2 | n/a | admission tx integration | DEFERRED |
| G7 | CP5.2 | DB exhaustion smoke only | HTTP 429 contract | DEFERRED |
| G8 | CP5.2/4 | schema decision present | 20-case PG16 matrix not run | DEFERRED / NOT EXECUTED |
| G9 | CP5.2/4 | schema/checks | runtime | DEFERRED |
| G10 | CP5.2/4 | n/a | runtime retries | DEFERRED |
| G11 | CP5.5 | consume smoke | multi-process shared | NOT VERIFIED |
| G12 | CP5.5 | n/a | multi-tier rollback | DEFERRED |
| G13 | CP5.5+ | n/a | emergency/fail-closed config | DEFERRED |
| G14 | Partial | app counter DML revoked, bounded cleanup definer | no race proof | PASS WITH LIMITATIONS |
| G15 | CP5.2 | n/a | marker before provider I/O | DEFERRED |
| G16 | Partial | recovery function/audit smoke pass | full transition matrix; F-001 | PASS WITH CONDITIONS |
| G17 | CP5.2+ | schema supports | runtime accounting | DEFERRED |
| G18 | CP5.6 | n/a | API authz | DEFERRED |
| G19 | CP5.6/4 | n/a | API contracts | DEFERRED |
| G20 | Yes | 17 CP1-CP4 PG passed independently | full suite not rerun | PASS WITH LIMITATIONS |
| G21 | Yes | actual-role tests executed | not exhaustive | PASS WITH LIMITATIONS |
| G22 | Yes | PUBLIC/role execute spot checks pass | exhaustive matrix missing | PASS WITH LIMITATIONS |
| G23 | CP5.8 | n/a | metrics labels | DEFERRED |
| G24 | CP5.5+ | n/a | proxy trust/emergency gauge | DEFERRED |
| G25 | CP5.3+ | n/a | maintenance timeouts | DEFERRED |
| G26 | CP5.2+ | n/a | startup config validation | DEFERRED |

## 13. Required Remediations / Conditions

Before CP5.2 owner authorization:

1. **C-001 (MEDIUM, F-001, blocking condition)**: Resolve recovery SELECT RLS deviation. Implement narrower GUC-scoped per-event SELECT policy (demonstrated viable) with regression test, or obtain explicit owner acceptance documenting why broader finalized-row SELECT by recovery fn owner is acceptable. Do not claim Spec §10.1.5/§28.4 SELECT guarantee satisfied while broad policy remains.
2. **C-002 (LOW, F-002, recommended)**: Revoke `proteus_app` write privileges on `ai_plan_templates` and `ai_model_prices`; grant SELECT only, consistent with §10.2.
3. **C-003 (Process)**: Document/execute existing-volume bootstrap procedure (`02_cp5_roles.sh`) as required pre-0006 upgrade step for non-empty Docker volumes/installations.

## 14. Final Independent Acceptance Recommendation

**B — ACCEPT CP5.1 WITH CONDITIONS.**

CP5.1 is substantially complete with core DB foundation/security primitives in place and independent confirmation of key tests. CP5.2 should **not** begin until C-001 is resolved and owner dispositioned C-002/C-003. Owner authorization remains required.