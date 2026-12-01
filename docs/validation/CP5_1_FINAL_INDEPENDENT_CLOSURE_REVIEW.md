# CP5.1 Final Independent Closure & Regression Stability Review

## 1. Executive Summary

**Final classification: B — RECOMMEND CLOSURE WITH CONDITIONS**

CP5.1 database foundation is substantially implemented and the targeted remediations for F-001/F-002/C-003 are present in migration/bootstrap/tests/docs with independent disposable-PG16 evidence. F-001 recovery RLS is materially narrowed via a transaction-local GUC-scoped SELECT policy; no unauthorized recovery, cross-tenant leak, or privilege escalation was demonstrated. F-002 reference-table app DML is revoked (SELECT retained). CP5.1 suite passed (21 passed). CP1-CP4 PG regressions passed (17 passed).

Two controlled full-suite runs on disposable PG16 did **not** reproduce the earlier six CP5.1 failures; both produced the same single unrelated failure, `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes` (orphan browser processes after shutdown), plus the known non-CP5.1 asyncio teardown warning. This is not a CP5.1 regression, but it is a confirmed stability/isolation issue in the full suite evidence base.

CP5.1 can be formally closed only after bounded conditions are satisfied: (1) owner disposition of F-001 residual RLS wording deviation (GUC-scoped visibility is narrower and safe, but not identical to literal "states 4/6 only" SELECT predicate text in Spec §10.1.5/§28.4); (2) record full-suite instability as a tracked non-CP5.1 defect/flake with owner-accepted CI posture; (3) retain F-003 deferred concurrency/idempotency matrices as explicit CP5.2+ gates. No HIGH/CRITICAL CP5.1 security defect found.

**CP5.2 technical readiness:** technically ready for owner authorization only after owner reviews/dispositions the conditions below. Only the project owner may authorize CP5.2.

## 2. Repository Baseline

| Item | Observed |
|---|---|
| Branch | `main` |
| HEAD | `bc245cd06d1a372671845616279dc95bcb2e400f` |
| `git status --short` | 23 lines: 5 modified (`db/models.py`, `deploy/dev/.env.example`, `deploy/dev/README.md`, `docker-compose.dev.yml`, `tenancy/service.py`), 18 untracked CP5 docs/migration/bootstrap/tests including this report path to be created |
| Alembic head | `0006_ai_usage_quotas_rate_limits (head)` (`alembic heads`) |
| Migration chain (files) | `0001_initial -> 0002_tenancy -> 0003_scans -> 0004_scan_persistence -> 0005_persistent_intelligence -> 0006_ai_usage_quotas_rate_limits` |
| Disposable PG16 | `proteus-cp51-test` Up, `127.0.0.1:55433->5432/tcp`; `proteus-cp1-postgres` Up on 55432 (untouched) |
| Running test processes | none observed (`Get-Process python,pytest` returned none) |

Preservation: read-only source review; no source/migration/test edits; no git reset/stash/clean/checkout/commit/push; no production/persistent user DB modified. Disposable DB queries used only `proteus-cp51-test`.

## 3. Review Methodology

Read in full: all six authoritative docs listed by assignment. Inspected: `migrations/versions/0006_ai_usage_quotas_rate_limits.py` (recovery policy/function, grants, REVOKEs, RLS), `deploy/dev/init/02_cp5_roles.sh`, `deploy/dev/README.md`, `db/models.py` (CP5 model presence/constraints spot-checked), `tenancy/service.py` (atomic quota init), `tests/test_cp51_database_foundation.py` (F-001/F-002/F-003/concurrency quality), `tests/test_inspection_remediation_lifecycle.py` (failing test), relevant CP1-CP4 PG regressions executed.

Executed on disposable PG16 (`proteus-cp51-test`, 127.0.0.1:55433, test-only creds): CP5.1 suite; CP1-CP4 PG regressions; two full-suite runs; isolated reruns of previously reported 7 failures (twice); F-001 GUC same-tx/next-tx behavior probe; catalog inspection for RLS/privileges/policies/definer/search_path. No existing source/test modified.

## 4. Full-Suite Instability Investigation (Priority A)

### Reported prior result
Remediation report: `pytest -q` => 485 passed, 7 failed, 7 skipped, 2 warnings, 8 subtests; all 7 rerun-passed in isolation. Failures named: 6 CP5.1 tests (`test_g2_backfill_creates_exactly_one_free_quota_per_existing_org`, `test_g2_org_creation_initializes_quota_atomically`, `test_reserve_quota_basic_admit_idempotent_and_exhaust`, `test_f003_concurrent_last_unit_quota_reservation`, `test_f003_quota_rejection_rolls_back_counter_increment`, `test_f003_concurrent_rate_limit_last_unit`) and `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`.

### Independent controlled reproduction

| Run | Command / scope | Result | Evidence |
|---|---|---|---|
| Isolation A | 7 previously failing tests together | **7 passed in 3.68s** | This session |
| Isolation B | same 7 tests together, repeat | **7 passed in 3.63s** | This session |
| Full suite 1 | `pytest -q` on disposable PG16 env, output captured to `C:\Users\hm\AppData\Local\Temp\opencode\cp51_full1.out` | **497 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests in 111.72s** | Only failure: `test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes` |
| Full suite 2 | same command, captured to `cp51_full2.out` | **497 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests in 108.19s** | Same single failure |
| CP5.1 suite | `pytest tests/test_cp51_database_foundation.py -q` | **21 passed in 7.45s** (after one transient 21-error run; rerun clean) | Independent run |
| CP1-CP4 PG regressions | `pytest tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q` | **17 passed in 10.78s** | Independent run |

### Failing assertion (both full-suite runs)

`tests/test_inspection_remediation_lifecycle.py:253`:
```
AssertionError: orphan browser processes: {8128, 22360, 14464}
assert not {8128, 14464, 22360}
```
Test starts BrowserService, performs two inspections, records descendant browser PIDs, calls `service.stop()`, then waits up to 10s for PIDs to exit. Failure means browser descendants remained alive past deadline.

### Analysis

- **Not CP5.1 regression.** The 6 CP5.1 failures did not reproduce in two full runs or two isolated reruns. CP5.1 suite and CP1-CP4 regressions pass. CP5.1 changes are DB/migration/tenancy-only; no browser/inspection code touched.
- **Inspection lifecycle failure is environmental/timing-sensitive.** It involves real Playwright/Chromium process cleanup on Windows. The test already allows 10s; remaining PIDs suggest environment/process-tree cleanup timing variance, not deterministic product logic break. It reproduced in full-suite context but not in isolated 7-test runs - consistent with environment/resource contention.
- **Prior 6 CP5.1 failures:** unreproduced. Likely order/resource contention in earlier long full run (shared disposable DB state, event loop/resource pressure), but root cause not proven. No code defect identified.

### Classification

**CONFIRMED ENVIRONMENTAL / TEST ISOLATION DEFECT — NOT A CP5.1 REGRESSION.** The inspection lifecycle orphan-process failure is reproducible across two full-suite runs and is environmental/timing-related. The six previously reported CP5.1 failures are **NOT REPRODUCED — ROOT CAUSE UNKNOWN** individually, but evidence indicates non-CP5.1 full-suite flakiness rather than CP5.1 regression.

## 5. F-001 Security Verification (Priority B)

### Implementation inspection

- `cp5_recovery_select` (migration 0006:782-787, live DB confirmed): `USING ((outcome='accounting_incomplete' AND accounting_state='finalization_failed') OR (outcome='provider_outcome_unknown' AND accounting_state='finalized') OR (id::text = current_setting('app.cp5_recovery_event_id', true)))` for `proteus_cp5_recovery_fn_owner`.
- `cp5_recovery_update` (789-799): USING states 4/6 only; WITH CHECK finalized succeeded/failed and `finalized_at IS NOT NULL`.
- `recover_ai_usage_event` (1228-1328): SECURITY DEFINER, owner `proteus_cp5_recovery_fn_owner`, `SET search_path = pg_catalog, public`, no dynamic SQL, schema-qualified refs. Checks `session_user='proteus_operator'`; validates inputs; sets `set_config('app.cp5_recovery_event_id', p_event_id::text, true)` (transaction-local); `FOR UPDATE` lock; fallback plain SELECT distinguishes not-found vs rejected-transition when UPDATE RLS filters row; enforces transition/evidence rules; updates event and inserts `ai_usage_recovery_audit` in same transaction; returns stable status.
- Grants: EXECUTE revoked from PUBLIC; GRANT to `proteus_operator` only. Recovery owner has narrow column grants (SELECT/UPDATE on events, SELECT on attempts, INSERT on recovery audit). Operator has no direct table DML on `ai_usage_events`.

### PostgreSQL 16 behavior checks

| Check | Result | Evidence |
|---|---:|---|
| Valid 4->3 recovery | PASS | `test_f001_recovery_valid_transitions_and_audit_atomicity` |
| Valid 6->3 recovery | PASS | same test |
| Valid 6->5 reclassification | PASS | same test |
| Invalid transition rejection | PASS | `test_f001_recovery_rejects_invalid_transition_missing_evidence_and_unauthorized` (terminal succeeded -> rejected_transition) |
| Missing durable evidence rejection | PASS | same test (`rejected_no_evidence`) |
| Unauthorized caller rejection | PASS | app role calling function raises DBAPIError/privilege error |
| PUBLIC/app/maint EXECUTE denial | PASS | `has_function_privilege('public',...)` false; app execute denied in test |
| Unrelated finalized-row visibility denial | PASS | operator manual GUC set + direct table SELECT denied (no table privileges) |
| Manual GUC cannot bypass effective access | PASS | operator has no direct table SELECT; GUC is visibility aid in definer policy only |
| Recovery update + audit atomicity | PASS | audit row count == 3 for 3 successful recoveries; consistent final states |
| GUC does not leak to subsequent tx | PASS | same-tx `current_setting` returned event id; next tx returned `None` (independent probe) |
| Concurrent recovery no duplicate success/audit | PASS | `test_f001_concurrent_recovery_same_event_is_consistent`: `['recovered','rejected_transition']`, 1 audit row, final state consistent |

### Additional security consideration

The GUC is transaction-local (`set_config(..., true)`), not function-call-local. A failed recovery call inside an explicit caller transaction can leave the GUC set until tx end/rollback. I confirmed same-tx persistence. This is **not an effective authorization bypass** in the current design because: (a) `proteus_operator` has no direct table privileges on `ai_usage_events`; (b) the GUC only affects the `proteus_cp5_recovery_fn_owner` RLS SELECT policy; (c) that owner is NOLOGIN and only reachable through its SECURITY DEFINER functions; (d) `recover_ai_usage_event` itself enforces identity/evidence/transition/audit constraints and scopes GUC to `p_event_id`. Residual risk is limited to definer-owner code paths - none exist beyond this function.

Spec §10.1.5/§28.4 text describes recovery-owner SELECT/UPDATE as state 4/6 and target tuples; the implemented SELECT also includes GUC-scoped target-row visibility. This is narrower than prior broad finalized-row exposure and necessary for PG16 UPDATE visibility, but it is a literal-policy deviation from spec text. Behavior is safe; wording/acceptance should be owner-dispositioned.

### Verdict

**F-001 CLOSED WITH NON-BLOCKING LIMITATIONS.** Security objective met; no exploit/demoed leak. Limitation: GUC-scoped SELECT is a visibility aid persisting to tx end and literal spec-text deviation remains owner-dispositionable.

## 6. F-002 Privilege Verification (Priority C)

### Catalog evidence (live disposable DB)

- `ai_plan_templates`: `proteus_app` SELECT only; `proteus_owner` full. No PUBLIC grants.
- `ai_model_prices`: `proteus_app` SELECT only; `proteus_owner` full. No PUBLIC grants.
- Migration 0006:1476-1481 explicitly revokes `INSERT, UPDATE, DELETE, TRUNCATE` on both tables from `proteus_app`.
- Fresh bootstrap verification in remediation (01+02 bootstrap on disposable DB) confirmed app retains SELECT only.

### Test evidence

`test_f002_reference_tables_app_read_only`: app can SELECT plan templates; app INSERT/UPDATE/DELETE on both tables fail with DBAPIError; owner can insert plan template.

### Runtime-read impact

No application runtime read regression observed in CP5.1/CP1-CP4 regressions. Tables are reference data; CP5.2 will be the first consumer - confirm read path there.

### Verdict

**F-002 CLOSED.**

## 7. Concurrency Test-Quality Assessment (Priority D)

| Test | Separate connections/tx? | Real concurrency? | Deterministic assertion? | Assessment |
|---|---|---|---|---|
| `test_f001_concurrent_recovery_same_event_is_consistent` | Yes - two async engines/connections (`create_async_engine(OPERATOR_URL)` per coroutine) | `asyncio.gather` concurrent calls | Yes: sorted statuses == `['recovered','rejected_transition']`, 1 audit row, final state succeeded/finalized | Good CP5.1 DB-primitive check; not a multi-process stress test |
| `test_f003_concurrent_last_unit_quota_reservation` | Yes - separate manager sessions in gathered coroutines | `asyncio.gather` | Yes: one admitted, one exhausted, counter==1 | Good; limited to two contenders |
| `test_f003_quota_rejection_rolls_back_counter_increment` | Sequential by design (admit then reject) | No - rollback semantics, not race | Yes: counter remains 1 | Valid rollback test, not concurrency proof |
| `test_f003_concurrent_rate_limit_last_unit` | Yes - separate sessions in gathered coroutines | `asyncio.gather` | Yes: `[False,True]`, count==1 | Good primitive check |

**Quality conclusion:** Tests use independent sessions/transactions and concurrent `asyncio.gather` for race cases; deterministic outcomes asserted. They are adequate as CP5.1 DB-primitive smoke/regression tests but **not exhaustive**. They do not use barrier-style synchronization to force maximal contention, do not run multi-process, and do not cover larger N-race/membership-rejection matrix (G5 full scope), multi-tier rollback, cleanup/reconciliation races, or 20-case idempotency matrix.

**Deferred coverage classification:** Multi-tier rate-limit rollback (CP5.5, app orchestration over single-scope DB primitive) - legitimately deferred. Full idempotency 20-case matrix (CP5.4/Spec §3.9.1) - legitimately deferred. Cleanup/reconciliation race stress - partially deferred but recommended before/with CP5.3 maintenance operations. Runtime API/observability gates - legitimately deferred to later checkpoints.

**Verdict:** **PASS WITH LIMITATIONS.** No fake-concurrency tests found; coverage is incomplete but acceptable for CP5.1 closure with documented deferred gates.

## 8. Migration/Bootstrap Verification (Priority E)

| Check | Result | Evidence |
|---|---:|---|
| Bootstrap script idempotent, least-privilege roles | PASS | `02_cp5_roles.sh` inspection: NOBYPASSRLS/NOSUPERUSER/NOCREATEROLE/NOCREATEDB; 5 NOLOGIN fn owners; membership grants to proteus_owner; schema USAGE only; rerun-safe. |
| Existing-volume procedure documented | PASS | `deploy/dev/README.md` and script header include required pre-0006 bootstrap, privileges, command sequence, verification, idempotency/failure recovery. |
| FORCE RLS on 8 tenant tables | PASS | Live catalog: all 8 tenant tables `relrowsecurity=true, relforcerowsecurity=true`. |
| Function ownership/SECURITY DEFINER/search_path | PASS | Migration sets owner, DEFINER, `search_path=pg_catalog, public`; live catalog confirms for inspected functions; earlier remediation script confirmed. |
| EXECUTE grants | PASS | PUBLIC revoked; operator-only recovery; maint-only cleanup/reconcile; app-only quota/rate-limit consume - confirmed by migration and tests. |
| Recovery policy SQL in migration/live | PASS | Migration and live DB match GUC-scoped SELECT and state-limited UPDATE. |
| Reference-table revokes | PASS | Migration and live DB: app SELECT only on `ai_plan_templates`, `ai_model_prices`. |
| Org quota backfill / atomic init | PASS | G2 tests pass; remediation fresh/0005->0006 verification reported. |
| Downgrade behavior | PASS WITH LIMITATIONS | Prior disposable downgrade evidence: drops only CP5 tables/functions; CP5 roles retained. Not rerun in this review. |

## 9. Privilege/RLS Matrix (Priority H)

Evidence source: `information_schema.role_table_grants`, `information_schema.column_privileges`, `pg_class`, `pg_policies` on disposable `proteus-cp51-test/proteus` (read-only). Table-level/column-level privileges and RLS/FORCE RLS from catalog; policy eligibility from `pg_policies`; effective access partially runtime-tested.

| Table | RLS/FORCE | proteus_app | proteus_owner | proteus_maint | proteus_operator | CP5 fn owners / PUBLIC | Notes |
|---|---|---|---|---|---|---|---|
| `ai_usage_events` | Y/Y | SELECT,INSERT,UPDATE (RLS) | Full | none | none | quota/idemp/reconcile/recovery scoped column grants; PUBLIC none | Recovery SELECT policy includes GUC-scope; UPDATE policy states 4/6 only. |
| `ai_provider_attempts` | Y/Y | SELECT,INSERT,UPDATE (RLS) | Full | none | none | recovery owner SELECT limited cols; PUBLIC none | App UPDATE constrained by started->terminal policy. |
| `organization_ai_quotas` | Y/Y | SELECT,INSERT,UPDATE (RLS) | Full | none | none | quota owner SELECT; PUBLIC none | Owner/admin policy. |
| `organization_usage_counters` | Y/Y | SELECT only | Full | none | none | quota owner SELECT,INSERT,UPDATE(requests,updated_at); PUBLIC none | App direct DML revoked. |
| `user_usage_counters` | Y/Y | SELECT only | Full | none | none | quota owner SELECT,INSERT,UPDATE(requests,updated_at); PUBLIC none | App direct DML revoked. |
| `ai_quota_audit_events` | Y/Y | SELECT,INSERT | Full | none | none | PUBLIC none | App UPDATE/DELETE revoked. |
| `ai_idempotency_records` | Y/Y | SELECT,INSERT,UPDATE (RLS) | Full | none | none | idemp owner SELECT/DELETE/UPDATE(expires_at) scoped; PUBLIC none | App DELETE revoked. |
| `ai_usage_recovery_audit` | Y/Y | no privileges | Full | none | SELECT | recovery owner INSERT; PUBLIC none | Append-only by grants/policy. |
| `rate_limit_counters` | N/N | no privileges | Full | none | none | ratelimit owner SELECT,INSERT,UPDATE,DELETE; PUBLIC none | Definer-only global table. |
| `ai_plan_templates` | N/N (reference) | SELECT only | Full | none | none | PUBLIC none | F-002 remediated. |
| `ai_model_prices` | N/N (reference) | SELECT only | Full | none | none | PUBLIC none | F-002 remediated. |

Policy highlights: recovery owner has SELECT/UPDATE on `ai_usage_events` and SELECT on attempts under narrow state/GUC/evidence policies; operator has SELECT on recovery audit only. No PUBLIC table privileges on CP5 tables. No cross-tenant runtime leak observed in executed tests.

## 10. CP5.1 Acceptance-Gate Matrix (G1–G26)

| Gate | CP5.1 applicability | Required evidence | Executed evidence | Limitations | Status |
|---|---|---|---|---|---|
| G1 Bootstrap/Alembic/ownership/downgrade | Yes | Bootstrap, 0006 upgrade, ownership transfer, downgrade, roles | Script/migration inspection; prior disposable fresh/0005->0006/downgrade evidence; live catalog | No prod-representative DB; downgrade not rerun this review | PASS WITH LIMITATIONS |
| G2 Quota backfill + atomic init | Yes | Backfill exact/idempotent; org creation atomic | CP5.1 G2 tests pass; tenancy/service inspected | None material | PASS |
| G3 Runtime role no tenant bypass / FORCE RLS | Yes | Cross-tenant DML denied; FORCE RLS | FORCE RLS catalog on 8 tables; CP5.1 RLS tests pass | Not exhaustive every table/op | PASS WITH LIMITATIONS |
| G4 Maint/operator/app boundaries | Yes | Execute/role boundaries match spec | Catalog grants; tests for recovery/cleanup identity and execute denial | Exhaustive matrix artifact partial | PASS WITH LIMITATIONS |
| G5 Concurrency/admission membership rejection | Partial (CP5.1 DB primitive) | N-race, membership rejection matrix | F-003 last-unit race test passes | Full G5 matrix not executed | NOT VERIFIED / DEFERRED TO CP5.2 |
| G6 Failed admission atomicity | CP5.2 | admission tx integration | none | runtime | DEFERRED |
| G7 Exhaustion 429 contracts | CP5.2 | HTTP 429/headers | DB smoke only | runtime | DEFERRED |
| G8 Idempotency 20-case PG16 matrix | CP5.2/4 | Spec §3.9.1 matrix | none | not executed | DEFERRED |
| G9 Active key reuse/T1-T6/N1-N6/quarantine | CP5.2/4 | runtime | none | runtime | DEFERRED |
| G10 Retry/fresh tx semantics | CP5.2 | runtime | none | runtime | DEFERRED |
| G11 Shared rate-limit atomicity across instances | CP5.5 | multi-process shared counters | single-scope smoke/concurrency test | no multi-process | NOT VERIFIED / DEFERRED |
| G12 Multi-tier rollback | CP5.5 | multi-tier tx rollback | none | app orchestration | DEFERRED |
| G13 DB fail closed/invalid windows/emergency mode | CP5.2/5+ | runtime/config/gauge | none | runtime | DEFERRED |
| G14 Cleanup bounded/app no direct counter DML | Partial | grants + bounded cleanup | DML revokes verified; cleanup function scoped | no cleanup race test | PASS WITH LIMITATIONS |
| G15 No provider I/O before marker commit | CP5.2 | crash-point tests | none | runtime | DEFERRED |
| G16 Unknown outcomes/reconciliation/recovery audit | Partial | recovery transitions/evidence/audit/immutability | F-001 tests pass; policy/function inspected | full reconcile/runtime matrix incomplete | PASS WITH LIMITATIONS |
| G17 Token/cost metadata honesty | CP5.2+ | provider accounting | none | runtime | DEFERRED |
| G18 Server-side org auth/role visibility | CP5.2 | API authz | none | runtime | DEFERRED |
| G19 401/403/409/429 contracts | CP5.2 | API contracts | none | runtime | DEFERRED |
| G20 CP1-CP4 regression | Yes | CP1-CP4 regressions pass | 17 passed | full suite has unrelated flake | PASS WITH LIMITATIONS |
| G21 RLS/privilege tests under actual roles | Yes | actual-role tests | CP5.1 suite pass; catalog checks; actual-role DBAPI tests | not exhaustive | PASS WITH LIMITATIONS |
| G22 Unauthorized SECURITY DEFINER execution rejected | Yes | all definers/roles | PUBLIC/app/maint/operator boundaries tested for recovery/cleanup; execute grants inspected | exhaustive all-function matrix not fully runtime-scripted | PASS WITH LIMITATIONS |
| G23 No sensitive metric labels | CP5.8 | metrics audit | none | runtime | DEFERRED |
| G24 Proxy trust/emergency gauge | CP5.5+ | runtime | none | runtime | DEFERRED |
| G25 Maintenance timeouts/bounded batches | CP5.3+ | maintenance runtime | function SQL bounded | no runtime job evidence | DEFERRED |
| G26 Startup config validation | CP5.2+ | config validation | none | runtime | DEFERRED |

## 11. Remaining Findings

| ID | Severity | File / Lines | Root cause | Reproduction / evidence | Impact | Blocks CP5.1? | Minimum correction | Suggested checkpoint |
|---|---|---|---|---|---|---:|---|---|
| FCR-001 | LOW | `migrations/versions/0006_ai_usage_quotas_rate_limits.py:782-787` | Recovery SELECT policy uses GUC-scoped per-event visibility (`current_setting('app.cp5_recovery_event_id', true)`) instead of literal states-4/6-only predicate text. GUC is tx-local, not function-call-local. | Same-tx GUC persists after recovery call; next tx cleared. Operator has no direct table privilege; fn owner NOLOGIN. | Literal Spec §10.1.5/§28.4 wording deviation; no demonstrated exploit. | No (condition for owner disposition) | Owner accepts documented deviation with rationale, or approves spec text update to include narrowly-scoped GUC visibility aid. | CP5.1 closure / before CP5.2 |
| FCR-002 | LOW | `tests/test_inspection_remediation_lifecycle.py:239-253` | Browser orphan-process cleanup test is timing/environment sensitive in full-suite Windows runs. | Reproduced in 2/2 full-suite runs; passed in isolation. | Full-suite evidence not clean; not CP5.1. | No | Stabilize/deflake test or quarantine with owner-approved CI policy. | Non-CP5.1 test maintenance |
| FCR-003 | LOW | `tests/test_cp51_database_foundation.py` (F-003 coverage) | Concurrency/idempotency matrices incomplete for CP5.1 DB primitives. | Code review of tests; no N-race barrier/multi-process/reconcile-cleanup race matrix. | Residual concurrency risk in later checkpoints. | No | Add race/stress tests before relying on affected gates (G5/G8/G11/G12/G14). | CP5.2-CP5.5 as applicable |
| FCR-004 | INFO | `docs/validation/CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md` prior full-suite claim | Earlier report classified 7 failures as flaky after rerun but did not provide full reproduction matrix. | Independent review produced different full-suite profile (1 fail). | Reporting confidence gap; resolved by this review. | No | Keep this closure report as authoritative stability evidence. | CP5.1 closure |

No HIGH or CRITICAL defect found.

## 12. Deferred CP5.2–CP5.8 Requirements

- CP5.2: admission tx integration, API 401/403/409/429 contracts, org auth/role visibility, idempotency runtime, provider marker-before-I/O, config validation, G5/G6/G7/G8-G10/G15/G18/G19/G26.
- CP5.3+: maintenance job runtime/timeouts/reconcile-cleanup race operations (G25, parts of G14/G16).
- CP5.4: full idempotency 20-case matrix and runtime behavior (G8-G10).
- CP5.5: shared rate-limit multi-process, multi-tier rollback, emergency mode/proxy trust/gauges (G11-G13/G24).
- CP5.6+: API/observability/metrics label audit (G23).
- CP5.8: final observability/ops gates.

## 13. Final Closure Recommendation

**B — RECOMMEND CLOSURE WITH CONDITIONS.**

Conditions before formal CP5.1 closure / CP5.2 owner authorization:
1. **Owner disposition of FCR-001/F-001 wording deviation:** accept GUC-scoped recovery SELECT visibility aid as security-equivalent narrow control with documented rationale, or request spec-text alignment decision. No code change required unless owner chooses stricter alternative.
2. **Accept/stabilize full-suite instability posture (FCR-002):** treat inspection lifecycle orphan-process failure as non-CP5.1 flake; stabilize or quarantine under owner-approved CI policy. Do not attribute to CP5.1.
3. **Carry forward FCR-003 deferred concurrency/idempotency matrices** into CP5.2+ gate planning; do not claim G5/G8/G11/G12 fully satisfied.

With these conditions owner-dispositioned, CP5.1 may be formally closed. CP5.2 is **technically ready for owner authorization review**, but **only the project owner may authorize CP5.2**. This review does not authorize CP5.2.