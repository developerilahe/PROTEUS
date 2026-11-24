# CP5.1 Formal Closure, Owner Decisions & CP5.2 Readiness

**Date:** 2026-11-23  
**Decision:** **CP5.1 — PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED**

## 1. Executive summary

The project owner's explicit instructions accept FCR-001, track FCR-002 through final product acceptance, and carry FCR-003 into the assigned future checkpoints. This record executes that documentation-only decision. It closes CP5.1, not CP5 as a whole, and does not declare production readiness or authorize CP5.2.

The final independent review recommended **B — RECOMMEND CLOSURE WITH CONDITIONS**. Its GUC-scoped recovery policy remains present. One known subsequent change is explicitly included in this closure baseline: the owner separately authorized correction of forbidden state 4→5 recovery. That correction was reproduced failing on PostgreSQL 16, implemented, and validated with 22 passing CP5.1 tests and 17 passing CP1–CP4 PostgreSQL regressions. It is not represented as having been covered by the earlier independent review. No further material source discrepancy was identified in this closure comparison.

## 2. Repository baseline and preservation

- Branch: `main`.
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`.
- `alembic heads`: `0006_ai_usage_quotas_rate_limits (head)`.
- CP5.1 migration, test module, bootstrap and deployment README are present.
- Preflight status, before this documentation completion:

```text
 M db/models.py
 M deploy/dev/.env.example
 M deploy/dev/README.md
 M docker-compose.dev.yml
 M docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md
 M tenancy/service.py
?? deploy/dev/init/02_cp5_roles.sh
?? docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md
?? docs/architecture/CP5_IMPLEMENTATION_SPEC.md
?? docs/validation/CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md
?? docs/validation/CP5_1_FINAL_INDEPENDENT_CLOSURE_REVIEW.md
?? docs/validation/CP5_1_INDEPENDENT_ACCEPTANCE_REVIEW.md
?? docs/validation/CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md
?? docs/validation/CP5_FINAL_CHANGE_LEDGER.md
?? docs/validation/CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md
?? docs/validation/CP5_FINAL_IMPLEMENTATION_READINESS_REPORT.md
?? docs/validation/CP5_REVISION_3_DESIGN_REVIEW_REPORT.md
?? docs/validation/CP5_REVISION_4_DESIGN_REVIEW_REPORT.md
?? docs/validation/CP5_REVISION_5_DESIGN_REVIEW_REPORT.md
?? docs/validation/CP5_REVISION_6_DESIGN_REVIEW_REPORT.md
?? docs/validation/CP5_REVISION_7_CHANGE_LEDGER.md
?? docs/validation/CP5_REVISION_7_DESIGN_REVIEW_REPORT.md
?? docs/validation/CP5_REVISION_8_DESIGN_REVIEW_REPORT.md
?? migrations/versions/0006_ai_usage_quotas_rate_limits.py
?? tests/test_cp51_database_foundation.py
```

Existing work is preserved. No commit, push, reset, stash, clean or checkout; no database operation or application/migration/test/bootstrap/infrastructure edit in this closure task. The earlier authorized fix remains in the working tree.

The tracked implementation delta remains CP5.1 models/bootstrap/config/quota initialization. `persistence/` contains its existing `__init__.py`, `config.py`, `deps.py`, `routes.py`, `service.py`; the planned CP5.2 `persistence/ai_usage.py` is absent. No CP5.2 provider/ledger integration was started in this work. This is a repository/work-scope observation, not a claim about other external branches or deployments.

## 3. Implementation summary

CP5.1 provides migration 0006 after 0005; 11 CP5 tables including usage events, provider attempts, quota/counter/idempotency/audit/reference/global rate-limit data; eight FORCE-RLS tenant tables; separate privileged role provisioning; five NOLOGIN definer owners and six SECURITY DEFINER functions; restricted execution/table grants; free-plan seed and existing-org backfill; atomic personal/shared organization quota initialization.

Bootstrap resides in `deploy/dev/init/02_cp5_roles.sh`. Existing-volume installation requires privileged bootstrap before Alembic; Docker entrypoint scripts do not rerun on an initialized volume. Deployment instructions are in `deploy/dev/README.md`. Reference tables retain app SELECT while app INSERT/UPDATE/DELETE/TRUNCATE are revoked.

## 4. Independent review history and evidence precedence

| Record | Historical conclusion |
|---|---|
| [Implementation report](CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md) | PASS WITH LIMITATIONS; initial 13-test foundation evidence |
| [Independent acceptance review](CP5_1_INDEPENDENT_ACCEPTANCE_REVIEW.md) | B — ACCEPT WITH CONDITIONS; F-001/F-002/F-003 |
| [Targeted remediation report](CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md) | PASS WITH LIMITATIONS; narrowed recovery SELECT, reference revokes, operational docs and added tests |
| [Final independent closure review](CP5_1_FINAL_INDEPENDENT_CLOSURE_REVIEW.md) | B — RECOMMEND CLOSURE WITH CONDITIONS; FCR-001/FCR-002/FCR-003 |
| Subsequent owner-authorized transition correction (conversation and retained test logs) | Reproduced forbidden 4→5, added guard and regression; 22 foundation / 17 PG regression tests passed |

Historical reports remain unchanged. This record applies owner decisions and adds subsequent evidence; it does not retroactively amend their test counts. The independent review's environmental-root-cause claim is not adopted: browser-cleanup root cause remains unconfirmed. Its broad CP5.2 scheduling labels are resolved against authoritative Spec §30 in the progress register.

## 5. FCR-001 owner disposition and final source comparison

**ACCEPTED — documented narrowly scoped recovery SELECT deviation.**

Source comparison confirms:

- Migration `0006_ai_usage_quotas_rate_limits.py:782–797`: SELECT permits state 4/6 or the GUC-named event; UPDATE retains state 4/6 USING and finalized succeeded/failed WITH CHECK.
- Function at `:1228` remains SECURITY DEFINER with `search_path=pg_catalog, public`; `:1243` checks `session_user='proteus_operator'`; `:1256` uses transaction-local `set_config`.
- `:1258–1273` locks the target and rejects non-recoverable states, with the reviewed fallback SELECT for status disambiguation.
- `:1275–1277` is the known, separately authorized addition rejecting state 4 with a non-success target. Evidence lookup, event update and audit INSERT remain in the same function/transaction.
- Ownership transfer, PUBLIC revoke and operator EXECUTE grant remain at `:1339`, `:1395`, `:1425`.

Spec §10.1.5 and §28.4 now explain PG16 post-update SELECT visibility, rejection of broad finalized-row visibility, and acceptance of the per-event GUC. Custom GUCs are user-settable: authorization is independently enforced. Transaction-local is not function-call-local; rejected calls may leave the setting until transaction end, and existing session values can be restored. The definer overwrites its target each call.

NOLOGIN does not exclude privileged SET ROLE: the migration owner holds the approved ownership-transfer memberships. The trust boundary excludes migration/bootstrap administrators; runtime app/operator/maintenance roles do not gain those privileges from the GUC. Neither FORCE RLS nor the GUC substitutes for function-level evidence and source→target validation.

### Subsequent 4→5 correction evidence

`test_recovery_rejects_state_four_to_failed_with_durable_failure_evidence` constructs state 4 with committed success and failed-attempt evidence. Before correction, actual operator execution returned `recovered`, failing the expected `rejected_transition` assertion. After the explicit source/target guard, the test passes and asserts exact event preservation and zero audit rows.

The corrected function SQL was extracted from migration source and applied only to the disposable test database for validation. This was not a new production deployment, a migration 0007, or a new fresh-install/downgrade run. The policy acceptance is unchanged; the correction enforces the existing §5.3.3/§28.4 prohibition rather than redesigning it.

## 6. FCR-002 open defect and owner acceptance

**Tracked, not fixed:** [FUP-QA-001](STAGE_3_FOLLOW_UP_REGISTER.md#fup-qa-001-fcr-002--full-suite-browser-cleanup-instability), LOW / TEST STABILITY.

Affected test: `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`. It observes Playwright/Chromium descendants still alive after service shutdown and its bounded wait. Two independent full runs produced 497 passed / 1 failed / 1 skipped / 2 warnings / 8 subtests; the post-correction run produced 498 passed with the same sole failure.

Exact root cause remains unconfirmed. Passing isolated reruns neither resolve the defect nor prove an environmental cause. The owner accepts it as a non-CP5.1 closure limitation. Inspection-runtime/test-infrastructure maintainers own investigation (named assignee pending owner assignment). It must be remediated before final product acceptance and remains relevant to CP5.8 G20. No test has been disabled, skipped, quarantined or modified by this closure task.

## 7. FCR-003 deferred acceptance requirements

The canonical carry-forward register is [PHASE_4_PROGRESS.md — FCR-003](PHASE_4_PROGRESS.md#fcr-003--deferred-gate-register). It records each G1–G26 remaining evidence obligation, checkpoint, DEFERRED / NOT EXECUTED status and future acceptance blocking effect.

Key assignments follow Spec §30:

- CP5.2: marker-before-I/O, ledger/finalization, durable outcome/recovery/reconciliation, pricing/partial metadata; timing configuration and maintenance invocation safety.
- CP5.3: quota admission, org/user concurrency and membership rejection, transaction rollback, quota response behavior.
- CP5.4: complete 20-case idempotency matrix, fresh-transaction retry, expiry and cleanup/reservation/reconciliation races.
- CP5.5: shared multi-instance limiting, multi-tier rollback, window/timezone/configuration tests, rate cleanup, emergency/proxy behavior.
- CP5.6: complete API authz/HTTP/header/hardening contracts.
- CP5.7: frontend integration, key lifecycle, role visibility and browser/build checks.
- CP5.8: all-gate final security, observability and regression validation, not permission to postpone earlier checkpoint requirements.

Existing two-contender tests are useful but do not prove deterministic lock overlap, N-way or multi-process correctness. The quota rejection test explicitly rolls back its caller transaction and does not alone establish internal rollback under every rejection path. Audit happy-path counts are not failure-injection proof. Same-connection pooled GUC behavior, audit-failure atomicity and complete effective grant/policy matrices remain listed for integration/final security validation.

## 8. PostgreSQL migration and security verification summary

Evidence inherited from implementation/remediation/independent reports: disposable PG16 fresh and 0005→0006 migrations, bootstrap reruns, quota backfill, eight FORCE-RLS tables, owner/EXECUTE/search-path checks, reference write denial, and disposable downgrade retaining bootstrap-managed cluster roles.

The final independent review did not rerun every migration path or every effective-access matrix entry. Historical scratch migration checks initially omitted CP1 default privileges; later checks confirmed reference SELECT with proper defaults. These are evidence limitations, not complete fresh-deployment certification. Post-correction tests validated the source-derived recovery function on the disposable database; no fresh migration/downgrade was rerun for this documentation closure.

Deployment must apply the final 0006 source with prerequisites. Do not assume that editing an already-applied migration updates a database. Any deployed older 0006 requires a separately reviewed compatibility/deployment action; this task has no evidence of a production CP5 deployment and performs none.

## 9. Regression test evidence

All following results are previously executed evidence, **not new test runs in this documentation task**.

| Command / phase | Result |
|---|---|
| Final independent `pytest tests/test_cp51_database_foundation.py -q` | 21 passed, 7.45 s |
| Final independent CP1–CP4 PostgreSQL regressions | 17 passed, 10.78 s |
| Final independent `pytest -q`, two sequential runs | Each 497 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests; 111.72 s / 108.19 s |
| Pre-fix new 4→5 test, real PG16 | 1 failed, 21 deselected: actual `recovered`, expected `rejected_transition` |
| Post-fix `pytest tests/test_cp51_database_foundation.py -q` | **22 passed**, 7.87 s |
| Post-fix `pytest tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q` | **17 passed**, 10.15 s |
| Post-fix `pytest -q` | **498 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests**, 111.39 s; FUP-QA-001 is sole failure |

Post-fix logs: `C:\Users\hm\AppData\Local\Temp\opencode\cp51_transition_foundation.log`, `cp51_transition_regression.log`, `cp51_transition_full.log`. These are local retained evidence, not permanent repository artifacts. The independent review also records an overlapping shared-database test run with errors followed by a clean sequential rerun; it is not clean-run evidence. Prior six CP5.1 full-suite failures were not reproduced in controlled sequential review runs; their original cause remains unknown.

There is no clean full-suite PASS claim. No credentials are included here.

## 10. Remaining limitations

1. FUP-QA-001 open; subprocess teardown warnings remain; full suite is not entirely green.
2. FCR-003 full integration/concurrency/fault-injection matrices remain unexecuted.
3. Privilege/policy catalog inspection is not exhaustive runtime verification.
4. The final independent review predates the authorized transition correction; subsequent regression evidence is recorded separately, without inventing a new independent audit.
5. Bootstrap/deployment and privileged role-assumption boundaries remain operational responsibilities.
6. Historical design-only status text remains in architecture/spec outside the narrowly permitted recovery wording changes. Current checkpoint status is maintained by the progress tracker and this record.

## 11. Explicit scope exclusions

No CP5.2–CP5.8 implementation, provider adapter, ledger service, new endpoint, frontend, infrastructure, Redis, billing or CP6 work. No production/persistent database modification, test suppression, dependency change or Git publication. Earlier validation reports remain historical evidence.

## 12. Formal closure decision

**CP5.1 — PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED**

Authority: the project owner's explicit acceptance of FCR-001, tracking disposition of FCR-002 and carry-forward disposition of FCR-003, renewed after the separately authorized 4→5 fix and its reported results. No additional unexplained material implementation difference was found in the closure comparison.

This is checkpoint documentation closure, not production readiness, final product acceptance, or a claim that every CP5 gate passed.

## 13. CP5.2 documentation-only readiness

| Dependency | Basis / readiness |
|---|---|
| Migration 0006, event and attempt schema | Present; constraints and schema evidence in CP5.1 records. Final source includes authorized transition guard. |
| Existing-org quota initialization | Backfill plus personal/shared in-transaction initialization present; PG regression evidence available. |
| Required RLS and definers | Eight tenant tables and six functions present; accepted GUC policy and execution boundaries documented. |
| Approved state machine | Spec §5.3.1/§5.3.3 and §28; state 4→5 forbidden and regression-tested. |
| Marker before provider I/O | Spec §5.3.2 defines marker+attempt transaction and commit prerequisite. Runtime implementation/testing belongs to CP5.2, not already complete. |
| Timeout/configuration | Spec §26: default 2×12+2=26 s < 28 s abort; grace 120 s; consistent TTL floor. Legacy 30 s timeout must be replaced/rejected as specified during implementation; startup matrix is not yet executed. |
| Existing CP1–CP4 behavior | 17 PG regressions pass; full-suite limitation tracked, response-shape compatibility remains an integration obligation. |

**Ready for an owner-authorized CP5.2 implementation task.** No unresolved CP5.1 dependency identified that prevents beginning that work after authorization. Runtime requirements and tests in the table are CP5.2 deliverables, not completed capabilities. Authorization must confirm the §26 timing/configuration contract and CP5.2 scope; it must not implicitly authorize CP5.3–CP5.8.

**Next action:** owner explicitly authorizes CP5.2 — Usage ledger and accounting state machine, scoped to Spec §30 and its assigned gates. Until then: **CP5.2 NOT STARTED — PENDING OWNER AUTHORIZATION**.
