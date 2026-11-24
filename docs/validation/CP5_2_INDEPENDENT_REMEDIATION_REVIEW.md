# CP5.2 — Independent Remediation Review

**Date:** 2026-11-23  
**Decision: B — ACCEPT REMEDIATION WITH CONDITIONS**  
**Status:** Independent technical re-review complete; eligible for formal owner closure with the conditions below. This report does not close CP5.2 or authorize CP5.3.

## 1. Executive finding

AR-001 and AR-002 are resolved within the reviewed CP5.2 scope. Fresh actual-role assertions confirm tenant-bound event/attempt reads, including the original same-user/revoked-organization case. Fresh timing assertions confirm observed attempt completion precedes fallback and delayed finalization, with duration derived from that captured timestamp. Both original independent defect reproductions also pass.

Migration 0007 passes fresh-install, real-0006 upgrade, and deliberately blocked downgrade checks on disposable PostgreSQL. No new blocking implementation defect was demonstrated.

Acceptance is conditional:

- **AR-003: DOCUMENTED — DEPLOYMENT PENDING.** Command execution, identity separation and bounded reconciliation are verified; recurring scheduling, secrets delivery, inventory automation and monitoring are not operationally verified.
- **AR-004 / FUP-QA-001 remains OPEN.** The full backend is not green. The same registered browser-cleanup test fails; its causal mechanism remains unconfirmed.
- Formal closure must explicitly carry these limitations and the existing deferred-gate register. Production deployment and subsequent checkpoint implementation require their own authorization.

## 2. Authority, scope and preservation

The review used the complete eight-document authority set:

1. `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`
2. `docs/architecture/CP5_IMPLEMENTATION_SPEC.md`
3. `docs/validation/CP5_1_FORMAL_CLOSURE_REPORT.md`
4. `docs/validation/CP5_2_AI_USAGE_LEDGER_IMPLEMENTATION_REPORT.md`
5. `docs/validation/CP5_2_INDEPENDENT_ACCEPTANCE_REVIEW.md`
6. `docs/validation/CP5_2_TARGETED_REMEDIATION_REPORT.md`
7. `deploy/dev/CP5_RECONCILIATION_RUNBOOK.md`
8. `docs/validation/PHASE_4_PROGRESS.md`

The follow-up register was also inspected. Specification §30 governs checkpoint allocation over historical labels. CP5.1 remains formally closed with accepted limitations. The existing AI endpoint session/organization/role/CSRF/Origin prerequisites remain intentional.

Baseline: branch `main`, HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`, source/live revision `0007_cp52_ledger_rls_isolation`, with substantial pre-existing dirty/untracked work. A SHA-256 manifest covered **289 existing repository files**. All 289 remained byte-for-byte unchanged before report creation; final preservation verification is recorded below. This report is the only repository addition by this review. Independent probes and logs reside outside the repository.

Testing used verified container `proteus-cp51-test`, image `postgres:16`, PostgreSQL **16.16**, host port **55433**. The runner independently logged in as app, migration owner, maintenance, operator and superuser. Its socket guard rejects persistent port 55432. No production migration or persistent-database test was performed.

No implementation, repository test, frontend, historical report or tracker was edited. No commit, push, reset, stash, clean or checkout was performed. Provider transport was controlled locally; no live Gemini invocation, authenticated browser validation, scheduler installation or credential provisioning was performed.

## 3. Finding verdicts

| Finding | Verdict | Basis |
|---|---|---|
| AR-001 — HIGH tenant-read isolation | **RESOLVED** | Current-org and active-membership requirements apply to own-user and owner/admin reads; attempts bind to an authorized parent in the same org. Fresh actual-login matrix and original reproduction pass. |
| AR-002 — MEDIUM attempt timing | **RESOLVED** | Aware observed completion captured before fallback/finalization and persisted atomically; fresh transport-boundary/delayed-finalization assertions and original reproduction pass. |
| AR-003 — MEDIUM reconciliation operations | **DOCUMENTED — DEPLOYMENT PENDING** | Adequate bounded operational plan and working CLI; recurring execution/monitoring not installed or demonstrated. |
| AR-004 — LOW / FUP-QA-001 | **OPEN — PRESERVED AND REPRODUCED** | Full-suite browser cleanup failure remains; mandatory before final product acceptance. |
| AR-005 — INFO stale progress | **RESOLVED FOR REMEDIATION STATUS** | Tracker truthfully records remediation awaiting re-review, CP5.2 not closed, CP5.3 not started and retained limitations. This new review intentionally does not update it. |

## 4. AR-001: effective tenant isolation

Source: `migrations/versions/0007_cp52_ledger_rls_isolation.py:22-64`; inherited policies in migration 0006; `tenancy/db_context.py:16-29`.

The event policy requires current organization and an active membership for the current actor. Within that boundary the actor sees own rows, or organization rows as owner/admin. The attempt policy requires the authorized parent event, current organization, matching parent/attempt organization and active membership.

Fresh assertions in external `test_cp52_rereview.py`:

- One actor with active memberships and marked events in A and B sees exactly the selected organization's event and attempt, using actual `proteus_app` login.
- After A membership revocation, legitimate B context sees only B; A context sees nothing. This directly repeats the original vulnerability scenario without relying on the remediation test's assertions.
- Same physical connection, confirmed by backend PID, loses transaction-local context after commit and sees no ledger rows without context.
- Nonexistent organization sees nothing; malformed UUID fails closed with SQLSTATE `22P02`.
- Viewer/member see their own historical rows but not another member's rows; owner/admin see both in the current organization. Viewer history visibility does not authorize AI creation.
- App cannot invoke reconciliation or recovery; maintenance cannot invoke recovery; operator cannot invoke reconciliation. Each denial is an actual call requiring SQLSTATE `42501`.

Freshly executed remediation tests additionally cover the inconsistent parent/org composite FK (`23503`), forbidden app attempt insertion (`42501`), revoked-current-org reads, deletion/update restrictions and FORCE RLS. Existing route tests verify viewer creation denial and uniform cross-org/revoked-membership 404 behavior on both POST routes.

This is effective runtime evidence plus catalog inspection, not a catalog-only policy review. It retains the established trust boundary: transaction-local user/org settings are assigned by trusted backend code; a shared database role is not independently authenticating arbitrary client-supplied GUCs.

## 5. AR-002: attempt completion and accounting

Source: `core/ai_analyst.py:390-446`; `persistence/ai_usage.py:29-38,130-228`.

Known success or known provider failure captures `datetime.now(timezone.utc)` before fallback/finalization. The already-captured value is retained through response parsing and finalization. `_finalize` persists each attempt's timestamp and nonnegative elapsed milliseconds in the same transaction as terminal event state, tokens and price metadata.

Fresh assertions cover:

- Single success, primary-unavailable/fallback-success, and primary-unavailable/fallback-known-failure.
- Each provider invocation observes its committed started attempt through an independent connection.
- Completion is timezone-aware, after the measured transport boundary, before finalization entry, and primary completion is no later than fallback marker start.
- Artificially delayed finalization does not inflate attempt completion/duration. Event finalization occurs later, as expected.
- Persisted duration equals the elapsed milliseconds from the marker timestamp to captured completion.
- Tokens and selected pricing version persist consistently; a known 17/29-token example computes 21 cost micros. Repeated finalization preserves complete attempt rows. Prompt/response sentinel content is absent from those rows.
- Ambiguous transport failure does not permit fallback or fabricate completion.
- Explicit cancellation and a real one-second elapsed attempt timeout both leave a worker thread running. Reconciliation marks the stale event unknown; releasing the late worker does not rewrite the event or fabricate attempt timestamps. Only one provider invocation occurs.
- A deferred PostgreSQL COMMIT-time finalization fault rolls back terminal attempt metadata and leaves the success path `accounting_incomplete`; operator recovery rejects in-memory-only evidence and writes no audit entry.

Remaining boundary: completion is backend-observed time, not a provider-internal timestamp. Start is database-clock time and completion is application-clock time. Distributed clock synchronization/skew, and whole-request latency including database contention, were not certified. A configured 26s provider logical budget does not itself prove an end-to-end HTTP latency bound.

## 6. Critical-area verdicts

| Critical area | Verdict | Freshly executed evidence and scope |
|---|---|---|
| Tenant isolation / G3 | **PASS for CP5.2** | Independent same-actor two-org/revocation/reused-connection and role matrix; remediation FK/DML tests; current catalog. Exhaustive later integration matrix remains deferred. |
| Marker-before-provider / G15 | **PASS** | Independent transport observes committed started attempts; independent deferred marker INSERT COMMIT fault results in zero provider calls and zero attempts. Existing test also asserts no app idle transaction during I/O. |
| Marker lost acknowledgement | **PASS, controlled fault model** | Existing actual-COMMIT-then-exception test retains pending unknown marker without retrying provider execution. This is not a physical network-partition experiment. |
| Atomic finalization / G16 | **PASS** | Independent deferred database fault plus existing event-write failure, retry and incomplete-state tests; no partial terminal attempt persistence. |
| Finalization lost acknowledgement | **PASS, controlled fault model** | Existing COMMIT-then-exception test verifies successful retry without duplicate attempt; repeated finalization leaves timing/metadata unchanged. |
| Terminal immutability / late results | **PASS** | Repeat finalization, mismatched transition rejection, stale reconciliation followed by rejected finalization, and fresh late-thread-after-reconciliation assertions. |
| Concurrency | **PASS for tested races** | Existing row-lock test serializes winner/four finalizers while reconciliation skips locked row; two reconcilers return one total transition; abandonment blocks subsequent marker creation. |
| Recovery and audit | **PASS for CP5.2** | Actual operator calls; durable-evidence rejection; audit-insert failure rolls back recovery; repeat recovery rejects terminal transition; transaction-local recovery GUC clears; audit DELETE denied. Positive recovery tests use controlled seeded durable attempt evidence, not automatic conversion of external logs. |
| Role separation / G4 | **PASS** | Four independent effective permission denials, successful CLI/operator tests, restricted catalog grants and dedicated non-login/non-bypass definer owners. |
| Tokens/prices/privacy / G17 | **PASS for ledger scope** | Existing missing/partial/invalid metadata and price-as-of-start tests plus fresh known cost/version and no-content assertions. No invented provider usage. |
| Maintenance bounds / G25 | **PASS for command** | Actual CLI `batch=1`, isolated org, exit/log assertions; 5s statement/idle timeouts; actual statement cancellation; bounded fresh-transaction deadlock/serialization retries. Deployment remains pending. |
| Timing configuration / G26 | **PASS for CP5.2 subset** | Default/invalid configuration, startup rejection, fallback limits, unknown/cancel/elapsed-timeout probes. Later quota/TTL/rate configuration gates remain deferred. |
| Existing API prerequisites | **PASS** | Both endpoints' auth/org/role/CSRF/Origin matrices pass; prerequisite transaction closes before provider I/O. |
| Regression / G20 | **PASS focused; FULL BACKEND FAIL** | Exact results below; FUP-QA-001 remains open. |
| Scope / future checkpoints | **PASS** | No runtime quota reservation/idempotency/shared-rate integration found in inspected CP5.2 path. Foundation SQL functions are not evidence of CP5.3+ runtime completion. |

## 7. Migration verdict

**PASS — forward 0007 accepted; security-regressing downgrade intentionally prohibited.**

The separately authored external `cp52_rereview_migrations.py` created two unique databases in the verified disposable container, using existing cluster roles and bootstrap-equivalent per-database schema grants:

1. **Fresh:** empty database → head/0007; seed retained event/attempt data; actual app revoked-A/legitimate-B reads return `(0,0)`; both tables ENABLE+FORCE RLS.
2. **Upgrade:** empty database → actual 0006 objects through Alembic (no version-stamping shortcut); seed the original revoked-A case; actual app reads return `(1,1)` before upgrade and `(0,0)` after 0007.
3. Upgrade preserves all compared public-table ownership/ACL/RLS flags and public-function bodies/owners/ACLs/definer flags/search paths. Exactly two policy records change: `ai_usage_events_select` and `ai_provider_attempts_select`.
4. From each resulting database, downgrade to 0006 exits nonzero with `AR-001 security downgrade blocked`. Revision remains 0007; policy and table/function security snapshots remain identical; effective isolation still holds. Retained seed data is not deleted by upgrade.
5. Both newly created databases are dropped in `finally`; final catalog query finds no `proteus_review_%` database.

The independently rerun targeted suite also passes its real-0006 reconstruction/upgrade/blocked-downgrade test on the shared disposable test database.

The migration probe initially had three fixture setup failures: invalid organization kind, invalid shared-org owner field, then missing required event `started_at`. Those logs are retained, the seed was corrected against actual schema constraints, and the complete two-path run passed. These were external review-harness defects, not implementation findings.

Fresh verification reuses provisioned cluster roles; it is not a fresh-cluster role-bootstrap certification. Migration has not been deployed to production. Downgrade/version-stamping is not an acceptable production rollback procedure: recovery requires a separately reviewed forward migration.

## 8. AR-003 operational assessment

**Classification: DOCUMENTED — DEPLOYMENT PENDING.**

The runbook is sufficient as a deployment plan, not operational evidence. `persistence/ai_maintenance.py:26-75` matches the documented role-only command, UUID/batch validation, bounded retries, timeouts, logging and exit behavior.

Verified command behavior: the targeted suite runs a real subprocess with maintenance credentials, `--batch 1`, exit 0 and logged count 1. It leaves another eligible same-org row and another organization's row unchanged. App credentials cause nonzero exit/function permission denial and no event changes.

Documented deployment controls include:

- Named operations and credential responsibilities; authorized DBA inventory including inactive organizations with retained work.
- Startup and five-minute serial per-org sweeps, no-overlap Task Scheduler configuration and isolated maintenance secret delivery.
- Per-org run logs/counts/exits, nonzero aggregate wrapper exit, missing-run/failure alerts, retention and backlog monitoring.
- Bounded external backoff; 60s admission grace and default 146s marked-work threshold.
- Two independent limits per pass: up to **2 × batch**, or **200** rows at default batch 100.
- State 4/6 investigation and operator-only recovery requiring committed terminal attempt evidence. External logs or an in-memory success cannot manufacture that evidence.

Not verified/installed: named operational assignee, actual scheduler/wrapper, inventory feed, secret-manager binding, alert transport/recipient, missing-run detector, log retention and accepted backlog SLO. A successful manual invocation does not close AR-003 operationally.

## 9. Executed verification

All shared-database suites ran sequentially in the requested order. Independent probes ran separately afterward. Working directory: `C:\Users\hm\PROTEUS`; interpreter: `.\.venv\Scripts\python.exe`.

Runner prefix:

```powershell
.\.venv\Scripts\python.exe C:\Users\hm\AppData\Local\Temp\opencode\cp52_final_verify.py
```

The runner appends exactly `-q -ra`, verifies the five credential logins and records child pytest exit codes. Its own shell exit is not substituted for pytest status.

| Label / arguments following prefix | Passed | Failed | Skipped | Warnings in pytest summary | Duration | Pytest exit |
|---|---:|---:|---:|---:|---:|---:|
| `rereview-targeted tests/test_cp52_remediation.py` | 21 | 0 | 0 | 0 | 9.99s | 0 |
| `rereview-A tests/test_cp52_ai_usage.py` | 46 | 0 | 0 | 0 | 21.28s | 0 |
| `rereview-B tests/test_cp51_database_foundation.py` | 22 | 0 | 0 | 0 | 8.16s | 0 |
| `rereview-C tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py` | 17 | 0 | 0 | 0 | 10.57s | 0 |
| `rereview-D` (full backend) | 565 | **1** | 1 | 2 | 148.08s | 1 |
| `rereview-independent-final C:\Users\hm\AppData\Local\Temp\opencode\test_cp52_rereview.py` | 17 | 0 | 0 | 0* | 8.92s | 0 |
| `rereview-original C:\Users\hm\AppData\Local\Temp\opencode\test_cp52_independent_audit.py -k 'same_user_revoked_org_is_hidden_in_other_org_context or fallback_completion_timestamp_is_actual_attempt_end'` | 2 | 0 | 0 | 0* | 1.98s | 0 |

Original reproduction selection reports **7 deselected**. Full backend additionally reports **8 subtests passed**. The one skip is opt-in live DNS, `tests/test_live_dns.py:24`.

*Both external-file invocations additionally emit one pre-session `PytestDeprecationWarning` on stderr: unset `asyncio_default_fixture_loop_scope`. It is not included in their pytest summary counts. The preliminary independent run was **16 passed in 7.60s**, with the same configuration warning; it was superseded by the 17-case run adding a real elapsed timeout.

The two full-suite warnings are `PytestUnraisableExceptionWarning` during `test_scan_persists_and_survives_manager_restart`, from `_ProactorBasePipeTransport.__del__` and `BaseSubprocessTransport.__del__`, both ending `ValueError: I/O operation on closed pipe`.

Sole full-suite failure:

```text
tests/test_inspection_remediation_lifecycle.py:253
test_shutdown_leaves_no_orphan_browser_processes
AssertionError: orphan browser processes: {8840, 16904, 18996}
```

Standalone migration command:

```powershell
.\.venv\Scripts\python.exe C:\Users\hm\AppData\Local\Temp\opencode\cp52_rereview_migrations.py
```

Final run exits **0**, with separate `PASS fresh` and `PASS upgrade` assertions and removal confirmation for both databases. This standalone script does not report pytest counts or a measured duration.

## 10. Evidence retention and FUP-QA-001

Evidence directory: `C:\Users\hm\AppData\Local\Temp\opencode`.

- `cp52-rereview-preserve.json`, `cp52-rereview-status.txt`
- `cp52-final-rereview-targeted.log`
- `cp52-final-rereview-A.log`, `cp52-final-rereview-B.log`, `cp52-final-rereview-C.log`, `cp52-final-rereview-D.log`
- `test_cp52_rereview.py`, `cp52-final-rereview-independent.log`, `cp52-final-rereview-independent-final.log`
- `cp52-final-rereview-original.log`
- Corresponding `cp52-final-results-rereview-*.json` child-exit records
- `cp52_rereview_migrations.py`, `cp52-rereview-migrations-pass.log`
- Earlier migration-harness failures: `cp52-rereview-migrations.log`, `cp52-rereview-migrations-final.log`, `cp52-rereview-migrations-verified.log`

FUP-QA-001 predates CP5.2: the unchanged follow-up register records CP5.1 full-suite failures and isolated passes. This review independently reproduces the registered failure mode. That establishes prior occurrence and continued failure, **not** proof that CP5.2 cannot influence suite interactions, nor an environmental-only root cause. No test was suppressed, quarantined or weakened.

Final catalog inspection confirms revision 0007; both ledger tables owned by `proteus_owner` with ENABLE+FORCE RLS; runtime roles non-superuser/non-bypass; five dedicated definer owners NOLOGIN/non-superuser/non-bypass; reconciliation/recovery functions SECURITY DEFINER with pinned `pg_catalog, public` search paths and only their respective maintenance/operator EXECUTE grants besides owner. No review fault trigger or newly created review database remained at inspection. Ordinary disposable fixture data is not claimed to be a pristine database.

Post-report preservation verification: **289 protected files checked, 0 changed**; the only new repository path is `docs/validation/CP5_2_INDEPENDENT_REMEDIATION_REVIEW.md`.

## 11. Closure conditions and limits

Formal owner closure **may proceed**, provided its record explicitly:

1. Accepts this bounded technical verdict, AR-001/002 resolution and security-blocked downgrade, with production migration/deployment verification still separate.
2. Carries AR-003 as **DOCUMENTED — DEPLOYMENT PENDING**. Before operational reliance, operations must assign the responsible owner and install/verify inventory, isolated credentials, scheduling/no-overlap, logs, alerting and backlog controls. Demonstrate scheduled execution and failure/missing-run alert delivery; do not equate a manual command with recurring operation.
3. Retains AR-004/FUP-QA-001 as open and mandatory before final product acceptance; records the full-suite failure literally.
4. Retains all CP5.1 accepted limitations and §30 deferred checkpoint gates. No live-provider, authenticated-browser, distributed-clock or production-readiness claim follows from this review.
5. Records formal closure separately; subsequent CP5.3 work requires explicit owner authorization.

**Final decision: B — ACCEPT REMEDIATION WITH CONDITIONS.**

This is the independent review deliverable only. CP5.2 has not been formally closed by this work; CP5.3 has not started.
