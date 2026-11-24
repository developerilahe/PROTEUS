# CP5.2 — Formal Owner Closure & CP5.3 Readiness Gate

**Date:** 2026-11-23  
**Owner decision: CP5.2 — PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED**  
**CP5.3 readiness: READY FOR SEPARATE OWNER AUTHORIZATION**

## 1. Executive closure decision

The project owner explicitly authorizes CP5.2 checkpoint closure following **B — ACCEPT REMEDIATION WITH CONDITIONS** in the [independent remediation review](CP5_2_INDEPENDENT_REMEDIATION_REVIEW.md). This report records that decision and accepts its bounded conditions; it does not perform a new technical acceptance test.

AR-001 and AR-002 are resolved and independently verified. Migration 0007 passed fresh installation, real 0006→0007 upgrade and security-blocked downgrade checks. Provider-accounting and PostgreSQL controls passed within the tested scope. AR-003 remains a deployment prerequisite; AR-004/FUP-QA-001 remains open through final product acceptance.

No contradictory current implementation change was found: all 289 files protected by the independent review's preservation manifest still matched before this closure's edits. Historical reports describe their respective earlier baselines, not current checkpoint status. No production-readiness, green full-suite or completed-CP5-roadmap claim is made.

## 2. Repository baseline

- Branch: `main`.
- HEAD: `bc245cd06d1a372671845616279dc95bcb2e400f`.
- Fresh command `.\.venv\Scripts\python.exe -m alembic heads`: `0007_cp52_ledger_rls_isolation (head)`.
- `migrations/versions/0007_cp52_ledger_rls_isolation.py` exists.
- The independent review verified disposable PostgreSQL 16.16, container `proteus-cp51-test`, port 55433. No database connection, migration deployment or test-suite rerun is required or performed by this documentation closure; current source head is not proof of production deployment.
- Pre-edit `git status --short` is retained at `C:\Users\hm\AppData\Local\Temp\opencode\cp52-closure-status.txt`.
- Pre-edit SHA-256 manifest covers **290 tracked/untracked files**, at `C:\Users\hm\AppData\Local\Temp\opencode\cp52-closure-preserve.json`.

Pre-existing modified paths:

```text
app.py
core/ai_analyst.py
db/models.py
deploy/dev/.env.example
deploy/dev/README.md
docker-compose.dev.yml
docs/validation/PHASE_4_PROGRESS.md
docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md
frontend/src/components/DomainAiPanel.tsx
frontend/src/components/FloatingAiAssistant.tsx
tenancy/service.py
tests/test_ai_api.py
tests/test_ai_limits.py
tests/test_db_postgres.py
```

The status artifact also identifies every pre-existing untracked path: CP5 architecture/history/review documents, migration 0006/0007, role bootstrap, reconciliation runbook, AI configuration/provider/ledger/dependency/maintenance modules and CP5.1/CP5.2 tests. Those are existing work, not additions by this closure.

CP5.3 has not started in this working tree: the independent review found no runtime quota-reservation/idempotency/shared-rate integration in the CP5.2 path, and the protected source is unchanged. Existing quota schema/functions and organization initialization are CP5.1 foundation, not completed CP5.3 admission enforcement.

Only this new report and the current progress tracker are authorized changes. No commit, push, reset, stash, clean, checkout or discarded work.

## 3. Authoritative evidence

The complete authority set was read in this conversation and reconciled against the current unchanged baseline:

| Evidence | Governing use |
|---|---|
| [Implementation specification](../architecture/CP5_IMPLEMENTATION_SPEC.md) | §30 checkpoint allocation; §31 gates; state, quota and transaction contracts |
| [Architecture](../architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md) | Architecture and security boundaries; historical design baseline |
| [CP5.1 formal closure](CP5_1_FORMAL_CLOSURE_REPORT.md) | Closed foundation and accepted limitations |
| [CP5.2 implementation report](CP5_2_AI_USAGE_LEDGER_IMPLEMENTATION_REPORT.md) | Implementation scope and historical verification |
| [Original independent acceptance](CP5_2_INDEPENDENT_ACCEPTANCE_REVIEW.md) | AR-001–005 and original C decision |
| [Targeted remediation](CP5_2_TARGETED_REMEDIATION_REPORT.md) | Authorized corrections, migration and runbook |
| [Independent remediation review](CP5_2_INDEPENDENT_REMEDIATION_REVIEW.md) | Controlling latest technical acceptance, exact results and conditions |
| [Reconciliation runbook](../../deploy/dev/CP5_RECONCILIATION_RUNBOOK.md) | Operational plan; explicit pending deployment |
| [Progress tracker](PHASE_4_PROGRESS.md) | Current checkpoint status and retained deferred-gate register |
| [Follow-up register](STAGE_3_FOLLOW_UP_REGISTER.md) | FUP-QA-001 remains open and mandatory before final acceptance |

The architecture/spec design-only headers and earlier reports' “not closed/not started” statements remain historical. Specification §30 controls scope; this owner decision and the current tracker control present closure status. Historical reports are not rewritten.

## 4. CP5.2 implementation scope

Accepted scope:

- Durable AI usage ledger and provider-attempt accounting.
- Marker/attempt COMMIT before provider I/O.
- Transactional terminal finalization, conservative unknown-outcome handling and late-worker protections.
- Reconciliation invocation and evidence-gated audited operator recovery integration.
- Honest token/cost metadata and price-as-of-attempt-start accounting.
- Provider timing configuration and startup validation.
- Owner-approved authentication, organization, role, CSRF and Origin prerequisites on the two existing AI POST routes.
- Minimal frontend compatibility for those prerequisites, including tenant-scoped state and existing abort behavior.
- Migration 0007 tenant-read isolation correction.

These scope exceptions do not complete broader API/frontend checkpoints. No implementation was changed during closure.

## 5. Independent acceptance history

| Stage | Recorded outcome |
|---|---|
| Implementation | B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED |
| Original independent acceptance | **C — REMEDIATION REQUIRED**; AR-001 tenant-read leak and AR-002 inaccurate attempt completion reproduced |
| Targeted remediation | B — REMEDIATION COMPLETE WITH LIMITATIONS; forward 0007 and observed-completion capture |
| Independent remediation re-review | **B — ACCEPT REMEDIATION WITH CONDITIONS**; fresh assertions, original reproductions and migration paths pass |
| Current explicit owner disposition | **PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED** |

The re-review is a fresh evidence pass within the same assistant conversation, not a claim of organizationally separate human audit. This closure relies on that completed evidence and explicit owner acceptance; it invents no new tests.

## 6. AR-001 disposition

**AR-001 — HIGH — Cross-organization ledger SELECT**  
**RESOLVED — INDEPENDENTLY VERIFIED**

Independent review §§4/7 verifies actual `proteus_app` reads require current organization and active membership for both events and attempts. Own-user history and owner/admin visibility remain inside the authorized tenant context. Revoked membership and cross-organization reads are denied, including the original same-user/revoked-A/legitimate-B scenario. Reused physical connections clear transaction-local context.

Migration 0007 effective-policy checks and the actual-role matrix preserve FORCE RLS. Attempts require an authorized parent in the same organization; composite-FK and forbidden-insert cases pass. The correction changes only the two affected SELECT policies. It does not rewrite migration 0006.

## 7. AR-002 disposition

**AR-002 — MEDIUM — Incorrect provider-attempt completion timestamps**  
**RESOLVED — INDEPENDENTLY VERIFIED**

Independent review §5 confirms per-attempt timezone-aware observed completion, primary completion before fallback start, and elapsed duration calculated from the captured timestamp. Fallback execution and delayed finalization no longer inflate primary attempt timing. Unknown outcomes have no fabricated completion.

Cancellation and real elapsed-timeout probes allow the underlying worker to continue, then demonstrate that its late result does not rewrite reconciled state or initiate another invocation. Atomic attempt/event finalization remains intact under deferred COMMIT failure. Both original AR-001/AR-002 reproductions pass.

Completion means **backend-observed completion**, not provider-internal execution time. Distributed clock synchronization/skew and whole-request latency under database contention remain outside verified scope.

## 8. AR-003 accepted deployment prerequisite

**AR-003 — MEDIUM — Reconciliation scheduling**  
**ACCEPTED AS A DEPLOYMENT PREREQUISITE — NOT OPERATIONALLY COMPLETE**

The maintenance CLI exists; dedicated maintenance-role execution, bounded reconciliation, retries/timeouts and a real manual subprocess invocation are verified. The operational runbook exists. These findings satisfy the bounded CP5.2 command implementation condition.

Before operational deployment relies on reconciliation, all of the following remain required:

1. Named operational owner.
2. Organization inventory automation, including inactive organizations retaining ledger work.
3. Installed recurring schedule.
4. Isolated production maintenance-credential delivery.
5. No-overlap execution configuration.
6. Run logging and retention.
7. Failure and missing-run alerts.
8. Backlog monitoring.
9. Accepted recovery/backlog SLO and escalation path.
10. Demonstration of scheduled execution and alert delivery.

The proposed startup/five-minute serial sweep is **not installed or operationally verified**. The CLI uses a 1..100 batch; two independent SQL limits permit up to 2×batch rows (200 at default). No scheduler, infrastructure or credential deployment is introduced by closure.

## 9. AR-004 accepted checkpoint limitation

**AR-004 / FUP-QA-001 — Browser-process cleanup instability**  
**ACCEPTED FOR CP5.2 CHECKPOINT CLOSURE ONLY — REMAINS OPEN**

The failure predates CP5.2 and continues in full regression runs. Exact causality is inconclusive; it is not proven environmental-only. Earlier isolated passes do not resolve it.

Latest independent full backend: **565 passed, 1 failed, 1 skipped, 2 warnings; 8 subtests passed**, 148.08s, pytest exit 1.

Sole failure:
`tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`

The latest assertion reports orphan PIDs `{8840, 16904, 18996}` at line 253. The test must not be suppressed, skipped, quarantined or weakened. Inspection-runtime/test-infrastructure maintainers require a separately assigned investigation; resolution remains mandatory before final product acceptance.

## 10. AR-005 resolution

**AR-005 — INFO — Progress tracker stale: RESOLVED.**

The tracker now records formal CP5.2 closure, the independent B decision, resolved AR-001/002, deployment-pending AR-003, open FUP-QA-001, migration head 0007 and CP5.3 not started/requiring separate owner authorization. Historical review reports remain unchanged.

## 11. Migration 0007 verification and deployment caveat

Independent review §7 records:

- Fresh empty database → 0007, effective app-role isolation and FORCE RLS.
- Real Alembic-created 0006 → 0007; the original leak changes from `(1,1)` to `(0,0)` without deleting retained seed data.
- Exactly two SELECT policies change; compared table/function ownership, ACLs, RLS flags, function bodies, definer flags and search paths remain unchanged.
- Downgrade to 0006 is explicitly security-blocked and leaves revision/policies/security properties intact.
- Temporary databases are removed; existing provisioned cluster roles were reused, so this is not fresh-cluster bootstrap certification.

0007 remains the current **source** migration head. Its testing is on disposable PostgreSQL; it is **not represented as deployed to production**. Production migration requires separate authorization, backup/rollback planning and post-deployment verification. A security-approved forward correction is the recovery path; neither reverting to vulnerable policies nor version-stamping is a production rollback recommendation. Migration 0006 is unchanged by this closure.

## 12. PostgreSQL security evidence

Independent review §§4/6/10 records actual-role tenant and permission checks, not catalog-only assertions:

- ENABLE+FORCE RLS and ledger-table ownership retained.
- App/maintenance/operator identities remain separate, non-superuser and non-bypass.
- Dedicated definer owners remain NOLOGIN/non-bypass; SECURITY DEFINER search paths are pinned to `pg_catalog, public`.
- Reconciliation EXECUTE is maintenance-only and recovery EXECUTE operator-only, apart from function-owner grants; PUBLIC is not granted execution.
- Actual unauthorized calls require `42501`; parent/org mismatch requires `23503`.
- Transaction-local tenant/recovery context clears; recovery audit failure rolls back the event; terminal immutability and audited recovery restrictions pass.

The trusted-backend/shared-role GUC boundary and CP5.1 accepted recovery-policy limitations remain. These checks do not assert protection against privileged administrators or arbitrary compromised trusted application code, nor replace the later exhaustive security matrix.

## 13. Provider accounting and lifecycle evidence

Independent review §§5/6 verifies committed marker visibility at provider entry, zero calls after marker COMMIT failure, conservative handling of lost acknowledgements, atomic finalization/retry, terminal-state protection, unknown outcomes and late results, concurrent finalizers/reconcilers, honest partial metadata and price-as-of-start.

Recovery requires a matching committed terminal attempt; in-memory responses or external logs alone do not satisfy it. State 4 permits only success recovery; no fabricated evidence or automatic re-invocation resolves an unknown attempt.

Lost-acknowledgement tests use controlled COMMIT-then-exception faults, not physical network partitions. Scope remains deterministic local PostgreSQL testing, not remote exactly-once execution, live billing or exhaustive multi-host crash/load certification.

## 14. Exact test results

These are **previously executed independent re-review results**, not new closure runs. See independent review §9 for commands and §10 for retained logs under `C:\Users\hm\AppData\Local\Temp\opencode`.

| Test | Latest independent result | Duration |
|---|---|---|
| Targeted remediation | 21 passed | 9.99s |
| CP5.2 standalone | 46 passed | 21.28s |
| CP5.1 foundation | 22 passed | 8.16s |
| CP1–CP4 PostgreSQL regressions | 17 passed | 10.57s |
| Fresh independent probes | 17 passed | 8.92s |
| Original AR-001/AR-002 reproductions | 2 passed, 7 deselected | 1.98s |
| Full backend | **565 passed, 1 failed, 1 skipped, 2 warnings; 8 subtests passed** | 148.08s |

Focused runs report zero failures/skips; the two external-file invocations additionally emit a pre-session pytest-asyncio unset-loop-scope deprecation warning, outside their pytest summary counts. The full-suite skip is opt-in live DNS. Its two warnings are Windows pipe/subprocess deallocator `PytestUnraisableExceptionWarning` reports ending `ValueError: I/O operation on closed pipe`.

No new provider, browser, regression or migration tests were run for closure. Fresh closure checks are repository hashes/status, source Alembic heads and documentation diff validation only.

## 15. Explicit owner acceptance of limitations

The owner's current instruction explicitly accepts:

- AR-003 for checkpoint closure only as an outstanding deployment prerequisite, with all §8 controls required before operational reliance.
- AR-004/FUP-QA-001 for CP5.2 closure only; full-suite failure remains visible and final product acceptance remains blocked by this unresolved defect.
- No live Gemini billing/provider verification.
- No live authenticated browser flow.
- No distributed clock-skew certification.
- No full end-to-end HTTP latency certification.
- No production migration deployment verification.
- No installed reconciliation scheduler/monitoring verification.
- Existing CP5.1 accepted limitations and later-checkpoint deferred gates.

These dispositions do not waive production prerequisites or final acceptance requirements and do not transform planned controls into deployed capabilities.

## 16. Deferred checkpoints and acceptance gates

Specification §30 remains authoritative. The [FCR-003 deferred-gate register](PHASE_4_PROGRESS.md#fcr-003--deferred-gate-register) is retained without altering its rows. CP5.2's tested subsets are documented in the independent review; the register's complete cross-checkpoint obligations are not silently marked passed.

| Checkpoint | Not completed by CP5.2 closure |
|---|---|
| CP5.3 | Organization quotas/admission enforcement; atomic reservation, G2/G5/G6/G7, consuming membership/grant/configuration tests |
| CP5.4 | Idempotency/duplicate protection; full 20-case matrix, G8–G10, TTL and reservation/cleanup/reconciliation races |
| CP5.5 | Shared PostgreSQL rate limiting; G11–G14, multi-tier rollback, proxy/emergency/configuration controls |
| CP5.6 | Broader API hardening, quota/usage visibility endpoints and complete G18/G19 contracts |
| CP5.7 | Frontend quota/usage visibility, key lifecycle, component/contracts and live browser verification |
| CP5.8 | Final integrated security/concurrency/observability/regression acceptance; all G1–G26 revalidation |

G20 remains limited by FUP-QA-001; G23 observability and complete G21/G22/G25/G26 integration obligations remain assigned as recorded. CP5.8 repeats gates; it is not permission to defer requirements belonging to earlier checkpoints.

## 17. CP5.3 readiness classification

**READY FOR SEPARATE OWNER AUTHORIZATION**

| Readiness check | Evidence |
|---|---|
| Independently accepted CP5.2 | Re-review B decision and this explicit owner closure |
| Current migration head 0007 | Fresh `alembic heads`; file exists |
| Provider accounting available for quota integration | Accepted ledger/marker/finalization implementation; protected source unchanged |
| CP5.1 foundation intact | 22 foundation and 17 PostgreSQL regressions pass; migration security preservation; no source change since review |
| No known unresolved HIGH/CRITICAL CP5.2 implementation defect | AR-001 resolved; no new blocking defect in re-review; AR-002 also resolved |
| Accepted limitations carried forward | §§8/9/15/18 and updated tracker |
| Requirements/gates identifiable | Spec §30 CP5.3, §§7/14/27.1 and §31 quota gates |

The next authorized CP5.3 task must cover DB-derived organization-day/month/user-day limits, atomic admission and quota-denied recording, personal/shared organization quota initialization, concurrent last-unit races, rejection with zero mutation, failed-admission rollback and 429/header consistency. G5–G7 and related G2/G3/G21/G22/G26 obligations must be validated at their consuming checkpoint; foundation SQL existence is insufficient.

This classification concerns readiness to request implementation authorization. Accepted deployment obligations are not a new prerequisite to beginning separately authorized development, but remain prerequisites to operational reliance. **No CP5.3 implementation authorization is granted by this report.**

## 18. Remaining risks and required follow-ups

| Follow-up | Responsible workstream / required point |
|---|---|
| Assign and demonstrate all AR-003 operational controls | Deployment owner/operations/DBA; named assignee pending; before relying operationally on reconciliation |
| Authorize and verify production migration with backup/recovery plan | Release owner/DBA/security; before production deployment |
| Investigate and resolve FUP-QA-001 without test suppression | Inspection-runtime/test infrastructure; named assignee pending; before final product acceptance |
| Carry live-provider/browser, timing and fresh-cluster evidence limits | Respective authorized validation workstreams; no current certification claimed |
| Execute later checkpoint gates in §30 order and preserve earlier invariants | Backend/security/QA owners of each separately authorized checkpoint |

Final preservation check: of the **290 pre-existing files**, only the authorized current tracker changes; the formal closure report is the only added path. Application, migrations (including 0006/0007), ORM, frontend, tests, infrastructure, follow-up register and historical reports remain unchanged. `git diff --check` is required as the final documentation check; its execution result is recorded in the closure completion response.

## 19. Final closure statement

**CP5.2 — PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED**

Authority is the project owner's explicit current closure authorization, with the independent B acceptance conditions recorded above. This closes CP5.2 only. It is not production deployment approval, production readiness, final product acceptance or completion of the CP5 roadmap.

**CP5.3: NOT STARTED — READY FOR SEPARATE OWNER AUTHORIZATION.**
