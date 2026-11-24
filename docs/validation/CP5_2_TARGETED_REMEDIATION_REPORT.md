# CP5.2 — Targeted Security & Accounting Remediation

**Date:** 2026-11-23  
**Classification: B — REMEDIATION COMPLETE WITH LIMITATIONS**  
**Status:** Ready for independent re-review. No checkpoint closure or CP5.3 authorization.

## 1. Executive summary

Owner-authorized remediation addresses AR-001 with forward migration 0007 and AR-002 with captured per-attempt completion metadata. Both exact historical independent reproductions were rerun before modifications and failed. The original independent acceptance report remains immutable.

AR-003 has a deployment runbook using the existing maintenance CLI and Windows scheduling capability; recurring scheduling and monitoring remain **PENDING DEPLOYMENT**. AR-004/FUP-QA-001 remains a separate, unsuppressed final-product obligation. AR-005 updates current progress without closing CP5.2.

This is implementation verification in the same conversation, **not independent acceptance**.

## 2. Repository baseline and safety

- Branch `main`, HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`.
- Starting Alembic head/live revision: `0006_ai_usage_quotas_rate_limits`.
- Verified disposable container `proteus-cp51-test`, PostgreSQL **16.16**, port **55433**, database `proteus`.
- The existing dirty/untracked implementation was preserved. Pre-remediation manifest contains **285** files; full inventory: `cp52-remediation-status.txt`; SHA-256 manifest: `cp52-remediation-preserve.json`.
- Sources matched the independent audit baseline. The six authoritative documents had been read in the preceding audit; unchanged-source hash comparison established continuity. Actual policy, ledger, transport, tenancy, maintenance, schema and tests were inspected during remediation.
- No CP5.3 runtime quota/reservation implementation was added or found in the audited integration paths. Existing foundation tables/functions for future checkpoints are not claimed as CP5.3 implementation.
- No commits, pushes, resets, stashes, checkouts or clean operations. No frontend edits. No persistent/production migrations. Test subprocess socket guard rejects port **55432**.

All external evidence paths below are relative to `C:\Users\hm\AppData\Local\Temp\opencode`.

## 3. Exact remediation files

Modified relative to the captured dirty-tree baseline:

1. `core/ai_analyst.py` — capture observed completion for known transport outcomes.
2. `persistence/ai_usage.py` — store captured attempt completion and derive milliseconds during atomic finalization.
3. `tests/test_cp52_ai_usage.py` — direct ledger fixtures now supply observed completion metadata.
4. `tests/test_cp51_database_foundation.py` — disposable reset accommodates blocked 0007 downgrade while retaining 0006 object-removal assertions.
5. `tests/test_db_postgres.py` — asserts blocked downgrade, then explicitly resets disposable revision to test historical full teardown/rebuild.
6. `deploy/dev/README.md` — link reconciliation runbook.
7. `docs/validation/PHASE_4_PROGRESS.md` — current findings/checkpoint status; deferred-gate register preserved.

Added:

8. `migrations/versions/0007_cp52_ledger_rls_isolation.py`
9. `tests/test_cp52_remediation.py`
10. `deploy/dev/CP5_RECONCILIATION_RUNBOOK.md`
11. `docs/validation/CP5_2_TARGETED_REMEDIATION_REPORT.md`

Migration 0006, historical independent reports, existing frontend work and AR-004's test remain unchanged.

## 4. AR-001 original reproduction

`cp52-final-remediation-red.log`: **2 failed in 2.14s** (the two exact audit reproductions).

Actual `proteus_app`, truthful user identity and current organization B: after A membership revocation, A event/attempt counts were **(1,1)** instead of **(0,0)**. No forged user identity or elevated SELECT session was used. Superuser performed fixture revocation only.

## 5. RLS root cause

0006's event SELECT permitted `user_id=current_user_id()` independently of current organization or active membership. Its attempt SELECT inherited the broad own-user visibility. FORCE RLS does not repair a permissive policy predicate.

The correction retains CP5 own-user/admin visibility: active member/viewer can read their own current-organization history; active owner/admin can read permitted organization history. Viewer permission to read history is separate from denial of new AI submissions.

## 6. Migration 0007

Revision `0007_cp52_ledger_rls_isolation`, parent `0006_ai_usage_quotas_rate_limits`.

Only two app SELECT policies are replaced:

- Event: row organization equals current organization; matching actor membership is active; actor owns the event or membership role is owner/admin.
- Attempt: authorized parent event exists with matching event ID **and organization**, within current organization, and the same membership/visibility rule.

No new columns, grants, helpers, role memberships or SECURITY DEFINER changes. No modification to INSERT/UPDATE policies, ownership or FORCE RLS.

Downgrade deliberately raises `RuntimeError: AR-001 security downgrade blocked...` before executing SQL. A normal rollback cannot restore vulnerable policies or reduce the revision. Use a separately reviewed forward correction, not a production version stamp.

## 7. Effective permission matrix

New tests use actual app credentials and real PostgreSQL:

| Scenario (events and attempts) | Required result |
|---|---|
| Own active/current-organization history | Allowed |
| Same user active in A and B, scoped to B, reads A | Zero rows |
| A revoked, scoped to B, reads A | Zero rows |
| Current organization membership revoked | Zero rows |
| Other user's rows, member/viewer | Zero rows |
| Other user's rows, owner/admin | Allowed |
| Viewer own history | Allowed |
| Empty organization context | Zero rows |
| Nonexistent UUID context | Zero rows |
| Malformed UUID context | Database error, no disclosure |
| Reused session changes A→B→A | Visibility tracks current context |
| Cross-org parent reference | Composite FK `23503`; app INSERT denied `42501`; SELECT hidden |
| App reconciliation/recovery invocation | Explicit permission denial `42501` in separate transactions |
| Invalid update / DELETE | Denied; existing foundation tests additionally cover write policies |

The cross-parent probe does not disable constraints: it asserts the exact `fk_ai_provider_attempts_event_org` violation. It does not swallow arbitrary setup errors. Function-denial assertions call the real function signatures and rollback between probes, so undefined-function or aborted-transaction errors cannot count as authorization evidence.

## 8. Migration evidence

The targeted migration test explicitly resets **only the verified disposable database** to 0005, upgrades to actual 0006, seeds a real same-user cross-org case, observes `(1,1)`, upgrades to 0007, and observes `(0,0)`.

It snapshots all public table ownership/ACL/RLS flags and public function ownership/ACL/SECURITY DEFINER/search-path/body properties immediately before 0007, then requires exact equality after upgrade and after denied downgrade. Revision remains 0007 after denial.

Historical teardown tests bypass the version gate with an explicit test-only stamp so they can continue testing older migrations' destructive teardown. This is **not** a deployable rollback recommendation and does not restore vulnerable SELECT policies as a live downgrade.

Fresh empty database `proteus_cp52_fresh_b26bf567` was created inside the verified disposable container, initialized with the existing bootstrap's database/schema grants, and migrated from empty through 0007 under `proteus_owner`. Actual app-role SELECTs and FORCE RLS checks passed. A normal downgrade to 0006 failed with the explicit security exception; revision and app reads were verified again. The newly created database was removed in `finally`.

Evidence: `cp52-remediation-fresh.log`, runner `cp52_remediation_fresh.py`, exit 0. Existing cluster roles were reused; no role attributes were changed.

## 9. AR-002 original reproduction

The exact audit reproduction observed:

```text
primary.completed = 2026-11-23 16:39:53.037702+00:00
fallback.started  = 2026-11-23 16:39:53.006511+00:00
fallback.completed= 2026-11-23 16:39:53.037702+00:00
```

The primary completion incorrectly included fallback time.

## 10. Timing correction

`Attempt.completed_at` is captured as timezone-aware UTC when the awaiting transport returns or a **known** provider error is observed. JSON envelope validation retains the already-observed transport completion. Unknown errors and cancellation do not assign completion.

Atomic finalization requires that captured timestamp and persists it with `duration_ms = max(0, int((completed_at - started_at).total_seconds() * 1000))`. Existing DB start semantics remain marker-time `clock_timestamp()`. Finalization retries reuse captured values rather than extending durations.

No provider retry/fallback policy, token/cost computation, event transition or schema field was changed. The recorded time is application-observed completion, not provider-internal timing. Application and DB wall clocks must be synchronized; cross-host clock-skew/load certification was not performed. Existing DB ordering constraints remain enforced.

## 11. Provider lifecycle tests

New assertions cover:

- Single successful response.
- Primary unavailable followed by successful fallback.
- Primary unavailable followed by known fallback failure.
- Exact captured timestamps persisted despite delayed finalization.
- Primary completion precedes fallback start.
- Millisecond arithmetic and duplicate finalization leaves attempts unchanged.
- Unknown transport timeout leaves NULL completion.
- A real blocked thread continues after awaiting-task cancellation; after release it cannot mutate persisted attempt completion.
- Deferred PostgreSQL constraint-trigger COMMIT failure rolls back terminal attempt changes and leaves the parent accounting-incomplete.
- Reconciliation of marked stale work leaves attempt completion/duration NULL.

Existing CP5.2 tests retain marker-before-I/O, finalization/reconciliation contention, terminal transition rejection, recovery audit rollback, pricing-as-of-start, metadata and route coverage. Provider responses are simulated; database behavior is real.

## 12. AR-003 operational status

Runbook: `deploy/dev/CP5_RECONCILIATION_RUNBOOK.md`.

Uses existing `python -m persistence.ai_maintenance ORGANIZATION_UUID --batch 100`, not a new service. Recommends a startup pass and five-minute serial inventory sweep using built-in Windows Task Scheduler with **Do not start a new instance**. The local Schedule service is running; no recurring task was registered or verified.

The DBA inventory includes inactive organizations with retained work. Maintenance credentials receive no new inventory privileges. The runbook specifies isolated task credentials, per-org exit/log/count capture, nonzero aggregate result, bounded retries, missing-run alerts, backlog checks, and evidence-gated operator recovery.

The CLI regression invokes a real child process with `proteus_maint`, `--batch 1`: exit 0, logged count 1, second same-org row remains pending, other org remains pending. Repeating with app credentials exits nonzero and leaves events unchanged.

**PENDING DEPLOYMENT:** named owner, actual schedule registration, secret delivery, inventory automation, monitoring/alert routing, log retention and accepted backlog SLO. Successful manual execution is not recurring-scheduling evidence. Two SQL work paths permit up to **2×batch**, at most 200 events per default pass.

## 13. AR-004 preservation

`test_shutdown_leaves_no_orphan_browser_processes` was not edited, suppressed, skipped or quarantined. FUP-QA-001 remains open. Its historical cause is inconclusive; this report does not relabel it environmental-only.

## 14. AR-005 tracker update

Tracker records CP5.1 formally closed with accepted limitations, CP5.2 implemented/reviewed/under targeted remediation, AR-001/002 awaiting independent re-review, AR-003 pending deployment, AR-004 open, and CP5.3 not started. The deferred-gate register remains unchanged.

## 15. Security verification scope

Evidence combines effective actual-role queries, runtime API/accounting tests and exact before/after catalog comparison. It is not catalog-only verification. No sensitive content fields were added: ledger changes persist only completion metadata.

Only app SELECT policy text changed; dedicated function bodies/owners/grants/search paths and table ACLs are compared unchanged. Existing actual maintenance/operator denial and recovery tests remain part of the required regression sequence.

## 16. Regression results

Commands use the inspected `cp52_final_verify.py` runner, which verifies five role logins and disposable PG16, sets explicit test URLs and blocks port 55432. It adds `-q -ra` itself. All PostgreSQL suites executed sequentially.

| Final run | Passed | Failed | Skipped | Warnings | Duration | Exit |
|---|---:|---:|---:|---:|---:|---:|
| Targeted `tests/test_cp52_remediation.py` | 21 | 0 | 0 | 0 | 10.02s | 0 |
| Two exact independent audit reproductions | 2 | 0 | 0 | 0 | 2.13s | 0 |
| `tests/test_cp52_ai_usage.py` | 46 | 0 | 0 | 0 | 22.05s | 0 |
| `tests/test_cp51_database_foundation.py` | 22 | 0 | 0 | 0 | 8.46s | 0 |
| `tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py` | 17 | 0 | 0 | 0 | 11.22s | 0 |
| Full backend | 565 | **1** | 1 | 2 | 199.36s | 1 |

Full backend additionally reports **8 subtests passed**. The single skip is opt-in live DNS. Both warnings are Windows subprocess/pipe deallocator `PytestUnraisableExceptionWarning` reports ending `ValueError: I/O operation on closed pipe`, associated with `test_scan_persists_and_survives_manager_restart`.

The sole failure:

```text
tests/test_inspection_remediation_lifecycle.py:253
test_shutdown_leaves_no_orphan_browser_processes
AssertionError: orphan browser processes: {10252, 19228, 19188}
```

This is the preserved FUP-QA-001 failure mode, not a green full suite. No new failing test remains.

Complete logs:

```text
cp52-final-rem-final-targeted-v2.log
cp52-final-rem-final-reproductions.log
cp52-final-rem-final-A.log
cp52-final-rem-final-B.log
cp52-final-rem-final-C.log
cp52-final-rem-final-D.log
cp52-remediation-fresh.log
cp52-remediation-final-catalog.log
```

`py_compile` passed for changed production modules, migration and targeted tests. `git diff --check` returned no whitespace errors (Git emitted existing Windows line-ending notices).

Earlier harness failures are retained in `cp52-final-remediation-postfix*.log`: one collection error, then 6/5/2 failed test runs. These exposed test setup mistakes (nonexistent import/columns, immutable usage metadata, duplicate owner, invalid CLI return expectation), not evidence of additional product defects. The first green 20-case run had insufficient cancellation/denial assertions; those were strengthened and rerun, not adopted as final proof. `cp52-final-rem-final-targeted.log` additionally retains the exact composite-FK failure before converting it into an explicit security assertion.

An earlier regression sequence passed 46/22/17 tests and reproduced the browser failure, but duplicated `-q` suppressed its counts/durations. Final evidence uses one `-q` and is reported separately.

## 17. Remaining limitations

- Recurring reconciliation scheduling/monitoring pending deployment.
- FUP-QA-001 remains a final-product obligation; full-suite status must be read literally.
- No live provider or authenticated browser validation; no frontend changes.
- No distributed clock-skew or full-request latency certification.
- Fresh database verification reuses previously provisioned cluster roles; it does not independently certify role bootstrap on a new cluster.
- These changes do not authorize CP5.3–CP5.8 or close their deferred gates.

## 18. Independent re-review requirements

Review migration 0007 policy semantics and blocked downgrade; rerun both original reproductions and actual-role matrix; inspect timestamp capture and cancellation/thread behavior; verify marker/finalization/recovery and catalog preservation. Confirm authorized production deployment separately and retain AR-003/004 limitations explicitly.

## 19. Final classification

**B — REMEDIATION COMPLETE WITH LIMITATIONS.**

- AR-001: corrected; actual-role isolation matrix and exact before/after reproduction pass.
- AR-002: corrected; lifecycle/timing assertions and original reproduction pass.
- AR-003: command/role/batch/exit verified; recurring scheduling/monitoring **PENDING DEPLOYMENT**.
- AR-004: FUP-QA-001 preserved and reproduced; final-product obligation remains.
- AR-005: tracker updated.
- 0007: applied/tested on disposable PostgreSQL only; fresh/upgrade/blocked-downgrade evidence passes.

Final catalog confirms 0007, both tenant tables ENABLE+FORCE RLS and owned by `proteus_owner`, dedicated NOLOGIN/non-bypass function owners, pinned search paths and only maintenance/operator EXECUTE grants on their respective functions (no PUBLIC grant). No audit fault trigger/function or fresh test database remains. Ordinary test fixture data is not represented as a pristine database.

Preservation verification: **278 of 285** pre-existing files are byte-for-byte unchanged; the other seven are the explicitly listed authorized edits. The four added repository files are listed above. No unrequested files were changed.

**Independent re-review can begin.** Neither this classification nor passing targeted tests formally closes CP5.2. CP5.3 has not started.
