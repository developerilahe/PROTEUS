# PEEP-05F — AI Operational Effectiveness Report

**Checkpoint:** PEEP-05F
**Date:** 2026-12-07
**Scope:** Operational usefulness of the existing PROTEUS AI investigation, assistant and reporting capabilities. No new AI features, providers, detection rules or scoring changes.
**Live inference authorised:** 0 requests. **Provider spend:** $0.00.

## Owner summary

PROTEUS is **engineering-ready for a human evaluation**. The PEEP-05E validation limitations that could be closed without live inference have been closed:

- The disposable PostgreSQL now runs with the intended non-superuser, non-BYPASSRLS roles. The two previously unexecuted FORCE-RLS assertions pass.
- Migration `0022` was exercised both as a fresh install and as an upgrade; a real cross-tenant accounting defect in the demo-pool counter was found and fixed by migration `0023`.
- Windows CRLF no longer changes frozen artifact hashes; no historical digest or benchmark artifact was rewritten.
- Anonymous demo inference now requires an explicit server-controlled synthetic marker. Client-supplied provenance, arbitrary finding metadata, mixed provenance and unknown provenance fail closed.
- A bounded demo interaction policy prevents questions, notes and prior turns from introducing public domains, URLs, e-mail addresses, non-documentation IPs, credentials or excessive free text into anonymous requests.
- A real-browser controlled replay passes after the hardening.

The 12-case corpus is frozen and all 12 cases pass the automated workflow validation. Human participants were not available in this checkpoint, so **measured analyst productivity and report-preparation improvement remain PENDING**.

## Final decisions

| Decision area | Result |
|---|---|
| **Engineering acceptance** | **PASS WITH LIMITATIONS** |
| **Human operational effectiveness** | **PENDING HUMAN PARTICIPATION** |

Engineering is not marked PASS because the shipped interface still has no driveable report-draft control in the browser replay (`report_draft_ui` remains historically UNAVAILABLE), and no human results exist. These are scope limitations, not hidden failures.

## What was validated

### 1. Database security and migration integrity

| Check | Result |
|---|---|
| Disposable PostgreSQL 16 provisioned with restricted roles | PASS |
| `proteus_owner`, `proteus_app`, `proteus_maint`, `proteus_operator` not superuser and no BYPASSRLS | PASS |
| Previously failed FORCE-RLS assertions | PASS (targeted run: 38 passed) |
| Migration `0022` fresh install | PASS |
| Migration `0022` upgrade from `0021` and downgrade/re-upgrade | PASS |
| Migration `0023` ownership and policy | PASS |
| Demo quota reservations atomic and durable | PASS (existing PEEP-05E tests plus cross-tenant pool test) |
| Cross-tenant pool count returns aggregate only and does not expose other-tenant rows | PASS |

**Defect found and corrected:** `count_demo_provider_usage` was owned by `proteus_owner`, which is itself subject to FORCE RLS. In a multi-tenant deployment the shared demo pool could under-count. Migration `0023_demo_pool_function_owner` transfers the function to a dedicated `NOLOGIN`, `NOBYPASSRLS` role, grants SELECT only on `ai_funding='free_tier'` rows through a narrow policy, and keeps the aggregate-only return. A regression test inserts free-tier events for two tenants and proves the count spans both while the caller still cannot see the other tenant's rows.

### 2. Synthetic-only inference boundary

| Check | Result |
|---|---|
| Ordinary users cannot assign trusted synthetic markers through an AI request | PASS |
| Client-supplied `source`/`provenance` cannot authorise anonymous inference | PASS |
| Mixed provenance fails closed | PASS |
| Unknown/absent provenance fails closed | PASS |
| Empty evidence package fails closed | PASS |
| Anonymous demo free text bounded | PASS |
| Credential/URL/public-domain/IP/e-mail refusal in demo input | PASS |
| BYOK organisation behaviour preserved | PASS (existing suites; no change to BYOK dispatch) |

The trusted marker is now assigned only by the server-side evidence loader. A finding promoted into a synthetic scan receives `data_provenance` from the loader, not from the request. Browser/API requests accept selectors and free text only; they do not accept an evidence package.

### 3. Regression and build results

| Suite | Result |
|---|---|
| Hosted CI on validated PEEP-05E code `f7a1fd0b` | PASS — Backend 2,981 passed / 77 skipped / 0 failed / 0 errors; Frontend PASS; Evaluation PASS |
| Complete local backend suite after PEEP-05F changes | **3,007 passed, 57 skipped, 0 failed, 0 errors, 20 subtests** in 664.80s |
| Frontend lint / tests / production build | Lint PASS; 159 tests (157 passed, 2 skipped); production build PASS |
| Frozen artifact hashes on Windows | PASS; LF-normalised checkout matches committed digests |

The earlier count discrepancy is reconciled: the authoritative PEEP-05E CI summary was **3,058 test outcomes** (2,981 passed + 77 skipped) plus 20 subtests. A separate `--collect-only` figure counted collected items before all dynamically generated checks and is not the executed outcome count. The PEEP-05F final run is **3,064 outcomes** (3,007 passed + 57 skipped) plus 20 subtests.

### 4. Post-hardening browser workflow

A real FastAPI + React + Playwright run with a deterministic local provider fixture, loopback-only network and synthetic data was executed after the hardening. The browser replay passed. It confirms login, tenant-scoped context, investigation explanation, evidence navigation, unsupported-output rejection, prompt-injection containment, quota enforcement, foreign-tenant denial and zero unexpected JavaScript errors.

**Fixed during replay:** report persistence refreshed an ORM instance *after* commit, when the transaction-local RLS context had already been cleared. Under the non-superuser application role this produced a 500. The refresh now occurs inside the transaction. This is a genuine post-hardening compatibility defect and is covered by the replay.

**Limitations:**

- The existing browser benchmark has no driveable “takedown report” control, so `report_draft_ui` remains UNAVAILABLE. Report generation is verified through the API, validation and persistence layer, not through a report button in that browser harness.
- The controlled fixture is not a live model. This replay does **not** establish live-provider quality or compatibility.
- The browser fixture was updated to read the current `<analyst_question>` / `<evidence_package>` prompt contract and to accept the current repair behaviour (fabricated references removed from the validated narrative) as rejection evidence. No assertion was weakened: a claim citing the fabricated ID is still rejected.

### 5. Automated operational workflow

| Metric | Result |
|---|---:|
| Cases loaded | 12 / 12 |
| Cases passed | 12 / 12 |
| Evidence items validated | 60 |
| Citations checked | 54 |
| Citation failures | 0 |
| Cases with unavailable evidence visibly retained | 5 |
| Cases with contradictory evidence visibly retained | 8 |
| Authoritative detection scores modified | No |
| Live provider calls | 0 |
| Mean package + validation latency | See `peep05f_operational_metrics.json` |

These are engineering measurements. They do not measure model accuracy, analyst speed or business value.

### 6. Human evaluation

The complete executable package is delivered:

- participant guide and consent notice;
- evaluator execution guide with counterbalanced assignments;
- frozen scoring rubric;
- post-task questionnaire;
- empty results CSV template;
- reproducible analysis script.

No participants were available at this checkpoint. No timings, ratings, interviews or satisfaction scores were invented. Human results are **PENDING HUMAN PARTICIPATION**.

## Final commit and hosted CI

Validated code/merge commit: `7489c54bb8e71f1507ee7edb398445c09438420d`.
Hosted Backend CI, Frontend CI and Evaluation CI all completed successfully on that
exact SHA. A documentation-only follow-up records this result; it does not change
the validated code commit.

## Remaining limitations

1. No human operational-effectiveness result; productivity and report-preparation improvement cannot be claimed.
2. No live-provider comparison for the hardened code; controlled transports establish workflow correctness only.
3. The browser benchmark cannot drive a report-draft control; report API/persistence is validated separately.
4. The 12-case corpus is synthetic and uses reserved infrastructure. It is suitable for workflow evaluation, not prevalence estimation.
5. The optional FORCE-RLS and migration checks require a disposable PostgreSQL with the CI-like roles; ordinary developer databases may mask policy defects if they use a superuser owner.
6. Submission timing and scoring depend on two independent reviewers; inter-rater disagreement must be reported, not averaged away.

## Artifacts

- `docs/peep/manifests/peep05f_case_manifest.json` — frozen 12 cases and rubric.
- `docs/peep/manifests/peep05f_workflow_results.json` — per-case automated workflow results.
- `docs/peep/manifests/peep05f_operational_metrics.json` — automated metrics and null human fields.
- `docs/peep/evaluation/PEEP_05F_PARTICIPANT_GUIDE.md`
- `docs/peep/evaluation/PEEP_05F_EVALUATOR_GUIDE.md`
- `docs/peep/evaluation/PEEP_05F_SCORING_RUBRIC.md`
- `docs/peep/evaluation/PEEP_05F_QUESTIONNAIRE.md`
- `docs/peep/evaluation/peep05f_participant_results_template.csv`
- `scripts/eval/peep05f_analyze.py`
- `docs/peep/reports/PEEP_05F_ANALYST_WORKFLOW_EVALUATION.md`
- `docs/peep/reports/PEEP_05F_BUSINESS_VALUE_ASSESSMENT.md`

## How to run the human evaluation

1. Obtain separate owner approval naming the provider/model, request budget, data policy and expenditure ceiling. This checkpoint authorises zero live requests.
2. Freeze the commit and corpus. Prepare a disposable environment with synthetic accounts.
3. Recruit 5–10 participants and assign the counterbalanced matrix in the evaluator guide.
4. Obtain consent, run the 45–60 minute protocol, and record timing and completion honestly, including timeouts and abandonment.
5. Have two reviewers independently score against the frozen rubric.
6. Enter rows in the CSV and run `python scripts/eval/peep05f_analyze.py <csv>`.
7. Report actual sample size, missing observations, individual variation and medians. Do not claim statistical significance from a convenience sample.

## Acceptance gates

| Gate | Required | Actual |
|---|---|---|
| Outstanding PEEP-05E database security validation | PASS | PASS |
| Synthetic-only inference boundary | PASS | PASS |
| Complete backend regression | Actual results | 3,007 passed / 57 skipped / 0 failed / 0 errors |
| Frontend regression | Actual results | 157 passed / 2 skipped; lint and build PASS |
| Post-hardening controlled browser workflow | PASS | PASS with report-control limitation |
| Frozen evaluation corpus | 12 cases | 12 |
| Manual and AI-assisted comparison protocol | READY | READY |
| Scoring rubric | READY | READY |
| Automated workflow validation | PASS | 12/12 |
| Human evaluation package | READY | READY |
| Actual human participants | Actual count or PENDING | PENDING |
| Measured analyst productivity improvement | Actual result or PENDING | PENDING |
| Measured report preparation improvement | Actual result or PENDING | PENDING |
| Business value assessment | COMPLETE | COMPLETE |
| Additional live inference attempts | 0 | 0 |
| Additional provider expenditure | $0.00 | $0.00 |
| Hosted CI | Actual result | PASS on `7489c54bb8e71f1507ee7edb398445c09438420d` (Backend, Frontend, Evaluation) |
| Final commit | Exact SHA | `7489c54bb8e71f1507ee7edb398445c09438420d` |
