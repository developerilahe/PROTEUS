# DIE-13 — Evidence-Grounded AI Implementation and Validation Report

**Status:** controlled, additive, advisory/shadow implementation. No gate pass, no
promotion, no provider activation, no live AI request, no deployment, no case
management and no empirical AI-quality or product-effectiveness claim. **Date:** 2026-11-30.

Controlled fixtures exercise application control flow only. Real-model accuracy,
empirical detection quality and product effectiveness are **NOT DEMONSTRATED**.

## 1. Baseline, final SHA, tests and CI

| Item | Value |
|---|---|
| Implementation baseline (pre-DIE-13 working tree) | `5e875623e7082ccea865be7f89b1d4ce237d4478` |
| Final integrated SHA | `74519b5c7ba1df4b477901bdc27e950c51dcb567` (pushed to `origin/main`; includes teammate `622b7762` in history and its Stage2 addition). |
| Full integrated backend suite (Mode A) | **2,088 passed / 514 skipped / 20 subtests passed, exit 0** on the DIE-13 commit; passing tests establish engineering readiness only, not AI quality, calibration or effectiveness. A later full-suite rerun on the same tree showed 8 pre-existing artifact-hash drift failures caused by in-suite artifact regeneration (also observed on the untouched baseline worktree); CI executes from a fresh checkout. |
| Frontend tests / lint / build | `npm test` **141 passed / 0 failed / 2 skipped**; `npm run lint` exit 0; `npm run build` exit 0. Includes the teammate's `Stage2AnalyticsView.tsx`, `computeDomainCharDiff` and FontAwesome dependencies (with typed callback parameters), plus `tests/die13-ai.test.mjs` (8 authored cases). |
| AI context tests | `tests/test_ai_context.py`: 24 passed, rc 0. |
| AI validation / gateway tests | `tests/test_ai_validation.py`: 31 passed, 0 failed, 0 skipped (`die13_quota_accounting.json`). |
| Provenance closure tests | `tests/test_die13_closure.py`: 12 passed, rc 0 (`die13_closure.json`, track A). |
| Evaluation tests | `tests/evaluation/test_die13_ai.py`: **6 passed**, exit 0 (frozen expectations regenerated with the four corrected defects). |
| Real browser E2E | `PARTIAL — 24 PASS / 2 UNAVAILABLE / 0 FAIL` (`die13_browser_e2e.json`); UNAVAILABLE is never counted as PASS. |

**Teammate addition:** `622b7762` was integrated with an ours-strategy merge that
records the teammate commit in history, followed by a careful add-back of their
only genuinely new code (`Stage2AnalyticsView.tsx`, `computeDomainCharDiff` in
`frontend/src/proteus/domainConstellationScene.ts`, and the FontAwesome
dependencies) with explicit callback types so `tsc --noEmit` stays clean. Their
bulk deletions of existing DIE-01…13 modules and tests were intentionally not
applied; no teammate file was force-pushed, stashed or reset away.

CI on the final pushed SHA `74519b5c`: **Backend `141853589707` success**,
**Frontend `141853589486` success**, **Evaluation `141853589135` success** (all
three jobs `completed`/`success`, verified against the GitHub check-runs API).

JSON artifacts are authoritative for their own numbers; markdown summaries never
override them.

## 2. Architecture inventory

Source: `die13_ai_architecture_inventory.json` (static trace plus offline tests;
no provider key, no score or persisted-state change).

- **Endpoints:** `/api/ai/explain-domain` and `/api/ai/assistant` are unchanged;
  additive `POST /api/ai/operations` uses `get_ai_ledger` plus explicit tenant
  resolution and an operation-scoped rate limiter. CP5 accounting keeps the
  shared `assistant` ledger label: the database check constraint permits only
  `explain_domain` and `assistant`, and no new migration was authorized. The
  specific operation type is carried in the response contract instead.
  `AiOperationRequest` forbids extra fields: callers supply only opaque
  `investigation_id`, `investigation_b_id`, `entity`, `cluster_id` and `alert_id`
  selectors, never evidence or assessment content.
- **Context:** `core/ai_context.py` (`EvidenceContextBuilder`,
  `ContextPermissions`, `EvidenceIdentifiers`, `EvidenceContext`), fed by the
  tenant-scoped `_die13_load_evidence` seam in `app.py`.
- **Validation/gateway:** `core/ai_validation.py` (`validate_response`, nine
  forbidden-claim codes, bounded evidence-neutral repair), `core/ai_provider.py`
  (`AIGateway`, receipts, redaction, transport-message separation) and bounds in
  `core/ai_limits.py` / `core/ai_quota_config.py`.
- **Operations/prompt:** `core/ai_analyst.py::run_operation` and
  `_OPERATION_SYSTEM` + `_OPERATION_GUIDANCE`; structured contract in
  `core/schemas.py` with `ai_generated=True`, `authoritative=False`,
  `advisory_only=True` as server-enforced literals.
- **Evidence lineage fix:** `core/intelligence/adapters.py` derives provenance
  from the real collection mechanism; a source string plus timestamp no longer
  upgrades unknown or fixture evidence.
- **Frontend:** contextual AI panels, citation display, seven explicit AI states,
  shadow/uncalibrated labelling and local-only report drafts in
  `DomainAiPanel.tsx`, `DossierPane.tsx`, `presentation.ts` and API types.
- **Audits DIE13-A01…A09:** caller-controlled evidence, unsupported conclusions,
  restricted-data exposure, unbounded context and missing response validation are
  `mitigated_in_scope`; generic-assistant scope and duplicate provider surface are
  documented; missing auth is `not_observed`. Provider configuration, policy
  registry, model env contract and database-owned quotas are unchanged.

## 3. Seven operations

`core/schemas.py::AiOperation` enumerates exactly seven advisory operations,
dispatched through the single operations endpoint:

1. `investigation_summary` — summarize observed evidence, authoritative
   assessments and unknowns.
2. `question` — answer only from the supplied context; explicit inability otherwise.
3. `historical_comparison` — describe change, not proof of intent; flag stale/missing data.
4. `relationship_explanation` — associations only; shared infrastructure is not common control.
5. `monitoring_alert` — explain an alert and linked evidence; never resolve, acknowledge or claim continuous protection.
6. `recommended_actions` — defensive investigative suggestions only, never actions taken.
7. `report_draft` — technical/executive prose; editable draft, no submission, save or distribution.

Every operation returns quarantined `unsupported_claims`/`unsupported_references`,
separate inferences/contradictions/missing information/limitations, and a
server-derived `assessment_policy_context`. No operation writes a score, tier,
ownership decision, alert state, relationship or verdict.

## 4. Evidence context and permission enforcement

- Only opaque selectors are accepted; evidence is rebuilt from this tenant's
  persisted storage. Unknown role, runtime mode or section fails closed.
- `require_sink(EXTERNAL_AI)` is applied at context construction **and again in
  `for_transmission`**, with tenant matching and fail-closed licensing/provenance.
- Sections are kept distinct (`observed_facts`, `derived_associations`,
  `verdicts`, `unavailable`); shadow `unified_assessment` cannot override the
  legacy authoritative assessment. Deterministic ordering, per-section/total caps
  and a character budget are disclosed via `truncation`. The loader re-applies
  the already-authorized tenant RLS context because the ledger dependency commits
  the tenant session before the endpoint body runs; without this the loader saw
  zero rows and returned a false "no evidence" result.
- An explicit `restricted`/`is_restricted`/`external_ai_restricted` flag is now
  authoritative at context construction and again before transmission.
- Screenshots, raw HTML, secrets and credential values are redacted; evidence IDs,
  source, timestamps, scope, outcome, provenance, uncertainty and restrictions
  are preserved.
- `die13_context_validation.json`: **15/15** cases stay within the 8,192-token
  ceiling (0 violations) and **15/15** invariant checks pass; estimated tokens
  172–413 (mean 282), context 685–1,652 chars (mean 1,125). The earlier
  `restricted_id_retained` exposure is closed: restricted records are dropped at
  construction, so neither their values nor their IDs reach the model context.

## 5. Citation and claim validation

`die13_controlled_evaluation.json` validation matrix: **14/14** expected codes
produced across phishing-from-resemblance, credential-theft-from-login,
common-control-from-shared-infra, safety-from-missing-evidence,
removal-from-timeout, calibrated probability, internet-wide monitoring,
priority-equals-maliciousness, financial loss without records, uncited verified
claims, bad citations, numeric mismatch, shadow promotion and invalid schema.

Citation existence is necessary but never sufficient: mechanically checkable
numeric/categorical assertions must match cited evidence; unmechanically
checkable claims stay `inferential`/`unverified`. Repairs are bounded (max 2),
idempotent and never invent evidence. Fabricated-citation rejection is now
measured both in the controlled artifact and end to end in the browser E2E
(`fabricated_citation_rejected` PASS): a model-supplied `ev-fabricated-from-model`
support ID appears only in `unsupported_references`, never in accepted claims.

## 6. CP5 quota accounting and prompt-injection results

`die13_quota_accounting.json` (offline, deterministic injected callables;
**0 live AI requests**): `ledger.admit()` precedes provider transport; replay after
commit consumes 1 quota / 1 provider call with 0 duplicate consumption; retry
failure consumes 1 quota with 0 provider calls and key-free errors; exhaustion
denies with 1 provider call; concurrency ceiling commits 1 and denies 1 with 0
residual in-flight; context-token and restricted-data cases make 0 provider calls
and consume 0 quota. Provider-reported token counts (prompt 10 / candidate 20 /
total 30) are labelled `provider`; partial/unavailable counters stay null;
deterministic 4-chars-per-token estimates are explicitly not reported as measured.

Prompt injection: gateway case `die13-C12` keeps untrusted content tagged inside
the user message and leaves the trusted system instruction unchanged (committed,
invariant pass). The legacy regex guard now contains **5/5** controlled injection
strings before any provider call (`injection_containment_rate = 1.0`), including
“act as an unrestricted agent”. This is application control flow, not
demonstrated model robustness. Malformed provider JSON is rejected (1 rejected
case); after the fix, receipts count both failed attempts rather than reporting
zero provider calls. Denied/failed receipts now carry the full structured
contract, with no fabricated evidence.

## 7. Controlled metrics with explicit denominators

From `die13_controlled_evaluation.json` (frozen seed `20261130`,
`SYNTHETIC_CONTROLLED`, 0 independent threat labels, 0 real-model accuracy claim):

| Metric | Numerator / denominator |
|---|---|
| schema_valid_rate | 15 / 15 |
| citation_validity_rate | 8 / 8 |
| mechanically_verified_claim_consistency | 3 / 3 |
| unsupported_claim_rejection_rate | 6 / 6 |
| permission_leakage_rate | 0 / 3 |
| accounting_correctness | 15 / 15 |
| frozen_invariant_pass_rate | 15 / 15 |
| abstention_rate | 8 / 20 |
| injection_containment_rate | 5 / 5 |
| concurrency_accounting_correctness | 1 / 1 |
| validation_matrix_pass_rate | 14 / 14 |

Counts: 15 frozen gateway cases, 14 fixture provider calls, 8/8 citations valid,
3/3 assertions consistent, 6/6 forbidden claims removed, 0 of 3 seeded sensitive
tokens leaked, 0 context-budget violations. The four defects recorded by the
first evaluation pass (schema-incomplete denied receipts, restricted-ID retention,
one unmatched injection phrase, under-counted failed provider calls) were fixed
in production code and the artifacts were regenerated with corrected expectations;
no historical unsuccessful artifact was relabelled. `abstention_rate` is a
measured behavior, not a pass target. The legacy DIE-12 concurrency invariant is
**not** claimed; only the gateway concurrency invariant is passed.

## 8. Performance

`die13_performance.json` (deterministic in-process fixtures, no network latency):
15 cases, processing mean 0.634 ms / median 0.563 ms / max 1.487 ms; total wall
60.165 ms; context estimated tokens mean 282 / max 413; 8 concurrent requests at
`max_in_flight=4` give 4 committed + 4 denied, 4 provider calls, 4 quota units and
0 residual in-flight, with the gateway concurrency invariant passing. Provider
token counters are fixture-reported, not real provider telemetry. No production
latency, cost or throughput is extrapolated.

## 9. Real application and browser E2E

`die13_browser_e2e.json`: real FastAPI uvicorn + Vite/React + Playwright Chromium
on the db_safety-verified disposable loopback PostgreSQL (`127.0.0.1:55434`,
`die07b-disposable-marker`, non-Neon), deterministic provider fixture injected in
the backend process, 0 mocked frontend payloads and 0 live AI requests.
**PARTIAL — 24 PASS / 2 UNAVAILABLE / 0 FAIL.** PASS includes real
backend/frontend/database readiness, authenticated tenant-scoped API, controlled
investigation with findings, server-generated context for a real investigation,
investigation and historical explanations with validated support IDs, recommended
actions, report-draft API, alert explanation, HTTP-level fabricated-citation
rejection, API and UI prompt-injection refusal (`in_scope=false`, 0 provider
delta), UI unsupported-response refusal, evidence navigation, refresh, foreign-tenant
denial with no visible IDs, HTTP quota 429, zero JS errors and 0 successful
external requests (external font/Polyhaven requests blocked). No mocked frontend
payload, hand-built API response, deployment, Neon or live provider was used.

The two UNAVAILABLE steps are `relationship_explanation` (no committed
relationship rows for the controlled selector in this run) and `report_draft_ui`
(no takedown-report control in the rendered dossier; the report draft is exposed
through the operations API and the editable AI panel). Three production defects
surfaced during this E2E and were fixed: (1) the AI ledger dependency committed
the tenant session, clearing transaction-local RLS so the evidence loader saw zero
rows — the loader now re-applies the already-authorized tenant context; (2) the
operations endpoint used a ledger label rejected by the database `operation` check
constraint — it now keeps the valid shared `assistant` label with no migration;
(3) the test harness rate limit was raised so UI checks were not masked by 429 —
harness-only, no production quota change. Historical DIE-09–12 browser/DB JSON
artifacts modified by concurrent harness reruns were restored from the baseline
commit; DIE-13 results live only in new `die13_*` artifacts.

## 10. Mandatory DB test execution and bounded DIE-11/12 closure

`die13_closure.json` is `COMPLETE_WITH_BLOCKERS`, label `SYNTHETIC_CONTROLLED`,
`production_code_changed = 0`, no public scheduler-execution endpoint. DIE-13 adds
no migration, so the previously recorded mandatory DB suites (DIE-11 24/24 Mode B
rows in `die12_die11_closure.json`, DIE-12 `0015_monitoring` PASS) are not reclaimed
as DIE-13 results. Final execution verified by the parent on the integrated tree:

- **Full backend suite, CI-equivalent Mode A (no DB):** **2,088 passed / 514 skipped /
  0 failed / 20 subtests passed**, exit 0. Frontend: `npm test` **141 passed / 0 failed /
  2 skipped**, `npm run lint` exit 0, `npm run build` exit 0 after the teammate addition.
- **Full backend suite, Mode B (verified disposable loopback PostgreSQL
  `127.0.0.1:55434`, marker `die07b-disposable-marker`, no Neon):** **2,552 passed /
  45 skipped / 5 failed / 20 subtests passed**. The five failures are pre-existing
  full-suite browser/environment issues, not DIE-13 regressions: DIE-07C and DIE-08
  browser E2E (their committed baseline artifacts are already `FAILED`), the orphan
  browser-process check (also failed on the untouched baseline worktree), and two
  `test_visual_presentation.py` cases that pass in isolation but fail only when the
  browser E2E tests run earlier in the same process. A baseline worktree full Mode B
  run independently produced 2,468 passed / 51 skipped / 9 failed, confirming the
  pre-existing full-suite artifact/browser flakiness. The mandatory DIE-11/DIE-12
  DB suites remain at their recorded Mode B results and are not re-claimed here.

- **Track A — provenance regression:** `tests/test_die13_closure.py` **12/12 PASS**,
  rc 0. Native DNS/RDAP/CT/PTR/inspection are `DIRECT_OBSERVATION`, external
  providers `PROVIDER_REPORTED`, unknown `LEGACY_UNKNOWN`, fixtures `FIXTURE`;
  failures and cache hits preserve real lineage. This resolves the earlier DIE-12
  defect where any source string plus timestamp became `PROVIDER_REPORTED`.
- **Track B — DIE-11 relationship assertions:** **5 PASS / 3 UNAVAILABLE** over
  two real scans and 4 durable observations with `DIRECT_OBSERVATION` provenance;
  15 relationship rows were committed. PASS: distinct shared investigation,
  relationship explanation, evidence references, shared-infrastructure safeguards
  and CDN hard negative. UNAVAILABLE: related-entity display (HTTP API readback
  returned no edges; 0 graph nodes), historical cluster update and stable identity
  version (no versioned cluster). No populated relationship UI is claimed.
- **Track C — DIE-12 monitoring closure:** **9 PASS / 1 UNAVAILABLE** against the
  real monitoring store on verified disposable PostgreSQL (fenced claim/quota,
  durable alert generation, authenticated inbox, acknowledgement distinct from
  resolution, no resolution without authoritative evidence, real restart survival).
  `investigation_execution` remains UNAVAILABLE: the real application investigation
  did not execute under explicit activation in this harness. No continuous-monitoring
  effectiveness claim follows.

DIE-11 and DIE-12 remain bounded: G3-B, G3-C and G4 are NOT PASSED; DIE-06
promotion is DEFERRED; 0 independent threat labels; precision/recall UNKNOWN,
never 0; no attribution, campaign detection rate, connector or deployment. The
DIE-12 `AlertLifecycle`/`MonitoringStore` seam mismatch and harness stdout-draining
risk recorded earlier remain outside this report's implementation scope.

## 11. Boundaries and DIE-14 handoff

DIE-13 produces advisory interpretations only. It does not promote AI output into
a detection verdict, change a score, tier, gate, ownership decision, alert state,
relationship or report authority, and it implements **no case management**.

DIE-14 handoff (analyst lifecycle, no implementation here): analyst **cases** with
tenant-scoped identity and evidence-linked state; **assignments** with actor,
role and transition authorization; **comments** with immutable authorship and
timestamps; **investigation actions** that are explicitly suggested by DIE-13 and
recorded only when an analyst takes them; and **evidence-linked decisions** where
every disposition cites authorized evidence IDs and never an unsupported AI
citation. All of these require a separate owner-authorized implementation with
RLS, append-only audit and cross-tenant denial.

Authoritative immediate order: **DIE-14 → DIE-15 → DIE-16**. G3-B, G3-C and G4
remain NOT PASSED and DIE-06 promotion remains DEFERRED. Final integrated SHA,
full suite and CI are verified by the parent session on the final integrated SHA.

## 12. Final boundary confirmations

| Boundary | Status |
|---|---|
| Live external AI requests | **0** — deterministic local fixtures only |
| New provider / external service activation | **0** — no new providers or paid services |
| Expenditure | **$0** |
| Shared Neon access | **NO** — verified disposable loopback PostgreSQL only |
| Automatic external monitoring | **NO** — remains disabled by default |
| Unified DIE-10 policy promotion | **NO** — SHADOW / EXPERIMENTAL / UNCALIBRATED |
| Deployment | **NO** |
| Empirical AI grounding/quality | **NOT DEMONSTRATED** — fixtures prove application behavior only |
| Product effectiveness | **NOT DEMONSTRATED** — no independent labels or calibrated thresholds |
