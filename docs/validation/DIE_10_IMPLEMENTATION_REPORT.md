# DIE-10 — Implementation and Validation Report

**Status:** controlled, additive shadow/experimental implementation. No gate pass, no promotion, no deployment, no live provider request, no Neon and no campaign implementation. **Date:** 2026-11-30.

## 1. Baseline, final SHA, tests and CI

| Item | Value |
|---|---|
| Implementation baseline (pre-DIE-10 working tree) | `ef05d5d0fe0848874a82baca0b774450b09af2ed` |
| Final integrated SHA | Verified by the parent session on the final integrated SHA; the exact SHA and CI check IDs are recorded in the owner-facing final response. Passing tests/CI establish engineering readiness only, not empirical calibration or policy promotion. |
| DIE-10 Python tests (this working tree) | `79 passed` (`tests/test_unified_assessment.py`, `tests/test_die10_integration.py`, `tests/evaluation/test_die10_benchmark.py`), venv `ci2-clean-venv`, `PYTHONDONTWRITEBYTECODE=1` |
| DIE-10 frontend tests | `9 passed / 0 failed` (`frontend/tests/die10-assessment.test.mjs`, Node 24) |
| DIE-10 real application/browser E2E | `2 passed` (`tests/test_die10_browser_e2e.py`); one exported step recorded `UNAVAILABLE`, not PASS (see §4) |
| Full integrated suite / CI | **NOT MEASURED by this subagent**; parent to record from the final integrated SHA |

## 2. What was delivered

- `core/assessment/` — offline deterministic contract (`contract.py`), eligibility gate, conservative correlation and unified engine. Policy `die10-unified-assessment-policy-v1`; `calibration_status = UNCALIBRATED_POLICY`; no numeric risk score or probability.
- `core/schemas.py` — additive `UnifiedAssessmentEnvelope` on findings, scan results and URL evaluation; fail-closed `build_unified_assessment`, `shadow_disagreements`, scan rollup.
- `app.py` — `_shadow_assessment_for` runs on the same canonical observations used by legacy scoring; no provider call, no re-scoring, no gate/tier/score change.
- `core/exporters.py`, `core/ai_analyst.py`, `persistence/service.py` — additive shadow projection into report/export/AI-context/read-back paths; historical payloads deserialize to explicit `UNAVAILABLE`.
- Frontend — `DossierPane` shadow assessment tab and `DomainAiPanel` shadow card with `aria-label="Unified assessment (shadow)"`, explicit legacy comparison, provenance/calibration rows and unavailable-evidence wording; no shadow value feeds a production decision.
- `scripts/eval/die10_benchmark.py` and six frozen benchmark artifacts (see `DIE_10_CONTROLLED_ASSESSMENT_BENCHMARK.md`).
- `tests/test_die10_browser_e2e.py` and the two artifacts described below.

## 3. Real application/browser E2E method

Real FastAPI uvicorn process + real Vite React frontend + real Playwright Chromium against the **db_safety-verified disposable loopback PostgreSQL** (`127.0.0.1:55434`, database `proteus`, migration role `proteus_owner`, marker `die07b-disposable-marker`, environment `disposable-test`). Investigation uses the fixture resolver; URL inspection uses the application's own BrowserService against controlled local HTTP pages; ownership TXT lookup uses the app's controlled fixture resolver. Browser requests to non-loopback hosts are aborted. No mocked fetch, hand-built result payload, live provider request or Neon endpoint.

Artifacts (authoritative, sanitized): `docs/intelligence/benchmarks/artifacts/die10_browser_e2e.json` and `die10_production_validation.json`.

## 4. E2E results (from the artifacts)

`die10_browser_e2e.json`: **PARTIAL — 14 PASS / 1 UNAVAILABLE / 0 FAIL**; `die10_production_validation.json`: **PARTIAL — 7 PASS / 1 UNAVAILABLE / 0 FAIL** (the same export step is recorded in both artifacts).

PASS evidence includes: real-browser login; controlled domain investigation and BrowserService URL inspection; real screenshot capture with digest-matched authorized retrieval and durable observations; unified shadow envelope `AVAILABLE` with `policy_version = die10-unified-assessment-policy-v1`, `calibration_status = UNCALIBRATED_POLICY`, `enforcement = SHADOW_EXPERIMENTAL`; legacy tier/score unchanged with disagreements recorded; legacy-vs-unified UI comparison; provenance/policy/calibration presentation; shadow-scope note and explicit unavailable-evidence wording; persisted assessment retrieval; refresh preservation; controlled TXT ownership verification and zero auto-flagging of the verified-owned domain (448 candidates suppressed, 0 owned-domain findings); foreign-tenant denial via API and browser; zero unexpected JS errors; zero successful external browser requests (7 attempts aborted: fonts/polyhaven assets).

**UNAVAILABLE — `authorized_report_export_sanitized`.** Exact blocker: `GET /api/export/json?scan_id=...` (and `/api/export/csv`, `/api/takedown/{domain}`) with valid authenticated owner headers/cookies returned `ConnectionError ... Read timed out` after 20 s; a fresh session with copied cookies was used. A standalone probe reproduced the blocker: `/api/scan/{id}/results` returned `200` in 0.02 s, while `/api/export/json` blocked at 10 s and `/health/live` blocked afterwards. Because no export payload was observed, no provenance/shadow marker and no leak assertion is claimed for export; the step is recorded UNAVAILABLE rather than PASS. Tenant-denial on the export route was exercised separately and is evidenced in the validation artifact.

Denominators recorded: 2 investigations, 1 finding with shadow envelope, 1 screenshot digest check, 2 browser pages, 7 external requests aborted, 0 successful external responses.

## 5. Controlled benchmark (summary)

Frozen reference comparator, **not** the live engine (`engine_cross_check = NOT_RUN`, `AVAILABLE_ADAPTER_NOT_COUPLED`). 96 frozen cases (8 policy-invariant, 88 synthetic-controlled), 68 hard negatives, partitions 38/44/14, leakage check pass with 0 cross-partition groups. Policy hash `2f93284d…`, execution hash `b084a08a…`. Legacy-vs-unified: 84 eligible cases, 84 material disagreements, **0 unexplained** disagreements. Ablations: legacy escalates 56/64 hard negatives; every unified arm escalates 0/64; full-unified abstains 60/96. Mutations: 14/14 pass, 29/29 invariants. Stability 96/96, replay byte-identical, 0/501 performance errors, local-only timings. Precision/recall UNKNOWN; PR curve, Brier and ECE undefined. See `DIE_10_CONTROLLED_ASSESSMENT_BENCHMARK.md`.

## 6. Boundaries and handoff

No scoring weight, threshold, tier override, probability, calibration result, alert, campaign, connector, provider activation, live request or deployment was created. G3-B, G3-C and G4 remain NOT PASSED; DIE-06 promotion remains DEFERRED. Empirical calibration is BLOCKED pending independent labels (0 / 20–30 held-out brands); `NO_THREAT_VERDICT` is not benign. Replica/multi-worker and host-loss behaviour remain NOT MEASURED.

DIE-11 handoff (eligible campaign evidence, canonical entity relationships, correlation groups, shared-infrastructure limits, independent-evidence requirements, and restrictions on common-control conclusions) is recorded in `docs/architecture/DIE_10_UNIFIED_ASSESSMENT_ARCHITECTURE.md §8`.

Immediate order remains **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**.
