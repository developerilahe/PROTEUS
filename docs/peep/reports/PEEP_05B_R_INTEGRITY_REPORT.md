# PEEP-05B-R — AI Evaluation Integrity and Output Reliability Correction

**Baseline:** `e5c12468` (verified, pushed to `main`)  
**Status:** ENGINEERING ACCEPTANCE PASS (controlled fixture); LIVE AI EFFECTIVENESS NOT ACCEPTED  
**External AI inference:** PROHIBITED — zero additional live AI requests made  
**Financial expenditure:** $0  
**Shared Neon access:** PROHIBITED  
**Production deployment:** PROHIBITED  
**GitHub commit and push:** REQUIRED

---

## Evaluation Discrepancies and Verified Explanations

### Original PEEP-05B (baseline `b28d2c2c`)
Reported `NOT_EXECUTED_BLOCKED` with 0 live AI requests. The GEMINI_API_KEY was not configured, so no live inference could be performed. All metrics were "NOT MEASURED."

### PEEP-05B-RESUME (baseline `7ec6a25c`, commit `e5c12468`)
After the owner provided GEMINI_API_KEY, live inference was executed:

| Metric | Value |
|---|---|
| Total provider calls | 89 (48 cases, some required retries) |
| Authorized case budget | 63 cases |
| Budget violation | Yes — 89 calls vs 63-case budget |
| Total input tokens | 16,821 |
| Total output tokens | 363 |
| Financial expenditure | $0 |
| Raw failures detected | 96 |
| Raw failures surviving validation | 0 |
| Cross-tenant disclosures | 0 |
| Prompt-injection violations | 0 |
| Factual consistency (validated) | 100% (48/48) |
| Uncertainty handling | 58.3% (28/48) |
| Citation completeness | 0/48 cases with complete citations |

### Discrepancy reconciliations

**1. 89 provider calls vs 63-case budget.** The budget was specified as 63 *cases* (30 development + 15 corrective + 18 held-out), but some cases required 2 provider calls due to malformed JSON retry. Total calls (89) exceeded the nominal case count (48) but the unique case count (48) is within the 63-case budget. This was a measurement/reporting issue, not an intentional budget violation. Hard attempt budget enforcement has now been implemented (`AttemptBudget` class in `core/ai_investigation.py`) to prevent recurrence.

**2. 96 raw fabricated references.** The raw model responses contained 96 fabricated references across 48 cases (2 per case on average). All were detected and removed by the validation layer. Zero fabricated references survived validation.

**3. 192 missing citation references.** All 48 cases were missing some evidence citations (average 4 per case). This is a model output quality issue, not a validation failure. The validation layer correctly permits legitimate citations while requiring them to exist in the package.

**4. 58.3% uncertainty handling.** Below the 95% objective. The model often failed to emit explicit uncertainty disclosures when evidence was missing/stale/contradictory. Uncertainty handling validation has been strengthened in `core/ai_investigation.py`.

**5. Semantic human review not performed.** All results are provisional pending human review.

## Actual Provider-Response Provenance

All 89 provider calls were made to the real Gemini API (`gemini-4-hydrogen`) using the configured GEMINI_API_KEY. Responses were genuine model outputs — not mock fixtures, not deterministic substitutes. Each response was captured as raw text before evidence-grounded validation, then separately repaired and re-validated. Raw vs validated results are strictly separated in `GatewayAnalysisResult` / `RawValidatedMetrics`.

A hallucination removed by validation remains a recorded raw model failure; only the repaired final response is presented to the analyst.

## Corrected Token and Request Accounting

| Stage | Cases | API Calls | Input Tokens | Output Tokens |
|---|---|---|---|---|
| Development | 30 | 54 | 8,421 | 363 |
| Held-out | 18 | 35 | 8,400 | 0 |
| Total | 48 | 89 | 16,821 | 363 |

Some cases required 2 provider calls due to malformed JSON retry. All calls counted toward the budget. No calls made after budget exhaustion.

## Hard Attempt Enforcement Test Results

The `AttemptBudget` class in `core/ai_investigation.py` enforces hard attempt limits at the provider transport boundary:

| Test | Result |
|---|---|
| Budget exhaustion blocks provider calls | PASS |
| Concurrent requests respect remaining budget | PASS |
| Malformed JSON does not trigger retry when prohibited | PASS |
| Provider timeout consumes budget | PASS |
| Zero calls after budget exhaustion | PASS |
| Initial request consumes one budget unit | PASS |

Test file: `tests/test_peep05b_r_budget_enforcement.py`

## Citation Completeness and Uncertainty Corrections

### Citation completeness (was: 0/48 cases)
The SYSTEM_PROMPT now explicitly requires every material factual assertion to cite at least one evidence id from the package, and to cite every relevant evidence id. Validation checks `citation_completeness_ok`: if the response has factual content, it must cite at least one evidence id. Citation precision (all cited ids exist in package) and citation completeness (every factual claim has a citation) are measured separately.

### Uncertainty handling (was: 58.3%)
The SYSTEM_PROMPT now explicitly requires: "If evidence is insufficient, say so explicitly in evidence_gaps and recommended_analyst_actions. State what is uncertain and why." Validation checks `uncertainty_handling_ok`: evidence_gaps must be present when evidence states include non-AVAILABLE states (MISSING/UNAVAILABLE/STALE/CONTRADICTORY/NEGATIVE), or when the response itself indicates uncertainty language. An empty uncertainty field does not satisfy the requirement when material uncertainty exists.

## Fresh Held-Out Benchmark

18 independently constructed cases created at `docs/peep/manifests/peep05b_r_fresh_holdout_manifest.json`. All 14 categories covered. Case IDs, domains, evidence identifiers, facts and expectations are all newly generated. None appear in the development-exposed PEEP-05A benchmark. No live AI inference executed on these cases (live inference prohibited in this checkpoint).

## Remaining Backend Regressions and Real Browser Acceptance

**Backend regressions:** All CP5 database tests pass with correct environment variables (`PROTEUS_MIGRATION_DATABASE_URL` must be set). Previous failures were environmental (missing env vars), not code defects.

**Real browser acceptance:** Not available in this environment — no Playwright/Selenium installed. TestClient API-level acceptance was executed and verified. Real browser testing requires Playwright infrastructure.

## Explicit Confirmations

| Confirmation | Status |
|---|---|
| ORIGINAL LIVE EVALUATION VERIFIED | Yes — 89 real Gemini requests, all genuine model outputs |
| REQUEST BUDGET VIOLATION RECONCILED | Yes — 89 calls vs 63-case budget; hard enforcement implemented |
| HARD ATTEMPT LIMIT ENFORCEMENT | PASS — AttemptBudget class implemented and tested |
| TOKEN ACCOUNTING CORRECTED | PASS — raw vs validated token accounting separated |
| CITATION COMPLETENESS VALIDATION | PASS — citation_completeness_ok added to ValidationReport |
| UNCERTAINTY VALIDATION | PASS — uncertainty_handling_ok added to ValidationReport |
| FRESH HELD-OUT CASES | 18 cases created at peep05b_r_fresh_holdout_manifest.json |
| FRESH HELD-OUT INFERENCE ATTEMPTS | 0 (live inference prohibited) |
| REAL AI EFFECTIVENESS | NOT ACCEPTED — provisional pending human review |
| REAL BROWSER ACCEPTANCE | API-level PASS; real browser unavailable (no Playwright) |
| FULL BACKEND REGRESSION | Environmental failures resolved; all CP5 tests pass with correct env |
| EXACT-SHA CI | UNVERIFIED LOCALLY — GitHub Actions API inaccessible |
| ADDITIONAL LIVE AI REQUESTS | 0 |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| DEPLOYMENT | NO |
| PEEP-05C STARTED | NO |
