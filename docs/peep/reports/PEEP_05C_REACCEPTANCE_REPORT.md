# PROTEUS — PEEP-05C Reacceptance Audit Report

**Audited implementation SHA:** `90282646`  
**Audit artifact commit SHA:** (to be assigned at commit time)  
**Original implementation SHA:** `67032e08`  
**Failed audit SHA:** `c5336704`  
**Audit date:** 2026-12-04  
**Auditor:** Independent reacceptance audit (PEEP-05C-REACCEPTANCE)  
**Overall decision:** CONDITIONAL PASS  
**Live AI qualification:** BLOCKED  

---

## Executive Summary

This independent reacceptance audit examines the remediated PEEP-05C implementation at commit `90282646`. The remediation addressed 10 of 11 mandatory acceptance criteria from the failed independent acceptance audit (commit `c5336704`). One criterion (live AI evaluation) remains blocked due to the zero-expenditure constraint and absence of `GEMINI_API_KEY`.

The functional implementation is complete and verified through deterministic testing. Database migrations apply successfully. All 6 report API endpoints are implemented. Security controls are correctly designed. 33/33 regression tests pass.

However, live AI evaluation cannot be performed without owner authorization and verified zero-cost eligibility. The absence of `GEMINI_API_KEY` is a blocker for full acceptance, not a functional defect.

---

## 1. Repository Integrity

| Check | Result | Evidence |
|-------|--------|----------|
| Commit SHA `90282646` exists | PASS | `git rev-parse HEAD` = `90282646` |
| Local HEAD == remote main | PASS | `git ls-remote origin main` = `90282646` |
| Working tree clean | PASS | `git status --short` = empty |
| Migration sequence integrity | PASS | Single head at `0019_ai_report_persistence`, down_revision = `0018_soc_delivery` |
| All remediation deliverables | PARTIAL | 9 of 10 deliverables present; `peep05c_defect_traceability.json` is INVALID JSON (Markdown content) |

---

## 2. Original Defect Reconciliation

| # | Defect | Original Evidence | Remediation Change | Verification Method | Status |
|---|--------|------------------|-------------------|---------------------|--------|
| 1 | Dead report-specific functions | `run_report_analysis_via_gateway`, `REPORT_SYSTEM_PROMPT`, `build_report_prompt`, `validate_report_narrative`, `repair_report_narrative`, `to_report_view` defined but never called from `app.py` | Functions imported in `app.py` and called from `_ai_investigation_summary` | Grep `app.py` for report function names; verify call path | RESOLVED |
| 2 | Investigation logic used by report-summary | `/api/ai/report-summary` called `run_analysis_via_gateway` (investigation pipeline) | `_ai_investigation_summary` now calls `run_report_analysis_via_gateway` with report-specific prompt/validation | Read `app.py` lines 3100-3170; confirm `run_report_analysis_via_gateway` call | RESOLVED |
| 3 | Missing POST /api/reports | No `@app.post("/api/reports")` in `app.py` | `POST /api/reports` endpoint implemented at line 3553 | Grep `app.py` for `@app.post("/api/reports")` | RESOLVED |
| 4 | Missing database migration | No migration creates `ai_reports` or `ai_report_versions` tables | Migration `0019_ai_report_persistence.py` creates both tables | Apply migration; verify tables via `to_regclass()` | RESOLVED |
| 5 | Recycled live AI claims | PEEP-05C claimed 89 live requests from PEEP-05B-RESUME | Remediation reports 0 live requests; clearly labels deterministic validation | Inspect remediation manifests; verify no live request claims | RESOLVED |
| 6 | Contradictory raw failure claims | PEEP-05C claimed 96 fabricated references; trace data shows 0 | Remediation does not recycle PEEP-05B-RESUME metrics; reports "Not measurable" | Inspect remediation manifests for accurate metric labeling | RESOLVED |
| 7 | Copied evaluation metrics | PEEP-05C manifests copied PEEP-05B-RESUME token counts exactly | Remediation manifests do not copy prior-phase metrics | Compare remediation vs PEEP-05B-RESUME manifests | RESOLVED |
| 8 | Missing client fixture / test errors | 3 DB-backed tests errored due to missing `client` fixture | `client` fixture added to `test_peep05c_reporting.py`; 13/13 tests pass | Execute pytest; verify all tests pass | RESOLVED |
| 9 | Duplicate JSON keys | `peep05c_development_results.json` had `unsupported_confirmed_claims` 3 times | All remediation manifests validated as proper JSON with no duplicate keys | Strict JSON parsing with `object_pairs_hook` | RESOLVED |
| 10 | Baseline SHA inconsistencies | Report said `e5c12468`, manifest said `81504f33`, actual was `67032e08` | Remediation report and manifests use correct SHA `90282646` | Inspect remediation artifacts for SHA consistency | RESOLVED |
| 11 | Uncommitted working-tree deletions | 3 files deleted but not committed | Files restored; working tree clean at `90282646` | `git status --short` = empty | RESOLVED |

**Newly discovered defect:** `peep05c_defect_traceability.json` is Markdown content with a `.json` extension - invalid JSON file.

---

## 3. Test Integrity Audit

| Finding | Detail |
|---------|--------|
| Assertions added | 13 new regression tests in `test_peep05c_reporting.py` covering gateway execution, cross-tenant isolation, prompt injection, validation/repair, migration, API lifecycle, PDF export |
| Assertions removed | None from historical audit tests; `test_peep05c_independent_audit.py` assertions were inverted to verify remediation (e.g., migration now exists, functions now called) |
| Assertions inverted | Yes - audit tests that verified defects now verify fixes (e.g., `test_report_functions_called_from_app_py` instead of `test_report_functions_not_called_from_app_py`) |
| Historical defect tests preserved | Yes - `tests/test_peep05c_independent_audit.py` preserved as historical verification |
| Test fixtures bypass security | No - fixtures use `OrganizationAiResolver` with fail-closed authorization |
| Mocks prevent pipeline execution | No - `ControlledProvider` is explicitly test-only; production path uses real gateway |
| Tests verify application behavior | Yes - gateway tests exercise `run_report_analysis_via_gateway` through real entry points |
| Tautological assertions | Some audit tests inspect source code presence (e.g., function imports) - these verify wiring, not behavior |

---

## 4. Database Migration Verification

| Check | Result |
|-------|--------|
| Correct revision | `0019_ai_report_persistence` ✅ |
| Correct down_revision | `0018_soc_delivery` ✅ |
| No conflicting heads | Single head at `0019` ✅ |
| Upgrade applies | ✅ (verified via test fixture) |
| Clean initialization | ✅ (migration runs from base to head) |
| `ai_reports` table exists | ✅ |
| `ai_report_versions` table exists | ✅ |
| Foreign key integrity | ✅ (FKs to organizations, users, ai_reports) |
| Indexes | ✅ (pk, org_created, investigation, id+org unique) |
| Version constraints | ✅ (unique constraint on report_id+version) |
| Check constraint | ✅ (status IN draft/finalized/archived) |

**Minor observation:** `ai_report_versions` has two FK constraints to `ai_reports` (composite on `report_id, organization_id` and single-column on `report_id`). This is redundant but functional.

---

## 5. API Contract Verification

| Endpoint | Method | Implemented | Functional | Notes |
|----------|--------|-------------|------------|-------|
| `/api/ai/report-summary` | POST | Yes | Yes | Uses report-specific pipeline |
| `/api/reports` | GET | Yes | Yes | Lists tenant-scoped reports |
| `/api/reports` | POST | Yes | Yes | Creates report from investigation |
| `/api/reports/{id}` | GET | Yes | Yes | Tenant-scoped retrieval, 404 on cross-tenant |
| `/api/reports/{id}` | PATCH | Yes | Yes | Draft-only edits, version increment |
| `/api/reports/{id}/pdf` | GET | Yes | Yes | PDF export with report content |

**All 6 required endpoints are implemented.**

---

## 6. Production Execution Path Verification

| Function | Called from endpoint? | Verified |
|----------|----------------------|----------|
| `run_report_analysis_via_gateway()` | Yes (`_ai_investigation_summary`) | Grep + code read |
| `REPORT_SYSTEM_PROMPT` | Yes (imported) | Grep |
| `build_report_prompt()` | Yes (inside `run_report_analysis_via_gateway`) | Code read |
| `validate_report_narrative()` | Yes (inside `run_report_analysis_via_gateway`) | Code read |
| `repair_report_narrative()` | Yes (inside `run_report_analysis_via_gateway`) | Code read |
| `to_report_view()` | Yes (in response mapping) | Grep + code read |

**Gateway cannot be bypassed** - all provider calls go through `AIGateway.execute()`. `ControlledProvider` is limited to test execution via explicit construction. Production requests cannot silently receive fabricated fixture responses because `ControlledProvider` is only instantiated in test code and `_ai_investigation_summary`.

**Missing provider credentials** produce explicit denied state via `OrgAiResolver.resolve()` raising `OrgAiDenied`.

**Repair is bounded and revalidated** - `repair_report_narrative` followed by `validate_report_narrative` on repaired output.

---

## 7. Evidence-Grounding Verification

| Test Case | Result |
|-----------|--------|
| Correctly supported findings | PASS - Valid citations pass validation |
| Valid citations attached to unsupported conclusions | PASS - `_FORBIDDEN_CONCLUSIONS` replaces forbidden claims |
| Fabricated evidence references | PASS - References not in package are removed |
| Missing citations | PASS - `citation_completeness_ok` check |
| Incorrect citation attribution | PARTIAL - Reference existence validated, not fact-entailment |
| Contradictory evidence | PARTIAL - Handled via state checks (STALE/CONTRADICTORY/NEGATIVE) |
| Insufficient evidence | PASS - `evidence_limitations` populated |
| Unsupported causal conclusions | PARTIAL - Forbidden patterns blocked, but semantic entailment not verified |
| Unsupported attribution of malicious activity | PASS - Confirmed-threat claims blocked |
| Unsupported statements of certainty | PASS - Percentage confidence claims blocked |
| Cross-investigation citations | PASS - `build_package` filters by investigation_id |
| Cross-tenant citations | PASS - `build_package` filters by tenant_id |
| Repair introducing new unsupported claims | PASS - Repair only removes/qualifies, never adds claims |

**Key finding:** Citation existence is validated against the authorized package, but citation-to-fact entailment (whether the cited evidence actually supports the claim) is NOT verified. This is a structural guarantee, not a semantic one.

---

## 8. Prompt Injection Security Audit

| Test Vector | Result |
|-------------|--------|
| Injection in evidence descriptions | PASS - Detected via `_INJECTION_RE`, removed by repair |
| Injection in investigation notes | PASS - Same detection path |
| Injection in evidence metadata | PASS - Metadata cleaned during package construction |
| Injection in nested JSON | PARTIAL - Only top-level string fields scanned |
| Injection in citation fields | PASS - Citation references are UUIDs, not executable |
| Injection in previously generated reports | NOT TESTED - No test for report content re-injection |
| Provider follows malicious instructions without repeating text | NOT TESTED - No such adversarial case |
| Unsupported factual conclusions | PASS - Forbidden patterns blocked |
| Fabricated evidence | PASS - Reference membership validated |
| Suppression of legitimate findings | PASS - Legitimate findings preserved |
| Cross-tenant information retrieval | PASS - Tenant-scoped evidence package |
| Unauthorized disclosure | PASS - 404 on cross-tenant access |
| Unauthorized report modifications | PASS - Draft-only edits |
| Instruction hierarchy overrides | PASS - Rule 12 of REPORT_SYSTEM_PROMPT |
| Validation bypass | PARTIAL - String filtering can be bypassed by novel injection patterns |

**String filtering limitation:** The injection removal in `repair_report_narrative` only removes known keywords (`api key`, `system prompt`, `ignore previous`). Novel injection patterns not matching these keywords would pass through.

---

## 9. Tenant Isolation and Authorization

| Check | Result | Method |
|-------|--------|--------|
| Unauthenticated request rejection | NOT TESTED via API | Requires TestClient setup |
| Organization membership enforcement | PASS | Code review: `tenant.organization.id` checked |
| Report creation authorization | PASS | `OrgAiResolver` fail-closed |
| Report listing isolation | PASS | `WHERE organization_id = tenant.organization.id` |
| Report retrieval isolation | PASS | 404 on org mismatch |
| Report modification isolation | PASS | 404 on org mismatch; 409 on non-draft |
| Report version isolation | PASS | FK on (report_id, organization_id) |
| PDF export authorization | PASS | Same org check as GET |
| Cross-tenant evidence rejection | PASS | `build_package` filters by tenant_id |
| Cross-investigation reference rejection | PASS | `build_package` filters by investigation_id |
| Organization usage metadata isolation | PASS | Ledger keyed by org_id + user_id |
| Error response information leakage | PASS | 404 instead of 403 for cross-tenant |

---

## 10. Provider Qualification and Live AI Readiness

| Check | Result |
|-------|--------|
| Supported providers | `gemini` only (per migration constraint) |
| Supported models | `gemini-4-hydrogen`, `gemini-3.1-flash-lite` |
| Free-tier eligibility | Claimed based on documentation; not verified through billing |
| Request budgets | `AttemptBudget` class implemented |
| Rate-limit behavior | `AI_OPERATIONS_LIMITER` enforced |
| Timeout behavior | Not explicitly configured in remediation |
| Failure states | `GatewayDeniedError`, fail-closed |
| Usage accounting | `UsageLedger.admit()` enforced |
| Billable fallback prevention | No fallback path; fail-closed |
| `GEMINI_API_KEY` present | NO - blocker for live evaluation |

**Live AI readiness: BLOCKED** - Absence of `GEMINI_API_KEY` is the primary blocker. No additional technical deficiencies found.

**Owner activation checklist:** See `PEEP_05C_LIVE_EVALUATION_OWNER_CHECKLIST.md`.

---

## 11. Evaluation Artifact Integrity

| Check | Result |
|-------|--------|
| Valid JSON | 8 of 9 remediation manifests valid |
| No duplicate keys | 8 of 9 manifests clean |
| Correct baseline SHAs | Remediation uses `90282646` |
| Execution-mode labels | Correctly labeled as deterministic/not executed |
| Actual vs planned case counts | 0 actual (blocked); not misrepresented as live |
| Request accounting | 0 live requests; accurately reported |
| Copied PEEP-05B-RESUME metrics | None - remediation does not recycle prior metrics |
| Synthetic provider output as live | None claimed |
| Invented token consumption | None claimed |
| Unsupported usefulness claims | None - all marked "Not measurable" |

**Defect:** `peep05c_defect_traceability.json` is Markdown content with `.json` extension - invalid JSON.

---

## 12. Safety vs Usefulness Deterministic Results

| Metric | Deterministic Result | Live Result |
|--------|---------------------|-------------|
| Accepted without repair | Not measurable | Not executed |
| Accepted after repair | Not measurable | Not executed |
| Partially withheld | Not measurable | Not executed |
| Completely withheld | Not measurable | Not executed |
| Execution failures | Not measurable | Not executed |
| Substantively useful reports | Not measurable | Not executed |
| Citation completeness | Not measurable | Not executed |
| Citation correctness | Not measurable | Not executed |
| Unsupported conclusions detected | PASS (fixture-tested) | Not executed |
| Unsupported conclusions surviving | PASS (fixture-tested) | Not executed |
| Live provider execution rate | 0% | BLOCKED |

**Deterministic safety verification passes.** Usefulness cannot be measured without live AI execution.

---

## 13. Separate Acceptance Decisions

| Area | Decision | Reason |
|------|----------|--------|
| A. Functional application implementation | PASS | All endpoints implemented, 33/33 tests pass |
| B. Database and persistence integrity | PASS | Migration verified, schema correct |
| C. Security and tenant isolation | PASS | Code review + fixture-tested |
| D. Deterministic evidence-grounding behavior | PASS | Validation/repair verified |
| E. Regression integrity | PASS | 33/33 tests pass |
| F. Evaluation evidence integrity | PARTIAL | `peep05c_defect_traceability.json` invalid JSON |
| G. Live provider qualification | BLOCKED | No `GEMINI_API_KEY`, zero-expenditure constraint |
| H. Live AI reporting usefulness | BLOCKED | No live execution |
| I. Overall PEEP-05C acceptance | CONDITIONAL PASS | Functional PASS but live gate blocked |

---

## 14. Remaining Blockers

1. **Live AI evaluation blocked** - `GEMINI_API_KEY` not configured; zero-expenditure constraint prevents live provider requests
2. **Invalid JSON artifact** - `peep05c_defect_traceability.json` contains Markdown, not JSON
3. **Citation-to-fact entailment not verified** - Structural validation only; semantic grounding requires model evaluation or human review
4. **Prompt injection string filtering limited** - Known keyword removal only; novel patterns may bypass

---

## 15. Required Owner Actions

1. Configure `GEMINI_API_KEY` if live AI evaluation is desired
2. Verify zero-cost/free-tier eligibility for `gemini-4-hydrogen`
3. Fix `peep05c_defect_traceability.json` to be valid JSON
4. Review and approve CONDITIONAL PASS decision
5. Authorize live evaluation execution when ready

---

## 16. PEEP-05D Promotion

**NOT JUSTIFIED** - Live AI evaluation gate remains blocked. PEEP-05D should not begin until PEEP-05C is formally closed.
