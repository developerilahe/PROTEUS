# PROTEUS — Phase 4 Solo Execution Plan

**Date:** 2026-11-21  
**Branch:** `main`  
**Commit:** `cf327ff`  
**Phase:** Phase 4 — Product Validation & MVP Hardening  
**Execution Mode:** Solo (single developer)  
**Phase 3 Status:** Frozen — no production code changes permitted  

---

## Purpose

This document defines the execution plan for Phase 4 of PROTEUS development, executed by a single developer. Phase 4 is a validation and hardening phase — not a feature-development phase. The goal is to determine whether PROTEUS can reliably turn a potentially impersonating domain into an explainable, evidence-backed security finding.

Phase 3 is **frozen**: no new capabilities, refactoring projects, architectural changes, or enhancements may be added. Only critical security fixes, reproducible bug fixes, API contract corrections, and regression tests are permitted.

---

## Execution Mode: Solo

This plan replaces the previous five-member work allocation (`docs/PHASE_4_EXECUTION_PACKAGE.md`, archived as `docs/archive/PHASE_4_EXECUTION_PACKAGE.md`). All six stages are executed sequentially by a single developer. There is no parallel workstream division.

---

## Stage Definitions

Each stage has the same structure:

1. **Preparation** — Define test cases, ground truth, controlled fixtures, acceptance criteria
2. **Execution** — Execute the validation work
3. **Report** — Document findings, evidence, defects
4. **Review Checkpoint** — Review results; decide whether to advance to the next stage

A stage does not advance until its report is complete and reviewed. No stage may begin until the previous stage is complete.

---

### Stage 1: Domain Detection Validation

**Objective:** Validate the domain discovery engine — permutation techniques, normalization, IDN/Punycode, Public Suffix List, candidate quality.

**Files to examine (read-only unless fixing bugs):**
- `core/permutations.py` — read-only
- `core/normalize.py` — read-only
- `core/confusables.py` — read-only
- `core/lures.py` — read-only
- `core/similarity.py` — read-only

**Permutation techniques to validate (17 total):**

| Family | Technique |
|--------|-----------|
| Typo | character_substitution, character_omission, character_insertion, character_repetition, character_transposition |
| Keyword | hyphenation, prefix_addition, suffix_addition, combosquatting, brand_abbreviation, brand_geography, brand_service, brand_typo_keyword |
| TLD | tld_substitution |
| Homoglyph | homoglyph, idn_punycode |
| Subdomain | subdomain_impersonation |

**Acceptance Criteria:**
- All 17 permutation techniques have validation cases
- Domain normalization tested (lowercase, trailing dots, Punycode, IDN)
- Registrable domain extraction verified (subdomain vs registrable distinction)
- False positives and missed cases documented
- Detection performance measured

**Files that may be modified:**
- `tests/test_engine.py` — add test cases only
- `core/permutations.py` — read-only (no modifications)
- `core/normalize.py` — read-only (no modifications)

**Shared files requiring coordination:** None for this stage.

---

### Stage 2A: Enrichment Implementation Audit

**Objective:** Audit the existing enrichment implementation — DNS, RDAP, Certificate Transparency, reputation, infrastructure enrichment. Do not make live network calls; this is an audit of existing code.

**Files to examine (read-only):**
- `core/enrichment/dns.py`
- `core/enrichment/rdap.py`
- `core/enrichment/certificates.py`
- `core/enrichment/reputation.py`
- `core/enrichment/infrastructure.py`
- `core/enrichment/cache.py`
- `core/enrichment/http.py`

**Acceptance Criteria:**
- Each enrichment module's data source identified (live API vs fixture vs heuristic)
- Timeout behavior documented
- Failure behavior documented (what happens when a provider is unreachable)
- Provenance metadata tracked for each finding
- No silent fallback to fixture data in live mode

**Files that may be modified:** None — audit only.

---

### Stage 2B: Live Enrichment Validation

**Objective:** Execute live enrichment lookups against the authorized target domain(s) using actual DNS, RDAP, Certificate Transparency, and reputation providers.

**Preconditions:**
- Network access available
- Authorized target domain(s) identified
- API keys configured (if required by reputation providers)

**Acceptance Criteria:**
- Each enrichment provider individually validated
- Failure and timeout behavior tested
- Provenance and retrieval timestamps handled correctly
- Fixture and live data clearly distinguished
- No claim that integration works if only mocked responses tested

**Files that may be modified:**
- `tests/test_engine.py` — add enrichment test cases only
- `core/enrichment/` — read-only (no modifications to production code)

---

### Stage 3: Website Inspection and Security Validation

**Objective:** Validate the Playwright-based website inspection engine — DOM extraction, form detection, redirect analysis, screenshot capture, evidence integrity, SSRF protection, browser reliability.

**Status:** **PASS WITH LIMITATIONS — CLOSED** (2026-11-21). See `docs/validation/STAGE_3_CLOSURE_REPORT.md` and `docs/validation/STAGE_3_INDEPENDENT_REVIEW.md`. The four HIGH defects were remediated under explicit operator approval; the "read-only" statements below describe the default validation scope, not the approved remediation.

**Files to examine (read-only):**
- `core/inspection/` — read-only
- `tests/test_inspection_browser.py` — may add test cases
- `tests/test_inspection_evidence.py` — add test cases

**Acceptance Criteria:**
- DOM extraction validated (title, text, metadata, brand mentions)
- Form detection validated (login, payment, external destination)
- Redirect capture validated (HTTP, client-side, meta refresh)
- Screenshot integrity verified (SHA-256, reference authorization)
- Security boundaries tested (SSRF, download blocking)
- Sensitive form values not collected or exposed

**Files that may be modified:**
- `tests/test_inspection_browser.py` — add test cases only
- `tests/test_inspection_evidence.py` — add test cases only
- `core/inspection/` — read-only (no modifications)

---

### Stage 4: Risk Scoring and Campaign Correlation

**Objective:** Validate risk scoring, confidence calibration, business impact, evidence contribution, infrastructure correlation, false-positive analysis.

**Files to examine (read-only):**
- `core/analysis/risk.py` — read-only
- `core/analysis/confidence.py` — read-only
- `core/analysis/impact.py` — read-only
- `core/analysis/__init__.py` — read-only
- `core/scoring.py` — read-only

**Acceptance Criteria:**
- Risk scoring is consistent across similar findings
- Confidence is separate from risk score
- Business impact does not claim unsupported harm
- Explanations traceable to evidence
- Fixture-derived data does not influence live assessment
- Shared infrastructure does not automatically imply common control
- False correlations tested

**Files that may be modified:**
- `tests/test_engine.py` — add scoring test cases only
- `core/analysis/risk.py` — read-only (no modifications)

**Shared files requiring coordination:** None for solo execution.

---

### Stage 5: API, Frontend and Operational QA

**Objective:** Verify all existing endpoints, frontend consistency, export consistency, operational reliability.

**Files to examine (read-only unless fixing bugs):**
- `app.py`
- `core/exporters.py`
- `tests/test_api.py`
- `tests/test_inspection_pipeline.py`

**Acceptance Criteria:**
- Primary API endpoints work
- Frontend and exports agree
- Operational failures handled gracefully
- Complete demonstration reproducible
- CSV/JSON/MISP exports use final assessment data
- Initial and final assessment fields both present in API response

**Files that may be modified:**
- `app.py` — API endpoints, export logic, takedown endpoint (bug fixes only)
- `core/exporters.py` — CSV, JSON, MISP, takedown exporters (bug fixes only)
- `tests/test_api.py` — add integration test cases only
- `tests/test_inspection_pipeline.py` — add pipeline test cases only

**Shared files requiring coordination:** None for solo execution.

---

### Stage 6: Real-World Evaluation and Demonstration

**Objective:** Prepare a reproducible demonstration showing the actual value of PROTEUS using real system functionality.

**Acceptance Criteria:**
- Reproducible end-to-end demonstration
- Not hardcoded screenshots or manually fabricated results
- Explains what PROTEUS discovered, why suspicious, what evidence supports conclusion
- Avoids presenting a high risk score as proof of maliciousness
- Reproducible demonstration dataset
- Setup instructions and environment configuration
- Known limitations documented

**Files that may be modified:**
- `docs/DEMO_GUIDE.md` — create demo guide
- `docs/validation/DETECTION_PERFORMANCE_EVALUATION.md` — create evaluation report

**Files that may NOT be modified:** Any production code files.

---

## 7. Offline vs Live Testing Separation

### Offline Testing (No Network Required)

The following tests run entirely offline using seeded fixture data:

| Test File | What It Tests | Uses Live Network? |
|-----------|---------------|-------------------|
| `tests/test_engine.py` | Domain permutation engine, scoring, normalization | No |
| `tests/test_inspection_browser.py` | Browser lifecycle with mock browser | No |
| `tests/test_inspection_evidence.py` | Evidence integrity with mock browser | No |

**Rule:** No test in `tests/test_engine.py`, `tests/test_inspection_browser.py`, or `tests/test_inspection_evidence.py` may make live network requests. All DNS, HTTP, and browser interactions are mocked or use local fixtures.

### Live Testing (Requires Network Access)

The following require live network access and an authorized target domain:

| Test Area | What It Tests | Live Network Required? |
|-----------|---------------|-------------------|
| DNS resolution | A/AAAA/MX/NS records | Yes |
| RDAP registration | Registration data | Yes |
| Certificate Transparency | Certificate data | Yes |
| Reputation lookups | VirusTotal/URLhaus | Yes + API keys |
| Website inspection | Playwright browser automation | Yes |

**Rule:** No test may silently fall back to fixture data when live network access is available but fails. All live lookups must return `LookupStatus.SOURCE_UNAVAILABLE` or `LookupStatus.NO_RECORDS` explicitly, never substitute fixture values.

---

## 8. Review Checkpoint Requirements

Before advancing from Stage N to Stage N+1, the following must be complete:

1. **Stage report written** — Document findings, evidence, defects
2. **All tests pass** — `pytest tests/` must pass with no failures
3. **No production regressions** — No existing functionality broken
4. **Review checkpoint passed** — Review results and decide whether to advance

A stage does **not** advance until its report is complete and reviewed. No stage may begin until the previous stage is complete.

---

## 9. Phase 3 Scope Freeze (Preserved)

Phase 3 is **FROZEN**. The following are **not permitted** in Phase 4:

- New major product capabilities
- New intelligence integrations
- AI/LLM investigation features
- Machine-learning classification
- Scheduled monitoring
- New dashboard modules
- Major architecture redesign
- Redis/Celery adoption
- New deployment infrastructure unrelated to a demonstrated requirement

**Permitted changes:**
- Reproducible bug fixes
- Incorrect API behavior corrections
- Incorrect evidence extraction corrections
- Security fixes
- Scoring corrections supported by validation
- False-positive reduction supported by evidence
- Export consistency fixes
- Frontend defects
- Performance corrections that preserve expected behavior
- Regression tests

---

## 10. Evidence Provenance Rules

**Every observation in PROTEUS must have a defensible origin.** Distinguish:

| Source Type | Example | Labeling Requirement |
|-------------|---------|---------------------|
| Live DNS observation | A record from live resolver | Must include timestamp, provider |
| Live website inspection | DOM element from Playwright | Must include timestamp, page URL |
| External threat intelligence | VirusTotal/URLhaus result | Must include provider name, query time |
| Deterministic heuristic | Permutation technique match | Must label as "heuristic", not observation |
| Fixture-generated demonstration data | `data/fixtures/dns_fixture.json` | Must label as "fixture", not live |

**Rule:** A heuristic may contribute to risk if justified, but it must not be represented as an observation. Evidence descriptions must accurately describe what the system actually measured.

**Fixture data is never silently mixed with live data.** If a live lookup fails, the result is `SOURCE_UNAVAILABLE` or `NO_RECORDS` — never substituted with fixture data.

---

## 11. Change Control

### Allowed Changes (Solo Developer)

- Reproducible bug fixes
- Incorrect API behavior corrections
- Incorrect evidence extraction corrections
- Security fixes
- Scoring corrections supported by validation
- False-positive reduction supported by evidence
- Export consistency fixes
- Frontend defects
- Performance corrections that preserve expected behavior
- Regression tests

### Not Allowed Without Explicit Approval

- New major product capabilities
- New intelligence integrations
- AI/LLM investigation features
- Machine-learning classification
- Scheduled monitoring
- New dashboard modules
- Major architecture redesign
- Redis/Celery adoption
- New deployment infrastructure unrelated to a demonstrated requirement

**Do not expand Phase 4 into a new product-development cycle.**

### Change Procedure

For each identified defect:

1. Record the defect
2. Provide a reproduction case
3. Explain the expected behavior
4. Explain the actual behavior
5. Identify the root cause
6. Propose the minimum correction
7. Add a regression test
8. Implement the correction
9. Run relevant tests
10. Run the full suite before closing the issue

**Do not rewrite working modules simply because an alternative implementation appears cleaner.**

---

## 12. Final Phase 4 Acceptance Criteria

Phase 4 can be declared complete only when:

### Detection
- All implemented permutation techniques have validation cases
- Domain normalization and registrable-domain parsing tested
- False positives and missed cases documented
- Detection performance measured where ground truth permits

### Enrichment
- Existing providers individually validated
- Failure and timeout behavior tested
- Provenance and observation timestamps handled correctly
- Fixture and live data clearly distinguished

### Website Inspection
- DOM extraction validated
- Forms and redirects tested
- Screenshot integrity and retrieval tested
- Security boundaries tested
- Sensitive form values not collected or exposed

### Assessment
- Risk scoring is consistent
- Confidence is separate from risk
- Business impact does not claim unsupported harm
- Explanations are traceable to evidence
- Fixture-derived data does not influence live assessment

### Correlation
- Relationship evidence is explainable
- Shared infrastructure does not automatically imply common control
- False correlations tested

### Product
- Primary API endpoints work
- Frontend and exports agree
- Operational failures handled
- A complete demonstration is reproducible

### Documentation
- All required reports exist
- Test results are reproducible
- Remaining limitations are explicit
- No unsupported accuracy or production-readiness claims are made

### Final Assessment Level

One of:
- **NOT READY** — Critical or high-priority problems remain
- **READY FOR CONTROLLED DEMONSTRATION** — Main workflow works, but significant validation or reliability limitations remain
- **READY FOR MVP PILOT** — Core workflow has been validated sufficiently for a limited, controlled evaluation with documented operational limitations

Do not use the term "production-ready" unless production-level security, reliability, operational, and deployment requirements have actually been met.

---

## 13. Strict Instructions

1. Do not assume functionality exists because documentation claims it exists.
2. Inspect actual source code and tests.
3. Do not fabricate test results.
4. Do not fabricate ground-truth labels.
5. Do not modify scoring to improve appearance.
6. Do not treat unknown observations as safe.
7. Do not treat brand similarity as proof of abuse.
8. Do not treat shared infrastructure as proof of common ownership.
9. Do not expose credentials or sensitive form contents.
10. Do not weaken security controls to make tests pass.
11. Do not add unrelated features.
12. Do not delete tests to hide failures.
13. Do not make broad refactors without a demonstrated need.
14. Document every known limitation.
15. Preserve Phase 3's frozen scope.
16. Keep the application reproducible and demonstrable.

**Phase 4 is successful when the team can defend the accuracy and credibility of its findings — not merely demonstrate that the software runs.**

**The ultimate objective is to prove that PROTEUS can reliably turn a potentially impersonating domain into an explainable, evidence-backed security finding.**

---

**Document Control:**

| Field | Value |
|-------|-------|
| Version | 1.0 |
| Status | Draft — pending execution |
| Supersedes | `docs/PHASE_4_EXECUTION_PACKAGE.md` (archived) |
| Supersedes | `docs/PHASE_4_PRODUCT_VALIDATION_PLAN.md` (superseded) |
| Related documents | `docs/PHASE_4_INITIAL_AUDIT.md`, `docs/PHASE_3_SCOPE_FREEZE.md`, `docs/PHASE_4_PREFLIGHT_AUDIT.md` |
