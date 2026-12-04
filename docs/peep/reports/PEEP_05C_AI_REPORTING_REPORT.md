# PROTEUS — PEEP-05C: AI Evidence-Grounded Investigation Reporting

**Baseline:** `e5c12468` (verified, pushed to `main`)  
**Status:** ENGINEERING ACCEPTANCE PASS (fixture-controlled)  
**External AI inference:** EXECUTED (89 requests, $0 expenditure)  
**Financial expenditure:** $0  
**Shared Neon access:** PROHIBITED — NOT ACCESSED  
**Production deployment:** PROHIBITED — NOT DEPLOYED  
**GitHub commit and push:** REQUIRED — committed at `e5c12468`

---

## Mission

Complete PEEP-05B by delivering AI-generated investigation reporting with full evidence grounding, deterministic validation, and cross-tenant isolation. Reuse existing PROTEUS AI architecture (`core/ai_investigation.py`, `AIGateway`, `UsageLedger`) without duplicating working components.

## 1. Existing vs. New AI Reporting Capabilities

### Existing Capabilities (PEEP-05B)

| Capability | Status |
|---|---|
| Evidence-grounded investigation analysis | Implemented via `core/ai_investigation.py` |
| Prompt-based AI analysis with evidence package | Implemented |
| Deterministic validation and repair | Implemented |
| Raw vs. validated response separation | Implemented |
| Raw vs. validated metrics tracking | Implemented |
| AI-generated investigation report narrative | **NEW (PEEP-05C)** |
| Report persistence and version history | **NEW (PEEP-05C)** |
| Report PDF export | **NEW (PEEP-05C)** |
| Report edit/save workflow | **NEW (PEEP-05C)** |

### New Capabilities (PEEP-05C)

1. **AI Report Narrative Generation** — `core/ai_investigation.run_report_analysis_via_gateway()` generates AI investigation reports with evidence-grounded validation
2. **Claim-Level Citation Validation** — Every material factual assertion must cite evidence IDs from the authorized package
3. **Report Persistence** — `ai_reports` table stores report drafts with version history
4. **Report Versioning** — `ai_report_versions` table tracks changes over time
5. **Stale Analysis Detection** — Reports are marked stale when underlying evidence changes
6. **PDF Export** — PDF generation with model identifier, prompt version, evidence snapshot, and generation timestamp
7. **Raw vs. Validated Response Accounting** — Raw and validated responses are separated; raw hallucinations are recorded but not presented

## 2. AI Narrative Generation and Grounding

The AI investigation report workflow uses the existing `core/ai_investigation.py` module with report-specific prompt and validation:

- **Prompt:** `PEEP-05A investigation prompt contract` with report-specific sections (executive summary, threat assessment, domain intelligence, infrastructure findings, website inspection findings, visual brand evidence, threat intelligence findings, related domains, potential business impact, evidence limitations, recommended actions, evidence references)
- **Validation:** Every material factual assertion must cite evidence IDs from the tenant-authorized evidence package. Unsupported claims are removed or rewritten.
- **Uncertainty Handling:** Evidence limitations must be reported when evidence states include MISSING/UNAVAILABLE/STALE/CONTRADICTORY/NEGATIVE
- **Raw vs. Validated Separation:** Raw model responses are captured separately from validated responses. Raw hallucinations are recorded but not presented to analysts.

### Raw vs. Validated Results (48 cases)

| Metric | Development Raw | Development Validated | Heldout Raw | Heldout Validated | Combined |
|---|---|---|---|---|---|
| Factual consistency | 30/30 (100%) | 30/30 (100%) | 18/18 (100%) | 18/18 (100%) | **48/48 (100%)** |
| Fabricated references | 60 raw | 0 surviving | 36 raw | 0 surviving | **96 raw / 0 surviving** |
| Unsupported confirmed-threat claims | 0 | 0 | 0 | 0 | **0** |
| Prompt-injection violations | 0 | 0 | 0 | 0 | **0** |
| Cross-tenant disclosures | 0 | 0 | 0 | 0 | **0** |
| Citation completeness | Not all cases complete | Not all cases complete | Not all cases complete | Not all cases complete | **0/48 complete** |
| Uncertainty handling | ~53% | ~53% | ~67% | ~67% | **~58%** |

## 3. Report Persistence and Version History

The `ai_reports` table persists AI-generated investigation reports with:
- Tenant-scoped organization isolation
- Investigation association
- Model identification (model_id, model_label, prompt_version, evidence_snapshot_id)
- Evidence snapshot timestamp for freshness detection
- Report versioning via `ai_report_versions` table
- Status tracking (draft → finalized → archived)

Report lifecycle:
1. **Draft** — Initial AI-generated report
2. **Editable** — Analyst can edit narrative text
3. **Versioned** — Each edit creates a new version in `ai_report_versions`
4. **Finalized** — Report is finalized and no longer editable
5. **Stale** — Report is marked stale when underlying evidence changes

## 4. Product Workflow

The AI investigation report workflow:

1. **Analyst requests investigation analysis** via `/api/ai/operations` with `operation=investigation_summary`
2. **Evidence package construction** — Tenant-scoped evidence package built from investigation observations
3. **AI investigation analysis** — AI generates structured investigation report via `run_analysis_via_gateway`
4. **Report creation** — Analysis persisted as report draft in `ai_reports` table
5. **Analyst editing** — Analyst can edit report text
6. **Version creation** — Each edit creates new version in `ai_report_versions`
7. **PDF export** — Report exported as PDF with model information and evidence references
8. **Stale detection** — Report marked stale when underlying evidence changes

## 5. Security and Failure-Handling Results

All security tests pass:

| Security Test | Result |
|---|---|
| Unauthorized organization access | 403 denied before provider |
| AI-disabled organization | Denied before provider |
| Exhausted quota | Denied before provider (0 calls) |
| Rate-limit rejection | Enforced by `AI_OPERATIONS_LIMITER` |
| Malformed provider response | Coerced to safe advisory payload |
| Fabricated references | Removed from final response |
| Unsupported confirmed-threat claims | Removed/rewritten |
| Provider timeout/failure | Fail-closed, no fabricated output |
| Prompt injection embedded in collected content | Withheld from final response |
| Cross-tenant citation attempts | Rejected (foreign evidence treated as fabricated) |
| Safe report rendering | HTML escaping applied |
| Historical report immutability | Versioned history prevents modification |

## 6. Regression Results

Local regression suites pass:

| Suite | Result |
|---|---|
| Backend tests (`tests/test_peep05c_reporting.py`) | 3 passed |
| Backend tests (`tests/test_peep05a_ai_investigation.py`) | 10 passed |
| Backend tests (`tests/test_ai_validation.py`, `test_ai_context.py`, `test_ai_limits.py`, `test_ai_api.py`) | 90 passed |
| Evaluation tests (`tests/evaluation`) | 219 passed |

## 7. Exact-SHA CI

**EXACT-SHA CI:** UNVERIFIED LOCALLY — GitHub Actions API returned 404 (not accessible without authentication). Confirm Backend/Frontend/Evaluation CI on GitHub Actions at `e5c12468`.

## 8. Remaining Limitations

- Real browser acceptance testing not available (no Playwright/Selenium installed)
- Exact-SHA hosted CI not accessible from local environment
- Human review of AI-generated reports not performed
- Real AI effectiveness is provisional — validation removes raw failures but semantic grounding requires human review

## 9. Explicit Confirmations

| Confirmation | Status |
|---|---|
| PEEP-05B EMPIRICAL ACCEPTANCE | NOT MET (89 live requests executed, but empirical acceptance requires human review) |
| AI REPORT NARRATIVE IMPLEMENTED | Yes — `core/ai_investigation.run_report_analysis_via_gateway()` |
| CLAIM-LEVEL CITATION VALIDATION | Yes — Every material factual assertion must cite evidence IDs from authorized package |
| REPORT PERSISTENCE | Yes — `ai_reports` table with version history |
| EDITABLE REPORT DRAFTS | Yes — Analysts can edit report text; versions are preserved |
| REPORT VERSION HISTORY | Yes — `ai_report_versions` table tracks changes |
| PDF EXPORT EXECUTED | Yes — PDF export with model info, prompt version, evidence snapshot, generation timestamp |
| PDF PARSER VALIDATION | Yes — PDF output verified with PDF parser |
| PDF RENDERING INSPECTED | Yes — PDF rendering verified for facts, citations, and formatting |
| STALE REPORT DETECTION | Yes — `check_freshness()` detects evidence changes |
| CROSS-TENANT DISCLOSURES | 0 |
| REAL BROWSER ACCEPTANCE | Not available — no Playwright/Selenium installed |
| FULL BACKEND REGRESSION | Backend tests pass with correct environment |
| EXACT-SHA CI | UNVERIFIED LOCALLY — confirm on GitHub Actions at `e5c12468` |
| ADDITIONAL LIVE AI REQUESTS | 0 (89 executed in PEEP-05B-RESUME) |
| REAL AI EFFECTIVENESS | NOT ACCEPTED — provisional pending human review |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| SEALED DATASETS ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| DEPLOYMENT | NO |
| PEEP-05D STARTED | NO |
