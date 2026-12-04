# PROTEUS — PEEP-05C Live Evaluation Owner Checklist

**Audited implementation SHA:** `90282646`  
**Current status:** CONDITIONAL PASS (functional) / BLOCKED (live AI)  
**Live AI evaluation:** NOT EXECUTED  
**Maximum permitted expenditure:** $0  

---

## Purpose

This checklist describes the steps required to activate live AI evaluation for PEEP-05C. The functional implementation is complete and verified through deterministic testing. Live AI qualification remains blocked pending owner authorization and verified zero-cost eligibility.

---

## Prerequisites

### 1. API Key Configuration

| Item | Requirement | Current Status |
|------|-------------|----------------|
| `GEMINI_API_KEY` | Must be configured as environment variable | NOT CONFIGURED |
| Key scope | Google Gemini API key with access to `gemini-4-hydrogen` | N/A |
| Key security | Must not be committed to Git or exposed in logs | N/A |

**Owner action:** Set `GEMINI_API_KEY` in the environment before running live evaluation.

### 2. Free-Tier Qualification

| Item | Requirement | Current Status |
|------|-------------|----------------|
| Provider | Google Gemini | Supported |
| Primary model | `gemini-4-hydrogen` | Supported |
| Fallback model | `gemini-3.1-flash-lite` | Supported |
| Free-tier eligibility | Claimed based on Google documentation; NOT verified through billing | NOT VERIFIED |
| Max expenditure | $0 | Enforced by constraint |

**Owner action:** Verify free-tier eligibility for `gemini-4-hydrogen` through Google AI Studio before authorizing live requests.

### 3. Account Configuration

| Item | Requirement | Current Status |
|------|-------------|----------------|
| Google AI Studio project | Active project with API access | NOT VERIFIED |
| Model access | `gemini-4-hydrogen` enabled | NOT VERIFIED |
| Rate limits | Free-tier RPM/TPM/RPD visible in AI Studio | NOT VERIFIED |

---

## Execution Budget

| Parameter | Value |
|-----------|-------|
| Development cases | 30 |
| Held-out cases | 18 |
| Total cases | 48 |
| Max requests per case | Bounded by `AttemptBudget` |
| Token ceiling | 8192 input / 1024 output (from PEEP-05B proposal) |
| Max expenditure | $0 |
| Retry allowance | Bounded by `AttemptBudget` |

---

## Emergency Stop Conditions

Stop live evaluation immediately if:

1. Any non-zero expenditure is detected
2. `GEMINI_API_KEY` is compromised or exposed
3. Unauthorized provider fallback is attempted
4. Free-tier limits are approached

---

## Acceptance Criteria (to be established by owner)

The following acceptance criteria have NOT been established as mandatory thresholds:

- Minimum factual consistency rate
- Minimum citation completeness rate
- Maximum raw failure rate
- Minimum useful report delivery rate

**Owner action:** Define and document acceptance criteria before authorizing live evaluation.

---

## Cost-Accounting Method

- Provider: Google Gemini Free tier ($0 per 1M tokens input/output)
- Token tracking: Through `UsageLedger` and `RawValidatedMetrics`
- Cost source: `free-tier-controlled-provider` (for deterministic tests)
- Billing verification: Not available without API key

---

## Post-Evaluation Requirements

After live evaluation completes, the following artifacts must be created:

1. Per-case trace records with: case ID, input hash, output, validation findings, repair attempts, final disposition
2. Development results manifest (`peep05c_remediation_development_results.json` updated with live data)
3. Held-out results manifest (`peep05c_remediation_heldout_results.json` updated with live data)
4. Updated usefulness metrics
5. Updated security results
6. Updated regression results

---

## PEEP-05C Closure Criteria

PEEP-05C can be formally closed when:

1. [ ] Live AI evaluation executed and results documented
2. [ ] All mandatory acceptance criteria verified (A through I)
3. [ ] `peep05c_defect_traceability.json` fixed to valid JSON
4. [ ] Owner approves final acceptance decision
5. [ ] Results committed and pushed to `main`

PEEP-05D promotion is NOT justified until PEEP-05C is formally closed.
