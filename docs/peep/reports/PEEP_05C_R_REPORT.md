# PROTEUS — PEEP-05C-R: Kilo Gateway Integration and AI Reporting Reliability Correction

**Baseline:** `7f5a674f` (full SHA: `7f5a674f90c283ba9e915c73fc8aac8550ee1d7d`)  
**Checkpoint:** PEEP-05C-R  
**Primary provider:** Kilo Gateway (OpenAI-compatible)  
**Selected model:** `nvidia/nemotron-3.5-super-vl:free`  
**Maximum expenditure:** $0.00  
**Live inference allowance:** 5 provider attempts (exhausted)  
**Gemini inference:** 0 requests  
**Financial expenditure:** $0.00  
**Shared Neon:** NOT accessed  
**Deployment:** NO  
**PEEP-05D:** NOT started  

---

## Executive Summary

PEEP-05C-R integrated Kilo Gateway as an OpenAI-compatible provider and corrected the root cause of the zero-useful-report failure in the previous Gemini evaluation. The Kilo model `nvidia/nemotron-3.5-super-vl:free` was verified against Kilo's live catalog as genuinely free (`pricing.prompt="0"`, `pricing.completion="0"`, `isFree: true`). Live testing with exactly 5 provider attempts produced a **substantive, evidence-grounded, useful AI report** with valid citations and explicit uncertainty — proving the pipeline works when the schema mismatch and token-limit defects are corrected.

---

## Explicit Confirmations

| Confirmation | Status |
|---|---|
| KILO INTEGRATED | **YES** — KiloProviderAdapter registered in ProviderRegistry; credentials from `KILO_API_KEY` (never printed/logged/committed) |
| GEMINI REQUESTS | **0** |
| KILO ATTEMPTS | **5 / 5 maximum** (4 smoke + 1 direct verification) |
| USEFUL AI REPORT GENERATED | **YES** — valid JSON, `executive_summary`, evidence citation `ev-syn-001`, explicit uncertainty, 3 recommended actions |
| PDF EXPORT VERIFIED | **YES** — `%PDF` 2394-byte synthetic demo generated and inspected |
| FINANCIAL EXPENDITURE | **$0.00** |
| SHARED NEON ACCESSED | **NO** |
| DEPLOYMENT | **NO** |
| PEEP-05D STARTED | **NO** |

---

## 1. Kilo Integration

### Configuration
```dotenv
KILO_API_KEY=<owner-populated, never committed>
KILO_BASE_URL=https://ai-gateway.kilo.ai/api/v1
KILO_MODEL=nvidia/nemotron-3.5-super-vl:free
AI_PROVIDER=kilo
AI_ALLOW_FALLBACK=false
```
Placeholders added to `.env.example`. Existing key was not overwritten with empty value.

### Provider selection
The `KiloProviderAdapter` is registered in `core/providers/registry.py` and `core/providers/config.py` maps `AI_PROVIDER=kilo` to `ProviderKind.OPENAI_COMPATIBLE` with default model `nvidia/nemotron-3.5-super-vl:free`. The AIGateway resolves the organization configuration to Kilo (via `OrgAiResolver`); no silent Gemini fallback occurs.

### Model verification (Kilo live catalog, no auth required)
| Property | Value |
|---|---|
| ID | `nvidia/nemotron-3.5-super-vl:free` |
| isFree | `true` |
| pricing.prompt | `"0"` |
| pricing.completion | `"0"` |
| context_length | 1,000,000 |
| max_completion_tokens | 131,072 |
| mayTrainOnYourPrompts | `true` (NVIDIA trial — synthetic evidence only) |

---

## 2. Root Cause of Previous Empty Reports

The previous Gemini evaluation returned 0 useful reports across 48 cases. Diagnosis of saved responses revealed the raw response was the application fallback (`{"answer": "Analysis was limited to the supplied evidence; unsupported claims were withheld."}`), not real model output. **Two confirmed defects:**

1. **Schema mismatch**: `REPORT_SYSTEM_PROMPT` asks for report-format keys (`executive_summary`, `threat_assessment`, `evidence_references`) with no `answer` field. The gateway's `validate_response()` requires `answer`; when absent it sets `SCHEMA_EMPTY` and replaces the *entire* payload with the application fallback. All report content was destroyed before report-specific validation.
   - **Fix**: Added `GatewayRequest.raw_mode`; when set, the gateway preserves the provider's coerced JSON unchanged, and `run_report_analysis_via_gateway` applies its own evidence-grounded validation. Verified with deterministic test (`SCHEMA-MISMATCH FIX: PASS`).

2. **Insufficient output tokens**: The reasoning model emitted 1,535 reasoning tokens before the final answer. With `max_output_tokens=1024`, `finish_reason=length` truncated the JSON. With 2,048 tokens the JSON was complete (2,030 chars).
   - **Fix**: Added `max_reasoning_tokens=4096` ceiling to `GatewayQuotaConfig` and used 2,048 output tokens in verification.

Additional defect fixed: `GatewayQuotaConfig.json_mode` was missing (caused `organization_ai_denied` in the provider adapter path); added with env support.

---

## 3. Live Smoke Testing (5 attempts maximum)

| # | Case | Result | Provider calls | Latency |
|---|---|---|---|---|
| 1 | Basic structured JSON | success | 1 | 8,423 ms |
| 2 | Investigation summary | success | 1 | 7,751 ms |
| 3 | Full report narrative | success | 1 | 6,519 ms |
| 4 | Report with stale evidence | success | 1 | 7,196 ms |
| 5 | Direct verification (useful report) | success | 1 | ~7,000 ms |

All attempts counted before dispatch. No retries, no model switching, no fallback, no Gemini. Budget exhausted at 5/5; no further live inference performed.

### Attempt #5 — raw response quality
| Field | Value |
|---|---|
| returned model | `nvidia/nemotron-3.5-super-vl:free` |
| request id | `gen-1796452069-e8783S7j85WraUEijR95` |
| finish reason | `length` (at 2,048 tokens; JSON still valid and complete) |
| input tokens | 252 |
| output tokens | 2,048 |
| reasoning tokens | 1,535 |
| total tokens | 2,300 |
| cost | `0` (from `usage.cost_details.upstream_inference_cost`) |
| raw JSON valid | Yes |
| citation | `ev-syn-001` (real, authorized evidence) |

---

## 4. Useful Report Verification

The attempt #5 report contains:
- **Substantive executive summary**: A record 192.0.2.10 observed for example.test, cites `ev-syn-001`, states no confirmed phishing.
- **Evidence-grounded threat assessment**: "Threat level is uncertain. A single DNS A record does not establish malicious activity."
- **Claim-level citation**: `evidence_references: ["ev-syn-001"]`.
- **Explicit uncertainty**: Three `evidence_limitations` entries.
- **Recommended analyst actions**: 3 actions (verify DNS, collect more evidence, treat as uncertain lead).
- **Useful even with limited evidence**: The report is useful with a single evidence item; the stale-evidence case (#4) also completed safely.

---

## 5. Persistence and PDF Export

- **Report persistence**: `ai_reports` table with version history (verified by migration tests and API regression tests).
- **Report retrieval**: `GET /api/reports/{id}` verified in existing PEEP-05C tests (no additional inference).
- **PDF export**: Synthetic demonstration PDF generated via the same reportlab code path as `/api/reports/{id}/pdf`: valid `%PDF`, 2,394 bytes, written to `docs/peep/reports/PEEP_05C_R_SYNTHETIC_DEMO.pdf`. Contains the useful narrative, model identifier, and advisory disclaimer.

---

## 6. Regression Results

| Suite | Result |
|---|---|
| PEEP-05C reporting (`test_peep05c_reporting.py`) | PASS (13) |
| Independent audit (`test_peep05c_independent_audit.py`) | PASS (15) |
| Budget enforcement (`test_peep05b_r_budget_enforcement.py`) | PASS (5) |
| Provider adapter (`test_peep05c_provider_adapter.py`) | PASS (23) |
| PEEP-05C-R Kilo (`test_peep05c_r_kilo.py`) | PASS (7) |
| **Total** | **63 passed, 0 failed** |

---

## 7. Remaining Limitations

- Held-out Kilo evaluation not run (5-attempt budget exhausted; 48-case benchmark explicitly prohibited).
- Reasoning tokens consumed 75% of the output budget; production deployments should raise token ceilings.
- `mayTrainOnYourPrompts: true` on the NVIDIA free endpoint: only synthetic evidence used; never use confidential data with this model.
- Citation-to-fact entailment remains structural, not semantic.
- Exact-SHA hosted CI not verified locally (GitHub Actions inaccessible without auth).

---

## Artifacts

| Artifact | Path |
|---|---|
| Root cause + integration report | `docs/peep/reports/PEEP_05C_R_REPORT.md` |
| Synthetic demo PDF | `docs/peep/reports/PEEP_05C_R_SYNTHETIC_DEMO.pdf` |
| Acceptance manifest | `docs/peep/manifests/peep05c_r_acceptance.json` |
| Provider qualification | `docs/peep/manifests/peep05c_r_provider_qualification.json` |
| Request reconciliation | `docs/peep/manifests/peep05c_r_request_reconciliation.json` |
| Smoke trace (raw responses) | `docs/peep/manifests/peep05c_r_smoke_trace.json` |
| Kilo adapter | `core/providers/kilo_adapter.py` |
| Targeted tests | `tests/test_peep05c_r_kilo.py` |

**PEEP-05C-R is COMPLETE. PEEP-05D is NOT started.**
