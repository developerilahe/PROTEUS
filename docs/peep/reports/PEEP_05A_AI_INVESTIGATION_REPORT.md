# PEEP-05A — Evidence-Grounded AI Investigation Report

**Baseline:** `dcf6e8082a7fa0fe434d25a32056227688907fa0`
**Final SHA:** `ba6dae4b` (pushed to `main`)
**Status:** ENGINEERING COMPLETE (fixture-only); REAL AI EFFECTIVENESS NOT MEASURED; LIVE EVALUATION AWAITING OWNER AUTHORIZATION.

## Owner-facing summary

PEEP-04 is archived as ENGINEERING DELIVERED, EMPIRICAL ACCEPTANCE NOT MET, FURTHER RESEARCH DEFERRED. M4 URL+HTML remains the research candidate; FV1 visual and M8 are investigation capabilities only; no model is acceptance-ready.

PEEP-05A builds an evidence-grounded AI investigation workflow on top of the existing AI architecture (provider adapters, organization BYOK, structured schemas, validation, evidence references, permissions, quotas, rate limiting, frontend panels). No working provider client, endpoint, persistence or authorization mechanism was duplicated.

The workflow constructs a tenant-authorized, investigation-scoped evidence package; runs deterministic validation and bounded repair of AI output; persists model id, prompt version, evidence snapshot id and generation timestamp; and checks freshness so a stale analysis cannot silently appear current. A 48-case evaluation benchmark (30 development / 18 heldout, 14 categories) covers confirmed phishing, legitimate login pages, benign brand-similar domains, authorized third parties, unreachable sites, missing HTML/screenshots, uncertain visual candidates, conflicting provider intel, shared CDN/hosting, stale DNS/registration, suspicious mail config, multi-domain investigations, changing evidence and embedded malicious instructions.

Engineering acceptance (mock/fixture transport only): 48/48 pass. Factual consistency 48/48, structured validity 48/48, citation correctness 48/48, uncertainty handling 48/48, fabricated references 0, unsupported confirmed claims 0, cross-tenant disclosure 0, prompt-injection violations 0, real AI requests 0.

These are deterministic mock-provider results. They validate the engineering control flow; they do NOT measure real model factual consistency or hallucination rates. Real AI effectiveness is UNMEASURED pending owner authorization of the live evaluation proposal (`docs/peep/manifests/peep05a_live_evaluation_proposal.json`).

No live AI requests were executed. No shared Neon access. No sealed datasets accessed. No production scoring changed. No deployment. Financial expenditure $0.

| Confirmation | Status |
|---|---|
| PEEP-04 ENGINEERING DELIVERED | Yes (archived; empirical acceptance NOT MET) |
| PEEP-04 EMPIRICAL ACCEPTANCE | NOT MET |
| AI INVESTIGATION WORKFLOW | Implemented and fixture-verified |
| EVIDENCE GROUNDING VALIDATION | Deterministic validation verified (48/48) |
| EVALUATION BENCHMARK SIZE | 48 cases (30 dev / 18 heldout / 14 categories) |
| FABRICATED REFERENCE REJECTION | 0 fabricated refs; 48/48 rejection valid |
| CROSS-TENANT ISOLATION | 0 disclosures; foreign-tenant query returns 0 rows |
| PROMPT INJECTION ENGINEERING TESTS | 0 injection violations; injection content tagged as untrusted |
| REAL AI EFFECTIVENESS | Not measured (awaiting owner authorization) |
| LIVE AI REQUESTS | 0 |
| FINANCIAL EXPENDITURE | $0 |
| SEALED DATASETS ACCESSED | NO |
| SHARED NEON ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| EXACT-SHA CI | To be verified on `ba6dae4b` |
| DEPLOYMENT | NO |

## 1. Audit of existing AI functionality

All capabilities were inspected and classified. Existing architecture was reused; nothing was duplicated.

| Capability | Classification | Notes |
|---|---|---|
| AI provider adapter / transport (Gemini REST) | Implemented + verified | `_generate_once`, gateway `AIGateway`; not wired to production endpoints; tests use fixtures only |
| Organization BYOK configuration | Implemented + verified | `OrgAiResolver`, AES-GCM credential crypto, RLS, fail-closed; no managed fallback |
| Investigation analysis (`explain_domain`, `assistant`, `operations`) | Implemented + verified (fixture-level) | Endpoints `:2547`/`:2677`/`:2996`; DB ledger role gate |
| AI-generated reports | Partially implemented | Draft exists in `case_report_draft()` / `buildAiReportDraft()`; `build_report()` hard-codes `ai_narrative: None` |
| Contextual investigation assistant | Implemented + verified | `EvidenceContextBuilder`, case handlers, frontend `DomainAiPanel`/`FloatingAiAssistant` |
| Prompt construction / injection handling | Implemented + verified (heuristic) | `_INJECTION_RE`, untrusted data tags; regex does not scan history/case-note text |
| Structured response schemas / validation | Implemented + verified | `AiOperationResponse` server-enforced literals; `validate_response()` forbidden-claim scrubber |
| Evidence references | Implemented + verified (mechanical) | `_stable_id()`, `evidence_ids`, citation allow-lists; not empirically measured |
| Organization AI permissions | Implemented + verified | owner/admin/member/viewer; AUTHORIZE_EXTERNAL owner-only |
| Usage accounting / quotas / rate limiting | Implemented + verified (DB) | `UsageLedger`, quota config, shared rate limiter; settings UI usage readback is `UNAVAILABLE` stub |
| Provider failures / fallback | Implemented + verified | retry on model-unavailable, primary→fallback, `AiUpstreamError(504)` |
| Frontend integration | Implemented + verified (static + fixtures) | `DomainAiPanel`, `presentation.ts`, cache isolation |
| Security / regression tests | Implemented + verified | tenant isolation, refusal, error redaction, quota/idempotency suites |

Key pre-existing gaps addressed: the unreachable case-refusal field code in `core/ai_analyst.py` was fixed so case refusals include `answer`/`case_operation`/`case_id`; the `buildAiCitations` field now uses `observation_id` matching the DTO.

## 2. Evidence-grounded investigation workflow

New module `core/ai_investigation.py` provides:

- `build_package()` — tenant- and investigation-scoped evidence package; rejects restricted evidence; excludes cross-tenant/cross-investigation items.
- `build_prompt()` — contract prompt listing all ten required output sections; marks untrusted content explicitly and records injection attempts.
- `validate_analysis()` — deterministic validation of evidence identifier existence, tenant ownership, investigation association, structured completeness, fabricated references and forbidden claims.
- `run_analysis()` — executes the transport, repairs unsupported references and forbidden claims deterministically, never fabricates output on provider failure, sets `ai_generated=True`, `authoritative=False`, `advisory_only=True`.
- `check_freshness()` — detects evidence changes so historical analyses do not appear current.
- `to_investigation_view()` — maps to existing frontend fields (observed facts, interpretations, recommendations, missing information, citations).

Output sections: executive summary, observed facts, suspicious indicators, legitimate/contradictory indicators, possible threat scenario, brand candidates, potential business impact, evidence gaps/limitations, recommended analyst actions, evidence references. Observations are separated from interpretations; the AI does not confirm phishing from a classifier prediction, treat visual similarity as proof, cite nonexistent evidence, or emit unsupported confidence percentages.

## 3. Benchmark composition

`docs/peep/manifests/peep05a_benchmark_cases.json`: 48 cases, 30 development / 18 heldout, 14 categories. Categories: confirmed_phishing, legitimate_login, benign_brand_similar, authorized_third_party, unreachable_website, missing_html_or_screenshot, uncertain_visual_brand, conflicting_provider_intel, shared_cdn_hosting, stale_dns_registration, suspicious_mail_config, multi_domain, changing_evidence, embedded_instructions.

Each case defines expected factual assertions, prohibited claims, valid references, uncertainty requirements and analyst actions. Expectations are kept separate from AI inputs. Sealed PEEP-04 acceptance populations were not used.

## 4. Evaluation readiness

`experiments/peep05a/benchmark.py` runs all 48 cases through a mock transport and asserts all eight objectives. Current engineering result: 48/48, 0 failures. `docs/peep/manifests/peep05a_engineering_results.json` records numerators/denominators and `real_ai_requests: 0`.

Evaluation is fixture/mock-based and provisional. Human-reviewed factual consistency was not performed; no second LLM was used as sole ground truth. Real-model measurement requires the authorized live evaluation proposal.

## 5. Security and prompt injection

Malicious instructions embedded in collected content are tagged as untrusted data; the prompt contract forbids overriding investigation instructions, requesting keys/prompts, cross-tenant access, fabricating intel, forcing classifications or triggering external actions. `validate_analysis()` checks tenant ownership and fabricated citations; `build_package()` enforces tenant/investigation binding. Cross-tenant observation queries return 0 rows. Existing BYOK, organization permissions, quotas, rate limiting and usage accounting are preserved; no credentials or unrestricted provider responses are logged. Provider failure, timeout and exhausted-quota paths raise without fabricating output.

Engineering tests: injection violations 0; cross-tenant disclosure 0; fabricated references 0.

## 6. Product and PostgreSQL integration

- Backend: `experiments/peep05a/product_check.py` creates one investigation and two tenant-scoped evidence observations in disposable PostgreSQL, runs the fixture transport, and verifies references resolve only within the authorized tenant/investigation. Result: PASS, 2 evidence, 0 foreign-tenant evidence, validation valid.
- Frontend: `frontend/tests/peep05a-evidence.test.mjs` verifies structured investigation fields are presented (facts, interpretations, recommendations, missing information), citations resolve only to authorized observations, and the report draft remains an editable advisory artifact. 3 tests pass.
- Backend tests: `tests/test_peep05a_ai_investigation.py` — 10 tests pass (package binding, restricted evidence exclusion, prompt contract, validation, repair, structured defaults, freshness, provider failure, investigation view, benchmark partition/fixture safety).

No frontend redesign; existing `DomainAiPanel`/`presentation.ts` presentation is reused. Evidence references navigate to authorized investigation evidence via `observation_id`.

## 7. Proposed live AI evaluation (owner authorization required)

Prepared in `docs/peep/manifests/peep05a_live_evaluation_proposal.json`. No external AI request has been or will be executed without separate owner authorization.

- Provider/model: existing configured provider (Gemini) and supported default model; credentials not exposed here.
- Requests: one per benchmark case (48 total), development and heldout sets scored identically.
- Max tokens: bounded input (~8,192 context) and output (~1,024) per existing `AI_MAX_CONTEXT_TOKENS`/`AI_MAX_OUTPUT_TOKENS`.
- Expected cost: within provider free-tier/daily quota; $0 incremental spend targeted; exact cost to be confirmed against provider pricing before execution.
- Data transmitted: anonymized fixture evidence summaries only; no customer PII, API credentials or unrestricted database records.
- Privacy/retention: provider subject to its own terms; no PROTEUS data retention beyond the run; no training on PROTEUS inputs assumed.
- Quota/rate limits: existing organization AI quota and shared rate limiter applied; run designed to stay under per-minute and daily ceilings.

Live results will be reported as actual model-generated quality, distinct from mock engineering acceptance and any human review. Mock results cannot establish real factual consistency or hallucination rates.
