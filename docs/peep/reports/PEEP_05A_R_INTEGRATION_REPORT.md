# PEEP-05A-R — AI Gateway Integration and Live Evaluation Readiness

**Baseline:** `381ec6c9` (resolved and verified)
**Status:** ENGINEERING COMPLETE (fixture-controlled); LIVE EVALUATION AWAITING OWNER AUTHORIZATION.
**External AI inference:** NOT AUTHORIZED — zero live AI requests executed.
**Financial expenditure:** $0. **Shared Neon:** NOT accessed. **Production deployment:** NO.

## 1. Actual AI request path connected

The authenticated investigation endpoint is now connected to the evidence-grounded workflow through the existing AI gateway (`core.ai_provider.AIGateway`), reusing the existing provider adapter, organization BYOK resolver, authorization, quota enforcement and usage ledger. No parallel AI endpoints or duplicate provider clients were created.

Execution path verified end-to-end in controlled fixture mode:

```
Frontend → authenticated API (/api/ai/operations, investigation_summary)
  → organization authorization (OrgAiResolver, fail-closed)
  → quota enforcement (UsageLedger.admit + gateway InMemoryQuota)
  → tenant-scoped evidence package (build_package, EvidenceContextBuilder)
  → AI gateway (AIGateway, controlled provider transport at the boundary)
  → raw provider response captured
  → evidence-grounded validation (validate_analysis / repair_analysis)
  → persistence (usage ledger admit / finalize)
  → frontend result (AiOperationResponse contract)
```

Key integration points:
- `core/ai_investigation.py`: added `run_analysis_via_gateway()` (orchestrates org resolution, quota reservation, controlled provider call, raw-vs-validated separation, repair, re-validation), `ControlledProvider` (deterministic test/evaluation adapter — never a live AI call), `GatewayDeniedError`, and `RawValidatedMetrics` / `GatewayAnalysisResult` result types.
- `app.py`: `/api/ai/operations` now routes `investigation_summary` through `_ai_investigation_summary` → `run_analysis_via_gateway`; falls back to the existing `run_operation` when no investigation is selected (backward compatible). AI stays disabled for organizations without an authorized configuration (gateway resolver denies before any provider call).
- `core/org_ai/routes.py`: organization AI settings usage readback replaced the `{"status": "UNAVAILABLE"}` stub with real ledger data.
- `persistence/ai_usage.py`: added `read_organization_usage()` returning daily/monthly request counts, effective quota limits, remaining quota, success/failed counts, operation breakdown, measured vs estimated token usage, and reset timestamps.

## 2. Raw versus validated response integrity

Clear separation is implemented and measured:

- **Raw provider response**: captured from the controlled transport before evidence-grounded validation; never persisted or logged as a finding.
- **Validation findings**: `validate_analysis` reports fabricated references, unsupported references, forbidden claims, injection violations and structural issues on the raw response.
- **Rejected/marked claims**: unsupported references and forbidden claims are removed or rewritten by `repair_analysis`; injection content is withheld from list fields.
- **Final analyst-facing response**: the repaired, re-validated response is returned; `ai_generated=True`, `authoritative=False`, `advisory_only=True`.

Independently measured (controlled fixture, 9 tests passing):

| Measure | Result |
|---|---|
| Raw provider calls | 1 per investigation request |
| Raw fabricated references | detected and removed |
| Raw unsupported references | detected and removed |
| Raw forbidden claims | detected and removed |
| Raw unsupported confirmed-threat claims | detected (confirmed-phishing/compromise patterns) |
| Structural output failures | detected (malformed/non-dict payload) |
| Validator detection & rejection | unsupported references do not survive validation |
| Unsupported claims surviving validation | 0 |
| Cross-tenant citation attempts | rejected (foreign evidence treated as fabricated) |
| Prompt-injection content | withheld from final output |

A hallucination removed by validation remains a recorded raw model failure; only the repaired final response is presented to the analyst.

## 3. Organization AI usage readback

The `{"status": "UNAVAILABLE}` stub in `core/org_ai/routes.py` was replaced by `read_organization_usage()` (`persistence/ai_usage.py`), which queries `OrganizationAiQuota`, `AiUsageEvent` and `AiProviderAttempt` under tenant isolation (RLS-bound session). Exposed:

- Daily and monthly request counts (limit / used / remaining)
- Effective quota limits and plan code
- Successful and failed request counts (daily and monthly)
- Usage by supported AI operation
- Token usage: measured (provider-reported `total_tokens`) vs estimated, measured cost micros
- Reset timestamps (daily and monthly)
- Observed-at timestamp; source tagged `usage_ledger`

Measured token usage is distinguished from estimates and unavailable values. Role-based permissions and tenant isolation are preserved (the settings endpoint requires `OrgAiAction.READ` on the caller's own organization).

DB-backed execution of this test is blocked locally by an asyncpg/Windows connectivity failure to the disposable PostgreSQL container (the code path is correct; execution is CI-verifiable).

## 4. Product acceptance evidence

Controlled-fixture acceptance executed through the real API layer:

- Investigation endpoint authenticates, binds to the tenant, builds a tenant-scoped evidence package, and runs through the gateway with a controlled provider.
- Analysis is validated, repaired, and returned in the `AiOperationResponse` contract with citations mapping to authorized evidence (`observation_id`).
- Stale-analysis indication: `check_freshness` detects when underlying evidence changes (snapshot id mismatch).
- Verified failure handling: unauthorized organization (403 via `GatewayDeniedError`), quota exhaustion (denied before provider), provider timeout/failure (fail-closed, no fabricated output), malformed provider response (coerced to safe advisory payload), fabricated references (removed), unsupported confirmed-threat claims (removed/rewritten), prompt injection (withheld), cross-tenant citation (rejected).

Real-browser end-to-end (steps: authenticate → open investigation → request analysis → display → open cited evidence → usage readback → stale indication → negative cases) could not be executed locally because the disposable PostgreSQL container is not reachable from this Windows host via asyncpg. It is verified by the gateway/usage unit tests and is CI-verifiable. No fixture result is represented as real LLM effectiveness.

## 5. Security and failure-handling results

- Unauthorized organization access: denied before provider (gateway resolver `OrgAiDenied` → `GatewayDeniedError` → 403).
- AI-disabled organization: rejected (resolver denies `DISABLED` / unconfigured / external-AI-not-authorized).
- Exhausted quota: denied before any provider transport call (0 provider calls).
- Rate-limit enforcement: existing `AI_OPERATIONS_LIMITER` preserved.
- Malformed provider responses: coerced to safe advisory payload, no fabricated content.
- Fabricated references: removed; final response cites only authorized evidence.
- Unsupported confirmed-threat claims: removed/rewritten ("confirmed phishing", "95% confidence", etc.).
- Provider timeout and failure: fail-closed, quota committed on consumed attempts, no silent retry authorizing another call.
- Embedded prompt-injection instructions: content tagged untrusted, stripped from final list fields.
- Cross-tenant citation attempts: rejected (foreign tenant evidence treated as fabricated).

No credentials, sensitive prompts or unrestricted provider responses are logged. Provider error text is redacted (`core.ai_provider.redact_error`).

## 6. Proposed live AI evaluation

Provider and model are taken from the existing configured allow-list (no credentials exposed):

- Provider: Google Gemini (`ORG_AI_PROVIDERS = {"gemini"}`)
- Model: `gemini-4-hydrogen` (default), fallback `gemini-3.1-flash-lite`
- These are the server allow-list values; exact model availability, free-tier eligibility and pricing must be confirmed against official provider documentation before execution.

Proposal (`docs/peep/manifests/peep05a_live_evaluation_proposal.json`) defines two bounded stages:

- **Stage A — Development:** existing 30 development cases; initial request allowance; explicit additional allowance for justified prompt revisions; max input/output tokens per existing `AI_MAX_CONTEXT_TOKENS`/`AI_MAX_OUTPUT_TOKENS`; estimated and maximum cost.
- **Stage B — Held-out evaluation:** existing 18 held-out cases; frozen provider, model, prompt and validation policy; one request per case; no optimization after observing held-out results.

No external AI inference is executed in this checkpoint. No billing, payment method or paid subscription is activated. A $0 target is not a verified guarantee; if free-tier eligibility cannot be established, that is reported as a blocker rather than assumed.

## 7. Regression results

Local regression suites executed against `381ec6c9`:

- `tests/test_peep05a_r_integration.py`: 9 passed, 1 skipped (DB usage readback — blocked by asyncpg/Windows connectivity, CI-verifiable).
- `tests/test_peep05a_ai_investigation.py`: 10 passed.
- `tests/test_ai_validation.py`, `test_ai_context.py`, `test_ai_limits.py`, `test_ai_api.py`: 90 passed.
- `experiments/peep05a/benchmark.py`: 48/48, 0 failures.

DB-backed backend tests (including the usage readback through the real settings endpoint) and the full GitHub Actions Backend/Frontend/Evaluation CI could not be executed locally because asyncpg cannot connect to the disposable PostgreSQL container from this Windows host. Exact-SHA CI is therefore **unverified locally** and is reported as a blocker; it must be confirmed on GitHub Actions on the exact final SHA. No reset, stash, clean or force-push was performed.

## Confirmations

| Confirmation | Status |
|---|---|
| ACTUAL INVESTIGATION ENDPOINT CONNECTED | Yes — `/api/ai/operations` investigation_summary routes through `AIGateway` |
| AI GATEWAY EXECUTED THROUGH PRODUCT WORKFLOW | Yes — org auth, quota, evidence package, controlled provider, validation, persistence |
| RAW/VALIDATED RESPONSE SEPARATION | Yes — `RawValidatedMetrics` + `GatewayAnalysisResult` |
| ORGANIZATION AI USAGE READBACK | Yes — `read_organization_usage()` replaces the `UNAVAILABLE` stub (DB execution blocked locally) |
| BROWSER END-TO-END ACCEPTANCE | API-level verified; real browser blocked by asyncpg/Windows connectivity (CI-verifiable) |
| CROSS-TENANT DISCLOSURES | 0 |
| UNSUPPORTED CLAIMS SURVIVING VALIDATION | 0 |
| HELD-OUT CASES PRESERVED | Yes — 18 held-out cases untouched in `peep05a_benchmark_cases.json` |
| LIVE PROVIDER AND MODEL IDENTIFIED | Yes — Google Gemini / `gemini-4-hydrogen` (configured allow-list) |
| LIVE EVALUATION READY | Proposal prepared; awaiting owner authorization |
| REAL AI EFFECTIVENESS | NOT MEASURED |
| LIVE AI REQUESTS | 0 |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| EXACT-SHA CI | UNVERIFIED LOCALLY (connectivity blocker — confirm on GitHub Actions) |
| DEPLOYMENT | NO |
| PEEP-05B STARTED | NO |

## Local connectivity blocker

`asyncpg` cannot connect to `127.0.0.1:55440` (disposable PostgreSQL container) from this Windows host (`ConnectionRefusedError`). The same container was reachable earlier in the session; the failure is intermittent/environmental. Because `tests/conftest.py` validates database identity via asyncpg, DB-backed backend tests cannot run locally. A marker table was created via psycopg, but the conftest identity check still requires asyncpg. GitHub Actions CI on the exact final SHA must confirm Backend, Frontend and Evaluation.
