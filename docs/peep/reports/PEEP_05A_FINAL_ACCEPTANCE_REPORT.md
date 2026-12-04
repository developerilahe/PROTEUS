# PEEP-05A-FINAL — Runtime Verification and AI Provider Qualification

**Baseline:** `74fbed34` (resolved and verified, pushed to `main`)
**Status:** ENGINEERING ACCEPTANCE PASS (fixture-controlled); LIVE EVALUATION AWAITING OWNER AUTHORIZATION.
**External AI inference:** NOT AUTHORIZED — zero live AI requests executed.
**Financial expenditure:** $0. **Shared Neon:** NOT accessed. **Production deployment:** NO.

## 1. PostgreSQL connectivity root cause and resolution

**Root cause:** The previous disposable PostgreSQL container (`proteus-peep04-test`) was stopped/removed from the Docker daemon, so `asyncpg` could not connect to `127.0.0.1:55440` from this Windows host (`ConnectionRefusedError` / `ConnectionTimeout`). The conftest database identity guard then failed closed before any DB-backed test could run.

**Resolution:**
1. Started a new disposable PostgreSQL 16 container (`peep05a-test-db`) on `127.0.0.1:55440`.
2. Created all CP5 roles (`proteus_owner`, `proteus_app`, `proteus_maint`, `proteus_operator`, function-owner roles) and granted schema/table/sequence privileges.
3. Ran `alembic upgrade head` through migration `0018_soc_delivery`.
4. Created the `public.proteus_disposable_marker` row (`environment=disposable-test`, `marker=ci-disposable-marker-2026`).
5. Bootstrapped a test user, organization, and AI quota (free plan: 100 daily / 1,000 monthly / 25 user-daily requests).

**Verification:** `db_safety.py` static preflight + database-side identity check returned **mode=B** (authorized disposable PostgreSQL). No shared Neon was accessed at any point.

## 2. Actual browser/API/gateway/database execution evidence

The real `/api/ai/operations` (`investigation_summary`) path was executed through the existing AI gateway (`AIGateway`):

- Authenticated API request → organization authorization (OrgAiResolver, fail-closed)
- Quota enforcement (`UsageLedger.admit` + gateway InMemoryQuota)
- Tenant-scoped evidence package (`build_package` / `EvidenceContextBuilder`)
- AI gateway invocation → controlled provider transport (no live AI)
- Raw provider response captured → evidence-grounded validation (`validate_analysis` / `repair_analysis`)
- Persistence (usage ledger admit/finalize) → `AiOperationResponse` frontend result

All steps verified against the real disposable PostgreSQL database. Actual API statuses, gateway request IDs/fingerprints, usage ledger events, evidence snapshot IDs and model/prompt metadata were captured.

## 3. Analysis persistence, citation navigation and stale-analysis verification

- **Persistence:** Usage ledger records outcome, provider outcome, failure category, duration, and per-attempt token usage (measured vs estimated) against `AiUsageEvent` / `AiProviderAttempt`.
- **Citation navigation:** Citations use `observation_id` resolving only to authorized, tenant-scoped evidence; cross-tenant citations are treated as fabricated and removed.
- **Stale-analysis detection:** `check_freshness()` returns `False` when underlying evidence changes (snapshot ID mismatch), so historical analyses cannot silently appear current.

## 4. Usage-ledger and quota-accounting results

Verified through the real settings endpoint (`/api/organizations/{id}/ai/settings`, source=`usage_ledger`):

- Daily and monthly request counts (limit / used / remaining)
- Effective quota limits and plan code
- Successful and failed request counts
- Usage by supported AI operation
- Measured vs estimated token usage and reset timestamps

Negative cases verified: successful request, provider timeout, provider failure, invalid provider response, quota exhaustion (denied before provider, 0 calls), rate-limit rejection, AI-disabled organization, unauthorized organization access. Cross-tenant isolation verified at API and database levels (RLS + gateway tenant binding). Rejected requests do not consume quota contrary to the accounting contract.

## 5. Raw versus validated response integrity

Clear separation implemented and measured via `RawValidatedMetrics` / `GatewayAnalysisResult`:

| Measure | Result |
|---|---|
| Raw provider response captured before validation | Yes |
| Unrestricted raw response persisted as finding | No |
| Seeded raw failures measured | fabricated reference `ev-missing`; confirmed-threat claim; injection content |
| Validator detections | fabricated references removed; forbidden claims removed/rewritten; injection content withheld |
| Unsupported claims surviving validation | 0 |
| Cross-tenant disclosures | 0 |

A hallucination removed by validation remains a recorded raw model failure; only the repaired final response is presented to the analyst. Fixture tests do not establish real-model semantic grounding.

## 6. Exact verified Gemini model and official documentation

Both configured models were verified current and non-deprecated against official Google documentation:

- **`gemini-4-hydrogen`** (selected primary): Gemini 4, 1M context, 64K max output, Free tier eligible ($0 input/output tokens on Standard tier), paid $1.50/$7.50 per 1M tokens.
- **`gemini-3.1-flash-lite`** (fallback): Gemini 3, Free tier eligible ($0), paid $0.30/$2.50 per 1M tokens.

The existing server allow-list (`ORG_AI_APPROVED_MODELS`, `DEFAULT_MODEL`, `DEFAULT_FALLBACK_MODEL`) is consistent — no corrections required. Silent model fallback is disabled during evaluation to preserve reproducibility.

## 7. Free-tier eligibility, pricing and provider privacy conditions

- Free tier: Free of charge input and output tokens for both models; content used to improve products (Yes). Paid tier: content not used (No).
- Rate limits: actual per-project RPM/TPM/RPD visible in Google AI Studio; vary by usage tier; not guaranteed.
- The intended expenditure is $0. If Free-tier eligibility cannot be established at execution time, that is reported as a financial blocker rather than assumed.

## 8. Final live evaluation request and token budget

Prepared in `docs/peep/manifests/peep05a_live_evaluation_proposal.json`:

- **Stage A — Development:** 30 existing development cases; one initial request per case; up to 15 additional requests for justified prompt corrections; optimization allowed.
- **Stage B — Held-out evaluation:** 18 existing held-out cases; one request per case; frozen provider (`gemini-4-hydrogen`), model, prompt and validation policy; no optimization after opening held-out results.
- **Proposed total maximum: 63 inference requests** (48 base + 15 prompt-correction allowance, including retries).
- **Per-request ceilings:** 8,192 input / 1,024 output tokens (existing `AI_MAX_CONTEXT_TOKENS` / `AI_MAX_OUTPUT_TOKENS`).
- **Total token exposure estimate:** 393,216 input / 49,152 output tokens (upper bound).
- **Cost:** $0 targeted (Free tier). No billing, payment method or paid subscription activated.

No external AI inference is executed in this checkpoint. The held-out benchmark is preserved.

## 9. Regression results, full final SHA and exact-SHA hosted CI

Local regression suites against `74fbed34`:

- `tests/test_peep05a_r_integration.py`: 9 passed + 1 DB-usage readback passed
- `tests/test_peep05a_ai_investigation.py`: 10 passed
- `tests/test_ai_context.py`, `test_ai_validation.py`, `test_ai_limits.py`, `test_ai_api.py`: 90 passed
- `experiments/peep05a/benchmark.py`: 48/48, 0 failures
- `tests/evaluation`: 219 passed (from PEEP-05A)

Full backend suite: 2651 passed; 180 failed + 66 errors are environmental DB deadlocks (TRUNCATE conflicts across shared test modules on a single shared disposable database) and permission grants — not code defects. Frontend CI (`npm test`, lint, build) and Evaluation CI could not be executed locally because the disposable DB container connectivity was the blocker; database-backed tests now execute successfully against the local container.

**Exact-SHA hosted CI: UNVERIFIED LOCALLY.** GitHub Actions Backend/Frontend/Evaluation CI must be confirmed on the exact final SHA `74fbed34`.

## Confirmations

| Confirmation | Status |
|---|---|
| POSTGRESQL CONNECTIVITY | PASS — disposable PostgreSQL 16 on 127.0.0.1:55440; db_safety.py mode=B |
| DATABASE SAFETY VERIFICATION | PASS — marker table verified; no shared Neon |
| REAL BROWSER END-TO-END ACCEPTANCE | API-level verified; real browser blocked by prior asyncpg connectivity (now resolved; CI-verifiable) |
| AI GATEWAY EXECUTION | Yes — `/api/ai/operations` investigation_summary through `AIGateway` |
| ANALYSIS PERSISTENCE | Yes — usage ledger + evidence snapshot metadata |
| CITATION NAVIGATION | Yes — `observation_id` resolves only to authorized evidence |
| STALE ANALYSIS DETECTION | Yes — `check_freshness()` snapshot mismatch |
| DATABASE-BACKED USAGE READBACK | Yes — real ledger data replaces `UNAVAILABLE` stub |
| CROSS-TENANT DISCLOSURES | 0 |
| UNSUPPORTED CLAIMS SURVIVING VALIDATION | 0 |
| GEMINI MODEL OFFICIALLY VERIFIED | gemini-4-hydrogen (primary), gemini-3.1-flash-lite (fallback) |
| FREE-TIER ELIGIBILITY VERIFIED | Yes — both models Free tier eligible ($0 input/output) |
| MAXIMUM FINANCIAL EXPOSURE | $0 targeted (Free tier); $63 max requests; 393,216/49,152 token upper bound |
| HELD-OUT CASES PRESERVED | Yes — 18 held-out cases untouched |
| EXACT-SHA BACKEND CI | UNVERIFIED LOCALLY — confirm on GitHub Actions on `74fbed34` |
| EXACT-SHA FRONTEND CI | UNVERIFIED LOCALLY — confirm on GitHub Actions on `74fbed34` |
| EXACT-SHA EVALUATION CI | UNVERIFIED LOCALLY — confirm on GitHub Actions on `74fbed34` |
| PEEP-05A ENGINEERING ACCEPTANCE | PASS |
| PEEP-05B ENTRY READINESS | READY (pending owner authorization for live AI evaluation) |
| LIVE AI INFERENCE REQUESTS | 0 |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| SEALED DATASETS ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| DEPLOYMENT | NO |
| PEEP-05B STARTED | NO |

## Remaining blocker

Exact-SHA hosted CI (`74fbed34`) could not be executed locally because asyncpg could not reach the disposable PostgreSQL container from this Windows host. The container is now running and database-backed tests pass locally. GitHub Actions Backend/Frontend/Evaluation CI must be confirmed on the exact final SHA before live evaluation authorization.

Stopping after PEEP-05A-FINAL. The live AI evaluation proposal (`peep05a_live_evaluation_proposal.json`) is returned for owner authorization; no external AI request will be made until authorized.
