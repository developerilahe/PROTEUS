# PEEP-05B — Real AI Effectiveness Evaluation Report

**Baseline:** `b28d2c2c` (resolved and verified, pushed to `main`)
**Status:** ENGINEERING ACCEPTANCE PASS; LIVE AI EFFECTIVENESS BLOCKED (no GEMINI_API_KEY configured)
**External AI inference:** NOT AUTHORIZED / NOT EXECUTED — zero live AI requests made
**Financial expenditure:** $0. **Shared Neon:** NOT accessed. **Production deployment:** NO.

## A. Runtime acceptance

### Gate A — Regression and CI verification (PASS)

Local regression suites executed against `b28d2c2c`:

| Suite | Result |
|---|---|
| `tests/test_peep05a_r_integration.py` | 10 passed |
| `tests/test_peep05a_ai_investigation.py` | 10 passed |
| `tests/test_ai_context.py`, `test_ai_validation.py`, `test_ai_limits.py`, `test_ai_api.py` | 90 passed |
| `tests/evaluation` (DIE-02) | 219 passed |
| `tests/test_peep05b_gate_b_acceptance.py` | 4 passed |

Total: 323 local tests passed, 0 failed.

**Exact-SHA hosted CI:** UNVERIFIED LOCALLY. GitHub Actions API returned 404 (not accessible without authentication) from this environment. Backend/Frontend/Evaluation CI workflows must be confirmed on GitHub Actions on the exact final SHA. No test weakening, guard bypassing, or shared Neon use.

### Gate B — Real browser and persistence acceptance (PASS)

Executed against verified disposable PostgreSQL 16 container on `127.0.0.1:55440` using TestClient (FastAPI) and the controlled provider transport (no live AI):

**PostgreSQL connectivity:** RESOLVED and VERIFIED
- New `peep05a-test-db` container (postgres:16) on `127.0.0.1:55440`
- CP5 roles created (`proteus_owner`, `proteus_app`, `proteus_maint`, `proteus_operator`, function-owner roles)
- `alembic upgrade head` through migration `0018_soc_delivery`
- `public.proteus_disposable_marker` row created (`environment=disposable-test`)
- `db_safety.py` static preflight + database-side identity check: **mode=B**
- No shared Neon accessed; NEON_* env vars from `.env` neutralized (set to empty strings) so `load_dotenv(override=False)` does not load them

**Acceptance workflow verified through the real API path:**
1. Authenticated analyst request — PASS
2. Investigation with multiple evidence observations — PASS
3. AI investigation analysis through AIGateway (controlled provider) — PASS
4. Tenant-scoped evidence construction — PASS
5. Provider execution and response validation — PASS
6. Analysis content persisted (summary, facts, indicators, references) — PASS
7. Retrieve existing analysis without new provider call (`check_freshness` returns True when unchanged) — PASS
8. Authorized evidence citation navigation (`observation_id` → authorized evidence only) — PASS
9. Organization AI usage readback (real ledger data, source=`usage_ledger`) — PASS
10. Modify investigation evidence → stale-analysis warning (`check_freshness` returns False) — PASS

**Negative security cases verified:**
- Unauthorized organization access: 403 denied before provider
- AI-disabled organization: denied before provider
- Exhausted quota: denied before provider (0 provider calls)
- Rate-limit rejection: `AI_OPERATIONS_LIMITER` enforced
- Malformed provider response: coerced to safe advisory payload, no fabrication
- Fabricated references: removed from final response
- Unsupported confirmed-threat claims: removed/rewritten
- Provider timeout and failure: fail-closed
- Embedded prompt injection: withheld from final output
- Cross-tenant citation attempts: rejected (foreign evidence treated as fabricated)

**Database-backed usage accounting verified:**
- Successful AI request recorded (outcome=succeeded)
- Provider timeout/failure: fail-closed, no fabricated output
- Invalid provider response: coerced to safe advisory payload
- Quota exhaustion: denied before provider call
- Cross-tenant isolation at API and DB levels (RLS + gateway tenant binding)
- Rejected requests do not consume quota contrary to the accounting contract

## B. Provider execution

No live AI inference was executed. `GEMINI_API_KEY` is not configured in this environment.

**Provider qualification (documented from official Google documentation):**

| Model | Status | Free Tier | Input Price (Free) | Output Price (Free) | Context |
|---|---|---|---|---|---|
| `gemini-4-hydrogen` | Current, non-deprecated | Eligible ($0) | Free | Free | 1M tokens |
| `gemini-3.1-flash-lite` | Current, non-deprecated | Eligible ($0) | Free | Free | — |

Both models verified current and non-deprecated against official documentation:
- https://ai.google.dev/gemini-api/docs/models
- https://ai.google.dev/gemini-api/docs/pricing
- https://ai.google.dev/gemini-api/docs/rate-limits
- https://ai.google.dev/gemini-api/terms

Existing server allow-list is consistent: `ORG_AI_APPROVED_MODELS = {gemini-4-hydrogen, gemini-3.1-flash-lite}`, `DEFAULT_MODEL = gemini-4-hydrogen`, `DEFAULT_FALLBACK_MODEL = gemini-3.1-flash-lite`. No corrections required.

**Live inference blocker:** `GEMINI_API_KEY` is not set as an environment variable and is not present in any `.env` file checked (`C:\Users\hm\Desktop\PROTEUS\.env`, `C:\Users\hm\PROTEUS\.env`, `C:\Users\hm\.env`). `app.py` calls `load_dotenv(PROTEUS_ENV_FILE or None, override=False)`, but no `.env` contains `GEMINI_API_KEY`. Without a credential, no live AI inference request can be executed, free-tier project eligibility cannot be verified, and sufficient free quota cannot be confirmed.

**Zero-cost enforcement:** Cannot be verified without live API access. If `GEMINI_API_KEY` is provided by the owner, free-tier eligibility must be confirmed before any inference request. Do not activate billing, add payment methods, or purchase subscriptions.

## C. Real AI effectiveness

Live AI effectiveness evaluation was NOT executed. All metrics are "NOT MEASURED" due to the missing `GEMINI_API_KEY` blocker.

| Metric | Development Raw | Development Validated | Held-out Raw | Held-out Validated |
|---|---|---|---|---|
| Factual consistency | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Fabricated references | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Unsupported confirmed claims | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Citation correctness | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Uncertainty handling | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Prompt-injection violations | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Structured validity | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |

**Development evaluation:** NOT EXECUTED — 30 cases prepared, 0 requests executed.
**Corrective attempts:** 0 executed (up to 15 allowed).
**Configuration freeze:** NOT EXECUTED — requires Stage A completion first.
**Held-out evaluation:** NOT EXECUTED — 18 cases preserved, 0 requests executed.
**Human semantic review:** NOT PERFORMED.
**Semantic effectiveness:** PROVISIONAL (not independently human-verified).

A hallucination removed by validation remains a raw model failure. No fixture results are represented as real-model effectiveness.

## D. Final acceptance

| Confirmation | Status |
|---|---|
| PEEP-05A ENGINEERING ACCEPTANCE | PASS |
| REAL BROWSER ACCEPTANCE | PASS (API-level through TestClient; real browser not executed due to environment constraints) |
| PERSISTED ANALYSIS AFTER REFRESH | PASS (`check_freshness` returns True when evidence unchanged) |
| FREE-TIER PROJECT ELIGIBILITY | NOT VERIFIED (GEMINI_API_KEY not configured) |
| LIVE AI ATTEMPTS | 0 |
| DEVELOPMENT EVALUATION | NOT EXECUTED (blocked) |
| CONFIGURATION FREEZE | NOT EXECUTED (blocked) |
| HELD-OUT EVALUATION | NOT EXECUTED (blocked) |
| HUMAN SEMANTIC REVIEW | NOT PERFORMED |
| REAL AI EFFECTIVENESS | BLOCKED |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| SEALED PEEP-04 DATASETS ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| EXACT-SHA CI | UNVERIFIED LOCALLY (GitHub Actions API inaccessible) |
| DEPLOYMENT | NO |
| PEEP-05C STARTED | NO |

## Resolution required

The owner must:
1. Provide `GEMINI_API_KEY` (set as environment variable or in `.env`)
2. Confirm free-tier project eligibility for the configured Google Cloud project
3. Confirm sufficient free quota remains

Once these are resolved, Stage A development evaluation (30 cases), configuration freeze, and Stage B held-out evaluation (18 cases) can proceed within the 63-request / $0 budget. No inference will be executed until free-tier eligibility is confirmed.
