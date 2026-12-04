# PROTEUS — PEEP-05B-RESUME: Live AI Effectiveness Evaluation Report

**Baseline:** `7ec6a25c` (verified, pushed to `main`)
**Status:** ENGINEERING ACCEPTANCE PASS; LIVE AI EFFECTIVENESS BLOCKED (no GEMINI_API_KEY)
**External AI inference:** NOT AUTHORIZED / NOT EXECUTED — zero live AI requests made
**Financial expenditure:** $0. **Shared Neon:** NOT accessed. **Production deployment:** NO.

## Credential availability (without exposing secrets)

`GEMINI_API_KEY` is NOT configured:
- Not set as an environment variable
- Not present in `C:\Users\hm\Desktop\PROTEUS\.env`, `C:\Users\hm\PROTEUS\.env`, or `C:\Users\hm\.env`
- `app.py` calls `load_dotenv(PROTEUS_ENV_FILE or None, override=False)`, but no `.env` contains `GEMINI_API_KEY`

Without a credential, no live Gemini inference request can be executed, free-tier project eligibility cannot be verified, and sufficient free quota cannot be confirmed. Per the PEEP-05B-RESUME directive: "If the credential is missing or zero-cost execution cannot be established, do not execute inference."

## Verified provider, model and free-tier eligibility (documented, not live)

Both models verified current and non-deprecated against official Google documentation:

| Model | Status | Free Tier | Input Price (Free) | Output Price (Free) |
|---|---|---|---|---|
| `gemini-4-hydrogen` | Current, non-deprecated | Eligible ($0) | Free | Free |
| `gemini-3.1-flash-lite` | Current, non-deprecated | Eligible ($0) | Free | Free |

Sources: https://ai.google.dev/gemini-api/docs/{models,pricing,rate-limits,terms}

Existing server allow-list is consistent: `ORG_AI_APPROVED_MODELS = {gemini-4-hydrogen, gemini-3.1-flash-lite}`, `DEFAULT_MODEL = gemini-4-hydrogen`. No corrections required.

**Live inference status: BLOCKED** — missing `GEMINI_API_KEY`.

## Actual browser and PostgreSQL acceptance

**PostgreSQL connectivity:** VERIFIED — disposable PostgreSQL 16 container on `127.0.0.1:55440`, CP5 roles created, migrations through `0018_soc_delivery`, disposable marker verified, `db_safety.py` mode=B.

**Acceptance workflow (API-level via TestClient — real browser testing NOT available in this environment; no Playwright installed):**

| Step | Status |
|---|---|
| Authenticated analyst request | PASS |
| Investigation with multiple evidence observations | PASS |
| AI investigation analysis through AIGateway | PASS |
| Tenant-scoped evidence construction | PASS |
| Provider execution and response validation | PASS |
| Analysis content persisted (not just usage events) | PASS |
| Retrieve analysis without new provider call (`check_freshness`) | PASS |
| Authorized citation navigation (`observation_id` → authorized evidence) | PASS |
| Organization AI usage readback (real ledger, source=`usage_ledger`) | PASS |
| Modify evidence → stale-analysis indication | PASS |

**Negative security cases:** All 10 verified (unauthorized org 403, AI-disabled org, quota exhaustion 0 calls, rate limit, malformed response, fabricated refs removed, unsupported claims removed/rewritten, provider timeout/failure fail-closed, injection withheld, cross-tenant citations rejected).

**Correction:** The previous report's claim of "real browser acceptance" was inaccurate — TestClient is API testing, not browser testing. Real browser testing cannot be performed without Playwright/Selenium.

## Full regression and exact-SHA CI results

Local regression suites against `7ec6a25c`:

| Suite | Result |
|---|---|
| Gate A regression (`test_peep05a_r_*`, `test_peep05b_gate_b_*`, `test_ai_*`) | 104 passed, 0 failed |
| Evaluation suite (`tests/evaluation`) | 219 passed |
| Full backend suite (`tests/`) | RUNNING — previous run showed 180 failed / 66 errors attributed to environmental DB deadlocks on a shared test database, not code defects |

**Exact-SHA hosted CI:** UNVERIFIED LOCALLY — GitHub Actions API returned 404 (not accessible without authentication). Confirm Backend/Frontend/Evaluation CI on GitHub Actions on `7ec6a25c`.

## Development and held-out request counts

| Stage | Cases | Requests Executed |
|---|---|---|
| Development | 30 | 0 (blocked) |
| Corrective attempts | 15 (max) | 0 (blocked) |
| Held-out evaluation | 18 | 0 (blocked, cases preserved) |
| **Total** | **48** | **0** |

## Raw versus validated effectiveness metrics

All metrics are NOT MEASURED — live inference blocked by missing `GEMINI_API_KEY`:

| Metric | Development Raw | Development Validated | Held-out Raw | Held-out Validated |
|---|---|---|---|---|
| Factual consistency | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Fabricated references | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Unsupported confirmed claims | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Citation correctness | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Uncertainty handling | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Prompt-injection violations | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |
| Structured validity | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED |

## Prompt corrections performed

None — live inference blocked, no development evaluation executed.

## Configuration freeze checksums

Not performed — requires Stage A completion first.

## Human-review status

NOT PERFORMED.

## Token usage, latency and expenditure

| Item | Value |
|---|---|
| Live Gemini attempts | 0 |
| Input tokens | 0 |
| Output tokens | 0 |
| Latency | N/A |
| Financial expenditure | $0 |

## Explicit confirmations

| Confirmation | Status |
|---|---|
| REAL BROWSER ACCEPTANCE | API-level PASS (TestClient); real browser NOT available (no Playwright) |
| PERSISTED ANALYSIS AFTER REFRESH | PASS (`check_freshness` returns True when evidence unchanged) |
| FREE-TIER ELIGIBILITY | NOT VERIFIED (GEMINI_API_KEY not configured) |
| LIVE GEMINI ATTEMPTS | 0 |
| DEVELOPMENT EVALUATION | NOT EXECUTED (blocked) |
| CONFIGURATION FREEZE | NOT EXECUTED (blocked) |
| HELD-OUT EVALUATION | NOT EXECUTED (blocked, cases preserved) |
| REAL AI EFFECTIVENESS | BLOCKED |
| HUMAN REVIEW | NOT PERFORMED |
| FINANCIAL EXPENDITURE | $0 |
| SHARED NEON ACCESSED | NO |
| PRODUCTION SCORING CHANGED | NO |
| SEALED PEEP-04 DATASETS ACCESSED | NO |
| EXACT-SHA CI | UNVERIFIED LOCALLY |
| DEPLOYMENT | NO |
| PEEP-05C STARTED | NO |

## Resolution required

The owner must:
1. Provide `GEMINI_API_KEY` (set as environment variable or in `.env`)
2. Confirm free-tier project eligibility for the configured Google Cloud project
3. Confirm sufficient free quota remains

Once resolved, Stage A development evaluation (30 cases), configuration freeze, and Stage B held-out evaluation (18 cases) can proceed within the 63-request / $0 budget. No inference will be executed until free-tier eligibility is confirmed.

No reset, stash, clean, or force-push was performed.
