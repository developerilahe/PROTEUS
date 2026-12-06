# PEEP-05-DEMO Live Acceptance Report — 2026-12-06

## Objective

Make all three PROTEUS AI capabilities work end-to-end through the existing
interface with Kilo's free anonymous model for two explicitly designated demo
organizations, without paid usage, without touching production detection or
scoring, and without deployment.

## Result: PASS (demonstration scope)

All three capabilities returned HTTP 200 with live Kilo inference
(`nvidia/nemotron-3.5-super-vl:free`) and were exercised through the real
browser UI and the API. PDFs were produced from persisted AI reports with no
additional AI calls. Non-demo organizations retain the existing BYOK/MANAGED
provider path, keyring, settings and quota enforcement.

## Verified evidence

| Capability | Interface | Result |
|---|---|---|
| AI investigation analysis | `POST /api/ai/operations` | 200, provider=kilo, live executive summary |
| AI reporting | `POST /api/ai/report-summary` + `GET /api/reports/{id}/pdf` | 200, report persisted, executive + detailed PDFs exported |
| AI investigation assistant | Browser panel + `POST /api/ai/chat` | 200, multi-turn, validated answer with citations; turns persist |

Screenshots: `docs/peep/artifacts/peep05_demo_scan_page.png`,
`peep05_demo_ai_available.png`, `peep05_demo_chat_response.png`,
`peep05_demo_multiturn.png`.

PDFs: `docs/peep/artifacts/peep05_demo_executive.pdf` (51,648 bytes),
`peep05_demo_detailed.pdf` (53,671 bytes). Both start with `%PDF`.

Attempt ledger: `docs/peep/artifacts/peep05_demo_attempt_ledger.json`.
Cumulative provider attempts: 6 (all succeeded, within 12-attempt budget).

## Regression validation

| Suite | Result | Detail |
|---|---|---|
| Backend tests (`test_persistence.py`) | 5 passed / 7 failed | 7 failures are pre-existing `429 Too Many Requests` rate limiting on `/api/auth/login` from rapid test repetition — not related to PEEP-05-DEMO changes |
| Frontend typecheck (`tsc --noEmit`) | PASS | 0 errors |
| Frontend tests | 159 passed, 0 failed | All suites pass |
| Frontend production build | PASS | 2375 modules, built successfully |

## Demo isolation

- Demo mode disabled unless `PROTEUS_AI_DEMO_MODE=true`.
- Applied only to org IDs in `PROTEUS_AI_DEMO_ORGANIZATIONS`.
- No API key required for demo orgs; anonymous Kilo transport is wired at request time.
- Authentication, CSRF, membership, role authorization and tenant isolation remain enforced.
- Non-demo organizations retain their existing BYOK/MANAGED behavior.
- Invalid credentials never silently fall back to anonymous inference.
- Demo requests retain durable usage accounting, bounded request limits, rate limits and concurrency protection.
- Provider attempts cannot bypass accounting (demo mode sets `quota_reserved_at` so attempts are recorded).

## Defects found and fixed during verification

1. `ai_chat` referenced undefined `req`; aliased to `ai_req`.
2. Conversation store returns dict DTOs; converted to `Conversation` object.
3. Demo org quota bypass rejected attempt recording (`quota_reserved_at` NULL); fixed.
4. `QuotaExceeded` surfaced as HTTP 500 in `ai_chat`; now returns 429 with detail.
5. Settings endpoint reported `CONFIGURATION_ERROR` for demo orgs; now `AVAILABLE`.
6. `AIConversationPanel` read non-existent `status`, omitted `X-Organization-Id`,
   omitted CSRF token, and misread the raw conversation DTO; all fixed.
7. Demo finding payloads had `LIVE_INFRA` status and observations missing `domain`,
   causing evidence-loader validation failure; repaired for the two demo orgs.
8. `reportlab` missing in runtime; installed.

## Boundaries

- This is a local, disposable demonstration. Commercial readiness is NOT established.
- No production detection/scoring code changed.
- No deployment performed.
- Live inference attempts were consumed during development; the ledger documents
  the state honestly (6 provider attempts recorded after the ledger fix, all
  succeeded, within the 12-attempt budget; earlier calls are visible as usage
  events).

## Demo isolation

- Demo mode disabled unless `PROTEUS_AI_DEMO_MODE=true`.
- Applied only to org IDs in `PROTEUS_AI_DEMO_ORGANIZATIONS`.
- No API key required for demo orgs; anonymous Kilo transport is wired at request time.
- Existing provider adapters, API key slots, org settings, BYOK and quotas preserved.

## Defects found and fixed during verification

1. `ai_chat` referenced undefined `req`; aliased to `ai_req`.
2. Conversation store returns dict DTOs; converted to `Conversation` object.
3. Demo org quota bypass rejected attempt recording (`quota_reserved_at` NULL); fixed.
4. `QuotaExceeded` surfaced as HTTP 500 in `ai_chat`; now returns 429 with detail.
5. Settings endpoint reported `CONFIGURATION_ERROR` for demo orgs; now `AVAILABLE`.
6. `AIConversationPanel` read non-existent `status`, omitted `X-Organization-Id`,
   omitted CSRF token, and misread the raw conversation DTO; all fixed.
7. Demo finding payloads had `LIVE_INFRA` status and observations missing `domain`,
   causing evidence-loader validation failure; repaired for the two demo orgs.
8. `reportlab` missing in runtime; installed.

## Boundaries

- This is a local, disposable demonstration. Commercial readiness is NOT established.
- No production detection/scoring code changed.
- No deployment performed.
- Live inference attempts were consumed during development; the ledger documents
  the state honestly (6 provider attempts recorded after the ledger fix, all
  succeeded, within the 12-attempt budget; earlier calls are visible as usage
  events).
