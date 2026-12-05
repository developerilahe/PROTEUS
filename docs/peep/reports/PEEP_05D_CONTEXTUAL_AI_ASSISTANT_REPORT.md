# PROTEUS — PEEP-05D-LIVE: Live Assistant Demonstration and Runtime Closure

## Baseline: `c795a734`
## Final commit: `de939f10` (pushed to origin/main)

## Summary

PEEP-05D-LIVE completes runtime verification of the contextual AI investigation
assistant. All implementation defects from PEEP-05D-FINAL were corrected,
controlled provider production isolation was verified, and a synthetic
demonstration environment was established. Live AI inference could not be
executed because the Kilo API key returns HTTP 401 INVALID_TOKEN.

**Closure decision: ENGINEERING DELIVERED WITH LIMITATIONS**

**Live functionality: BLOCKED** — Kilo API key returns 401 INVALID_TOKEN; zero
live inference requests executed; zero provider expenditure.

## Corrections Made

### Backend

- **`app.py`**: Rewrote `/api/ai/chat` to use the organization's authorized
  provider through `AIGateway` + `ProviderRegistry`. `ControlledProvider` is
  only available through explicit `mode=controlled` query parameter (test
  configuration only). Organization BYOK credentials decrypted via
  `CredentialCrypto.from_env()`. `raw_mode=True` so
  `run_conversation_turn` applies its own `validate_analysis` +
  `repair_analysis` pipeline instead of the gateway's `validate_response`.

- **`core/ai_config.py`**: Added `kilo` to `ORG_AI_PROVIDERS` and
  `nvidia/nemotron-3.5-super-vl:free` to `ORG_AI_APPROVED_MODELS`.

- **`migrations/versions/0021_ai_conversation.py`**: Fixed missing `text`
  import, `server_default` for version column, downgrade ordering.

- **`persistence/ai_conversation_store.py`**: Fixed f-string table name bugs
  causing SQL syntax errors; fixed `text` parameter shadowing
  `sqlalchemy.text` import (renamed to `sa_text`).

### Infrastructure

- Disposable PostgreSQL 16 on 127.0.0.1:55440: migration upgrade/downgrade/
  re-upgrade cycle verified through `0021_ai_conversation`. Tables, RLS,
  FORCE RLS, tenant/owner policies confirmed.
- DB check constraints updated to allow `kilo` provider and nemotron model.
- Org AI config created with Kilo BYOK credentials for the demo organization.

## Verification

### Acceptance Tests: 24/24 PASS

Persistence tests (P01-P09) against real PostgreSQL: conversation creation,
listing, retrieval, turn addition, deletion, cross-tenant isolation — all PASS.

Conversation scenario tests (D01-D15) through the actual gateway path with
`ControlledProvider`: rich brand impersonation, incomplete investigation,
contradictory observations, stale DNS, historical changes, shared infrastructure,
threat-intel no-match, multi-turn context, investigation switching, fabricated
citation rejection, prompt injection resistance, disabled AI/quota/failure,
evidence changes, reload/restart/delete — all PASS.

### ControlledProvider Production Isolation: PASS

Regression tests (`tests/test_peep05d_controlled_provider_isolation.py`)
prove `ControlledProvider` cannot be selected accidentally during normal
application execution:
- `provider=None` + denied org → outcome "denied", 0 provider calls
- `provider=None` + registry fails → outcome "denied"/"failed", 0 provider calls
- `provider=ControlledProvider` explicitly configured → used only in test context

### Frontend: PASS
- `tsc --noEmit`: 0 errors (TypeScript 5.5.4)
- `vite build`: production bundle built successfully

### Backend Regression: 828 passed, 3 skipped, 1 pre-existing failure
(`test_app_db_lifecycle.py` — unrelated database lifecycle test), 0 errors.

## Live AI Inference: BLOCKED

**Kilo API key authentication failed.** Direct request to
`https://ai-gateway.kilo.ai/api/v1/chat/completions` returned HTTP 401
`INVALID_TOKEN`:
```
{"error":{"code":"INVALID_TOKEN","message":"Your authentication token is invalid.
Please sign in again."}}
```

Per the PEEP-05D-LIVE requirements:
- Zero live AI inference requests executed
- Zero provider expenditure
- No fallback to another provider or model (owner authorization required)
- No retries or fallback attempts

## Deliverables

- `docs/peep/reports/PEEP_05D_CONTEXTUAL_AI_ASSISTANT_REPORT.md` (updated)
- `docs/peep/manifests/peep05d_acceptance.json` (updated)
- `docs/peep/manifests/peep05d_security_results.json` (updated)
- `docs/peep/manifests/peep05d_acceptance_results.json` (24/24 PASS)
- `scripts/setup_live_demo.py`, `scripts/create_demo_data.py`,
  `scripts/setup_kilo_org.py` (demo environment setup)
- `scripts/test_kilo_direct.py` (live Kilo API verification — blocked)
- `tests/test_peep05d_controlled_provider_isolation.py` (regression tests)
- `docs/peep/PEEP_BLOCKER_REGISTER.md`, `PEEP_DECISION_LOG.md`,
  `PEEP_PROGRESS_REGISTER.md` (updated)

## Compliance

| Requirement | Result |
|-------------|--------|
| Max 5 live inference attempts | 0 executed |
| Automatic retries | 0 |
| Fallback attempts | 0 |
| Input tokens per attempt | N/A (no requests) |
| Total generated tokens per attempt | N/A |
| Provider expenditure | $0.00 |
| Shared Neon access | No |
| Deployment | No |
| Production scoring change | No |
| PEEP-05E started | No |
| PEEP-04/05B/05C reopened | No |

## Limitations

1. **Live AI inference BLOCKED**: Kilo API key returns 401 INVALID_TOKEN.
   Cannot execute the 5 live investigation questions (L01-L05). Cannot
   demonstrate controlled browser acceptance with live responses.
   Cannot verify live response quality or usage accounting.

2. **Real-browser acceptance not executed**: Requires running backend and
   frontend servers with Playwright against localhost. Playwright and
   Chromium binaries installed but end-to-end browser workflow not exercised.

3. **Exact-SHA hosted CI not verified**: Must be confirmed on GitHub Actions
   against `de939f10`.

## Next Steps (PEEP-05E)

PEEP-05E will begin following owner review. The owner must:
1. Provide a valid Kilo API key that authenticates successfully
2. Confirm free-tier eligibility and zero-cost execution
3. Authorize live inference requests (max 5)
4. Confirm exact-SHA hosted CI verification on GitHub Actions
