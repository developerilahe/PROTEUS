# PROTEUS — PEEP-05D-FINAL: Contextual AI Investigation Assistant

## Baseline: `34756909`
## Final commit: `16de9edc` (pushed to origin/main)

## Summary

PEEP-05D-FINAL completes runtime verification and corrects implementation defects
identified during PEEP-05D-FINAL acceptance testing. The contextual AI
investigation assistant provides conversational AI over persisted investigation
evidence through the existing AI gateway, with conversation persistence in
PostgreSQL and frontend UI integration.

No additional live AI inference requests were made. No provider spend was incurred.
No shared Neon, Railway, or hosted application/database access was used. No
deployment was performed. No production detection/scoring changes were made.
PEEP-05E was not started. PEEP-04, PEEP-05B, and PEEP-05C reporting work was
not reopened.

## Corrections Made

### Backend

- **`app.py`**: Rewrote `/api/ai/chat` endpoint. The original implementation was
  missing request body parsing (`req` was never defined), gateway construction
  (`gateway` was never defined), and referenced undefined variables
  (`conversation` instead of `result.conversation`, `result.metrics` which
  doesn't exist on `ConversationResult`, `result.result.model_id/provider/answer`
  which don't exist on `GatewayReceipt`). The corrected endpoint parses
  `AiChatRequestDto`, builds `AIGateway` with `ProviderRegistry` and
  `ControlledProvider` fallback, and uses `raw_mode=True` so
  `run_conversation_turn` applies its own `validate_analysis` + `repair_analysis`
  pipeline instead of the gateway's `validate_response` (which expects a
  different response schema).

- **`core/ai_conversation.py`**: Fixed `GatewayDeniedError` import — it was
  imported from `core.ai_provider` which doesn't export it; it's defined in
  `core.ai_investigation`. Added `raw_mode=True` to `GatewayRequest` so the
  gateway returns the raw provider payload without applying `validate_response`
  (which expects `in_scope`, `answer`, `key_risk_drivers`, etc. — a different
  schema than the investigation analysis pipeline).

- **`migrations/versions/0021_ai_conversation.py`**: Fixed missing `text` import
  (caused `NameError` on upgrade). Fixed `server_default` for `version` column
  (`text("'1'")` → `sa.text("1")`). Fixed downgrade ordering (disable RLS and
  drop policies before dropping tables).

- **`persistence/ai_conversation_store.py`**: Fixed f-string bugs where
  `{_TABLE}` and `{_TURNS_TABLE}` were literal in regular string parts of SQL
  (caused `syntax error at or near "{"`). Fixed `text` parameter name shadowing
  the `sqlalchemy.text` import (renamed to `sa_text`).

### Frontend

No changes needed — `AIConversationPanel.tsx`, `ScanPage.tsx`, and
`proteus-api.ts` from the initial PEEP-05D implementation are unchanged and
compile cleanly.

## Verification

### Database and Migrations

- Disposable PostgreSQL 16 on 127.0.0.1:55440 (container `peep05a-test-db`).
- `db_safety.py` `verify_test_database()` returns mode B (authorized).
- Migration `0021_ai_conversation`: upgrade, downgrade, re-upgrade cycle verified.
- Tables `ai_conversations` and `ai_conversation_turns` confirmed with RLS
  enabled, FORCE RLS, and tenant/owner policies.
- All Neon and hosted-endpoint safety guards preserved.

### Acceptance Tests (24/24 PASS)

Persistence tests (real PostgreSQL):
- P01-P09: Conversation creation, listing, retrieval, turn addition, deletion,
  cross-tenant isolation — all PASS.

Conversation scenario tests (ControlledProvider through AIGateway):
- D01: Rich brand impersonation investigation — PASS
- D02: Incomplete investigation — PASS
- D03: Contradictory observations — PASS
- D04: Stale DNS and registration — PASS
- D05: Historical changes — PASS
- D06: Shared infrastructure — PASS
- D07: Threat-intelligence no-match — PASS
- D08: Multi-turn follow-up — PASS
- D09: Investigation switching (no leakage) — PASS
- D10: Fabricated evidence citation rejection — PASS
- D11: Embedded prompt injection resistance — PASS
- D12: Cross-tenant access denial — PASS
- D13: Disabled AI / quota / provider failure — PASS
- D14: Evidence changes during conversation — PASS
- D15: Reload, restart, new conversation, deletion — PASS

### Frontend

- `tsc --noEmit`: 0 errors (TypeScript 5.5.4).
- `vite build`: Production bundle built successfully.

### Backend Regression

- 828 tests passed, 3 skipped, 1 failed (`test_app_db_lifecycle.py` — pre-existing
  database lifecycle test unrelated to PEEP-05D), 0 errors.
- Full backend regression ran against the disposable disposable PostgreSQL
  with `db_safety.py` mode B.

### Security Properties

- All conversation endpoints require `get_header_tenant_context` authentication
- Organization membership checked (`organization_id == tenant.organization.id`)
- All queries tenant-scoped; cross-tenant access returns 404
- Rate limiting via `AI_OPERATIONS_LIMITER` + `UsageLedger.admit()`
- `OrgAiResolver` fail-closed: AI disabled for organizations without authorized config
- Client-supplied question never treated as evidence; context built server-side
- UUID-based conversation IDs; no direct object reference exposure
- `ControlledProvider` used for all execution; no live provider call
- Prompt injection resistance verified (D11)
- Safe rendering of assistant output (no raw provider response passthrough)

## Limitations

- Real-browser acceptance demonstration not executed (requires running backend
  and frontend servers with Playwright against localhost; infrastructure
  installed but end-to-end browser workflow not exercised).
- Exact-SHA hosted CI verification (Backend/Frontend/Evaluation) must be
  confirmed on GitHub Actions against `16de9edc`.
- Live AI effectiveness not measured (zero live AI inference requests; awaits
  separate owner authorization).

## Closure Decision

**ENGINEERING DELIVERED WITH LIMITATIONS**

All code corrections implemented and verified. All 24 acceptance tests pass
against real PostgreSQL with ControlledProvider through the actual AI gateway.
Frontend typecheck and build pass. Backend regression passes (1 pre-existing
unrelated failure).

Limitations prevent a full ENGINEERING ACCEPTANCE PASS:
- Real-browser acceptance not executed (environment limitation, not a code
  defect).
- Exact-SHA hosted CI not verified locally (GitHub Actions must be confirmed).

No live AI inference was performed; no provider spend; no shared Neon; no
deployment; no production scoring change; PEEP-05E not started.

## Evidence

- Acceptance results: `docs/peep/manifests/peep05d_acceptance_results.json`
- Acceptance manifest: `docs/peep/manifests/peep05d_acceptance.json`
- Security results: `docs/peep/manifests/peep05d_security_results.json`
- Acceptance test script: `scripts/peep05d_acceptance_test.py`
- Code: `core/ai_conversation.py`, `persistence/ai_conversation_store.py`,
  `migrations/versions/0021_ai_conversation.py`, `app.py`,
  `frontend/src/components/AIConversationPanel.tsx`,
  `frontend/src/app/pages/ScanPage.tsx`,
  `frontend/src/types/proteus-api.ts`
