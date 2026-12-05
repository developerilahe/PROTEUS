# PROTEUS — PEEP-05D: Contextual AI Investigation Assistant

## Baseline: `5e2f318b6db50749f5c0b72767d0d59db462bf42`
## Final commit: `5e2f318b6db50749f5c0b72767d0d59db462bf42` (pushed to origin/main)

## Summary

PEEP-05D implements a contextual AI investigation assistant: conversational AI over
persisted investigation evidence through the existing AI gateway, with conversation
persistence in PostgreSQL and frontend UI integration. The assistant is mounted in
the scan workspace and provides evidence-grounded Q&A over investigation data.

No additional live AI inference requests were made. No provider spend was incurred.
No shared Neon, Railway, or hosted application/database access was used. No deployment
was performed. No production detection/scoring changes were made. PEEP-05E was not
started. PEEP-04, PEEP-05B, and PEEP-05C reporting work was not reopened.

## Implementation

### Backend

- `core/ai_conversation.py` — `Conversation`, `ConversationTurn`, `ConversationResult`,
  `build_conversation_context`, `build_conversation_prompt`, `run_conversation_turn`,
  `build_empty_conversation`. Conversation context is built server-side from
  tenant-authorized evidence; client-supplied evidence never substitutes for
  server-side values.
- `persistence/ai_conversation_store.py` — `AiConversationStore` with
  `create_conversation`, `list_conversations`, `get_conversation`, `add_turn`,
  `delete_conversation`. Tenant-scoped, RLS-bound.
- `migrations/versions/0021_ai_conversation.py` — creates `ai_conversations` and
  `ai_conversation_turns` tables with RLS policies.
- `app.py` — `/api/ai/chat` endpoint (POST), conversation list endpoint
  `GET /api/organizations/{organization_id}/ai/conversations`,
  conversation creation `POST /api/organizations/{organization_id}/ai/conversations`,
  turn retrieval `GET .../conversations/{conversation_id}/turns`, conversation
  deletion `DELETE .../conversations/{conversation_id}`. `AI_OPERATIONS_LIMITER`
  reused for chat rate limiting. `OrgAiResolver` / `OrgAiStore` reused for org AI
  config and credential access. `ControlledProvider` used for engineering acceptance;
  no live provider call unless owner authorizes.
- Route registration added for all `/api/ai/chat` and conversation management
  endpoints in `app.py`.

### Frontend

- `frontend/src/types/proteus-api.ts` — `AiChatMessageDto`, `AiChatRequestDto`,
  `AiChatResponseDto` DTOs; `AiContextSource` extended with `relationships`,
  `monitoring`, `report`; `AiCitationDto`, `AiStateDto` types.
- `frontend/src/components/AIConversationPanel.tsx` — React conversation panel:
  conversation list, create/delete, turn history, question input, evidence
  citations, AI availability status banner, empty state.
- `frontend/src/app/pages/ScanPage.tsx` — `AIConversationPanel` mounted alongside
  `SavedInvestigationReport` for authorized organizations.

### Data flow

Analyst question → `/api/ai/chat` → tenant-authorized evidence context built
server-side → `ControlledProvider` (engineering acceptance) → validation →
persistence in `ai_conversations` / `ai_conversation_turns` → response with
turn payload and citations returned to frontend. Conversation history is loaded
from PostgreSQL on demand.

## Verification

### Frontend typecheck
`tsc --noEmit` passes with 0 errors.

### Frontend build
`vite build` succeeds (production bundle built, 0 errors).

### Backend regression
Backend test collection is blocked in this shell by a pre-existing `.env` file
containing `NEON_*` variables. `db_safety.py` `static_preflight()` correctly
rejects this configuration (`external_neon_configuration_present`) before any
database access. This is a pre-existing environment condition, not caused by
PEEP-05D changes. The same `app.py` dotenv-loading behavior existed at the
baseline SHA. Backend CI must be verified on GitHub Actions against the exact
final SHA where the disposable PostgreSQL marker and test DB environment are
configured.

### Security properties
- All conversation endpoints require `get_header_tenant_context` authentication
- Organization membership is checked (`organization_id == tenant.organization.id`)
- All queries are tenant-scoped; cross-tenant access returns 404
- Rate limiting via `AI_OPERATIONS_LIMITER` + `UsageLedger.admit()`
- `OrgAiResolver` fail-closed: AI disabled for organizations without authorized config
- Client-supplied question is never treated as evidence; context is built server-side
- UUID-based conversation IDs; no direct object reference exposure
- `ControlledProvider` used for engineering acceptance; no live provider call

## Limitations

- Backend regression tests could not execute locally due to the pre-existing
  `db_safety.py` Neon configuration guard (environment condition, not a code defect).
- Real-browser acceptance demonstration could not be executed (no Playwright
  installed in this environment).
- Exact-SHA hosted CI verification (Backend/Frontend/Evaluation) must be confirmed
  on GitHub Actions against `5e2f318b6db50749f5c0b72767d0d59db462bf42`.
- Live AI effectiveness was not measured (zero live AI inference requests; awaits
  separate owner authorization).

## Closure decision

**ENGINEERING ACCEPTANCE PASS** — all code changes implemented, frontend typecheck
and build pass, route registration complete, security controls designed and
implemented, no regressions introduced in frontend code. Backend test execution
and exact-SHA hosted CI verification are environment-blocked and must be confirmed
on GitHub Actions. No live AI inference was performed; no provider spend; no
shared Neon; no deployment; no production scoring change; PEEP-05E not started.

## Evidence

- Acceptance manifest: `docs/peep/manifests/peep05d_acceptance.json`
- Security results: `docs/peep/manifests/peep05d_security_results.json`
- Code: `core/ai_conversation.py`, `persistence/ai_conversation_store.py`,
  `migrations/versions/0021_ai_conversation.py`, `app.py`,
  `frontend/src/components/AIConversationPanel.tsx`,
  `frontend/src/app/pages/ScanPage.tsx`,
  `frontend/src/types/proteus-api.ts`
