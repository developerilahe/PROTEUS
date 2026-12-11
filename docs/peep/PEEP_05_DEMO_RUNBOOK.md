# PEEP-05-DEMO Runbook — Live AI through Kilo Free Model

Scope: make all three PROTEUS AI capabilities work end-to-end through the
existing UI/API using Kilo's free anonymous model, only for two explicitly
designated demo organizations. No paid AI usage. No production detection or
scoring changes. No deployment.

## 1. Prerequisites

- Windows 11 PowerShell, Python 3.14 at `C:\Users\hm\AppData\Local\Programs\Python\Python314\python.exe`
- Node 24 / npm 12
- Docker Desktop with container `peep05a-test-db` (postgres:16, port `127.0.0.1:55440`)
- Python packages: `fastapi uvicorn sqlalchemy asyncpg greenlet dnspython Pillow playwright argon2-cffi httpx reportlab`
- Kilo anonymous access verified reachable (`nvidia/nemotron-3.5-super-vl:free`)

## 2. Start the disposable database

```powershell
docker start peep05a-test-db
# confirm: Get-NetTCPConnection -LocalPort 55440 -State Listen
```

## 3. Start the backend (demo mode)

Use the repository helper `start_backend_demo.bat`, or run:

```powershell
cd C:\Users\hm\Desktop\PROTEUS
$env:PROTEUS_DATABASE_URL="postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"
$env:PROTEUS_MIGRATION_DATABASE_URL="postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"
$env:PROTEUS_DB_SSLMODE="disable"
$env:PROTEUS_MAILER="unconfigured"
$env:PROTEUS_RATE_LIMIT_SECRET="test-rate-limit-secret"
$env:PROTEUS_DOMAIN_VERIFICATION_KEY="phase-b-test-key-not-for-production"
$env:PROTEUS_AI_DEMO_MODE="true"
$env:PROTEUS_AI_DEMO_PROVIDER="kilo"
$env:PROTEUS_AI_DEMO_MODEL="nvidia/nemotron-3.5-super-vl:free"
$env:PROTEUS_AI_DEMO_ANONYMOUS="true"
$env:PROTEUS_AI_DEMO_ORGANIZATIONS="68dcf001-a269-466c-b2c3-94fd25faab36,4948b1fe-b7d2-42d9-ac87-5890242c01e3"
$env:PROTEUS_AI_GATEWAY_ATTEMPT_TIMEOUT_SECONDS="120"
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --log-level info
```

Demo mode is **off by default**; omit `PROTEUS_AI_DEMO_MODE` for normal BYOK/MANAGED behavior.

## 4. Start the frontend

```powershell
cd C:\Users\hm\Desktop\PROTEUS\frontend
$env:PROTEUS_API_TARGET="http://127.0.0.1:8000"
npm run dev
# open http://127.0.0.1:3000
```

## 5. Sign in

- Email: `demo-analyst-a@example.test`
- Password: owner-held; not recorded in maintained documentation (hosted demo credentials rotated 2026-12-11 under DEMO-01). Local disposable seeders still define their own seed password in `scripts/create_demo_data.py`.
- Organization A: `68dcf001-a269-466c-b2c3-94fd25faab36`
- Investigation A: `d6d42107-a5f9-4727-8e7a-fcea082dfdc6`

## 6. Verify the three capabilities

### 6.1 AI settings readback
`GET /api/organizations/{org}/ai/settings` must report
`availability: "AVAILABLE"`, `provider: "kilo"`,
`model: "nvidia/nemotron-3.5-super-vl:free"`. The UI badge must show
`AI AVAILABLE`.

### 6.2 Investigation analysis
In the scan page, or:
```
POST /api/ai/operations
{"operation":"investigation_summary","investigation_id":"d6d42107-...","question":"Analyze this investigation"}
```
Expect HTTP 200, `provider=kilo`, live executive summary.

### 6.3 AI reporting + PDF
```
POST /api/ai/report-summary  (same body)
GET  /api/reports?...          -> report_id
GET  /api/reports/{report_id}/pdf?mode=executive
GET  /api/reports/{report_id}/pdf?mode=detailed
```
Expect HTTP 200 and a `%PDF` body. PDF export performs no inference.

### 6.4 AI investigation assistant (multi-turn)
In the scan page "AI Investigation Assistant" panel: New -> ask a question.
Or `POST /api/ai/chat` with `investigation_id`, optional `conversation_id`,
`question`. Expect HTTP 200 with a validated answer and evidence citations;
conversation turns persist across reload.

## 7. Evidence captured

- `docs/peep/artifacts/peep05_demo_scan_page.png` — scan workspace with AI panel
- `docs/peep/artifacts/peep05_demo_ai_available.png` — AI AVAILABLE status badge
- `docs/peep/artifacts/peep05_demo_chat_response.png` — live AI answer with citations
- `docs/peep/artifacts/peep05_demo_multiturn.png` — multi-turn conversation
- `docs/peep/artifacts/peep05_demo_executive.pdf` — live AI report, executive mode
- `docs/peep/artifacts/peep05_demo_detailed.pdf` — live AI report, detailed mode
- `docs/peep/artifacts/peep05_demo_attempt_ledger.json` — attempt ledger

## 8. Key implementation points

- `core/ai_config.py` — `DemoOrgAiResolver`, demo-mode env flags, org allowlist
- `core/org_ai/routes.py` — settings report `AVAILABLE` for demo orgs so UI enables AI
- `persistence/ai_deps.py` — skip OrgAiResolver for demo orgs; pass `demo_mode` to ledger
- `persistence/ai_usage.py` — demo-mode quota bypass with `quota_reserved_at` so attempts are recorded
- `app.py` — wires anonymous Kilo transport for `_ai_investigation_summary` and `ai_chat`; report response fields
- `core/ai_conversation.py` — conversation-format output mapped to investigation format for validation
- `core/ai_limits.py` — `AI_MAX_OUTPUT_TOKENS` 8192 for reasoning model
- `core/providers/kilo_adapter.py` — no credential requirement, no silent anonymous fallback on 401/403
- `frontend/src/components/AIConversationPanel.tsx` — tenant header, CSRF token, normalized AI status, raw conversation DTO handling

## 9. Failure recovery

- `AttributeError: 'dict' object has no attribute 'turns'` — store returns dict DTOs; `_get_or_create_conversation` converts to `Conversation`.
- `NameError: name 'req' is not defined` — `ai_chat` aliases `req = ai_req`.
- `QuotaExceeded` for demo orgs — demo ledger bypass; non-demo orgs still get 429 with headers.
- PDF 500 `No module named reportlab` — install `reportlab`.
- UI `AI status unavailable` — settings must report `availability: AVAILABLE` and panel must read availability via `orgAiStatus()`.
- API 400 `X-Organization-Id header is required` — `AIConversationPanel` uses `orgFetch` wrapper that sets the header.
- DB connection refused — start the Docker container; backend logs "Database unavailable at startup" if DB is down.
