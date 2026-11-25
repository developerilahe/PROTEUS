# PROTEUS — Enterprise Brand Abuse & Lookalike Domain Intelligence Engine

PROTEUS identifies, scores, enriches, clusters, and investigates lookalike and brand-abuse domains using a **FastAPI + shared Neon PostgreSQL** backend and a **React 19 + Vite + TypeScript + Three.js** frontend.

By default, scans run in **offline fixture mode** (`online_enrich: false`, `inspect_websites: false`) for deterministic testing and demonstrations without external network requests. Enabling **Live Enrich** collects public DNS, RDAP registration, certificate transparency, IP/ASN infrastructure, and optional threat-intelligence reputation data. Enabling **Website Inspection** launches headless Playwright Chromium to capture page evidence and screenshots.

---

## Prerequisites & Verified Versions

| Component | Required / Verified Version | Purpose |
| --- | --- | --- |
| **Python** | `3.11+` | FastAPI backend, Alembic migrations, enrichment/inspection engine |
| **Node.js & npm** | `22.x+` / `npm 10+` | Frontend toolchain, Vite dev server, `node --test` suites |
| **Neon PostgreSQL** | Shared development branch (TLS `verify-full`) | Multi-tenant persistence, sessions, audit trails, row-level security |
| **Playwright Chromium** | `playwright>=1.50` (`playwright install chromium`) | Headless browser inspection & screenshots when `inspect_websites` is enabled |

Optional server-side API keys (never exposed to the browser):
- `VIRUSTOTAL_API_KEY` or `URLHAUS_AUTH_KEY` — third-party reputation lookups during live enrichment (VirusTotal takes priority when both are set).
- `GEMINI_API_KEY` (with optional `PROTEUS_AI_MODEL` / `PROTEUS_AI_FALLBACK_MODEL`) — AI analyst investigation panels.

---

## Quick Start (Local Development)

### 1. Configure Shared Neon Development Access

```bash
cp .env.example .env
# Ask the owner for the development URL and set in .env:
#   DATABASE_URL=<shared Neon application URL>
#   PROTEUS_DB_SSLMODE=verify-full
#   PROTEUS_MAILER=unconfigured
```

No Docker, local PostgreSQL or database initialization is needed. Full teammate instructions: [`docs/SHARED_NEON_DEVELOPMENT.md`](docs/SHARED_NEON_DEVELOPMENT.md).

### 2. Set Up Backend Environment & Verify Neon

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium        # Required for live website inspection; Linux: add --with-deps

python scripts/check_neon.py             # read-only: TLS, role, Alembic revision
```

Do not run `alembic upgrade` against the shared development database; the revision is already current and schema changes require owner approval. The existing shared environment uses the legacy `PROTEUS_DATABASE_URL`; it is fully supported. New setups may use canonical `DATABASE_URL`. If both are set, values must match — conflicting canonical and legacy values are rejected. See `.env.example` for the required Neon variables and GitHub Actions secret names.

### 3. Invite First User & Start FastAPI (`:8000`)

Registration is invitation-based:

```bash
python scripts/invite_user.py --email analyst@example.com
# Copy the printed registration URL (e.g. http://127.0.0.1:3000/register#invite=...)

uvicorn app:app --reload --port 8000
```

### 4. Install Frontend Dependencies & Start Vite (`:3000`)

In a second terminal:

```bash
npm --prefix frontend install      # Or `bun install` if using the Bun workspace lockfile
npm run dev                        # Starts Vite on http://127.0.0.1:3000
```

Vite proxies all `/api/*` requests directly to FastAPI on `http://127.0.0.1:8000` (override with `PROTEUS_API_TARGET=http://127.0.0.1:<port>` on the server side if needed).

Open `http://127.0.0.1:3000/register#invite=<TOKEN>` to finish account setup, then open the Workbench to run scans.

---

## Testing & Verification

### Frontend Checks (Offline by Default)

```bash
npm --prefix frontend run lint     # TypeScript check (tsc --noEmit)
npm --prefix frontend test         # Contract, Vite proxy config, org/persistence, API reliability, and 3D scene tests
npm --prefix frontend run build    # Production Vite bundle -> frontend/dist/
```

For live end-to-end Vite -> FastAPI proxy verification (requires both `:3000` and `:8000` running, plus the shared Neon database):

```bash
PROTEUS_TEST_EMAIL="analyst@example.com" \
PROTEUS_TEST_PASSWORD="your-password" \
npm --prefix frontend run test:integration
```

### Backend Tests

```bash
pytest
```

Database integration tests only run when explicitly configured with an isolated `PROTEUS_TEST_*` environment. Never point them at the shared Neon development database; the test guard fails closed. See `docs/SHARED_NEON_DEVELOPMENT.md`.

---

## Live Enrichment Notes

Enable **Live Enrich** in the Workbench or send `"online_enrich": true` to `POST /api/scan`. Lookups can report `found`, `no_records`, `lookup_failed`, `source_unavailable`, or `not_collected`. Scans attempt live lookups for up to eight eligible candidates, ordered by initial technique weight, and up to four addresses per candidate. DNS and certificate searches query the exact hostname; domain RDAP queries the registrable domain.

---

## Additional Documentation

- **Shared Neon Development Guide**: [`docs/SHARED_NEON_DEVELOPMENT.md`](docs/SHARED_NEON_DEVELOPMENT.md)
- **Repeatable Demo & Pre-Event Checklist**: [`docs/DEMO_AND_TESTING_RUNBOOK.md`](docs/DEMO_AND_TESTING_RUNBOOK.md)
- **Frontend Architecture & Proxy Details**: [`frontend/README.md`](frontend/README.md)
- **Legacy Local PostgreSQL Role Model (diagnostics only)**: [`deploy/dev/README.md`](deploy/dev/README.md)
