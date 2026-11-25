# PROTEUS — Enterprise Brand Abuse & Lookalike Domain Intelligence Engine

PROTEUS identifies, scores, enriches, clusters, and investigates lookalike and brand-abuse domains using a **FastAPI + PostgreSQL 16** backend and a **React 19 + Vite + TypeScript + Three.js** frontend.

By default, scans run in **offline fixture mode** (`online_enrich: false`, `inspect_websites: false`) for deterministic testing and demonstrations without external network requests. Enabling **Live Enrich** collects public DNS, RDAP registration, certificate transparency, IP/ASN infrastructure, and optional threat-intelligence reputation data. Enabling **Website Inspection** launches headless Playwright Chromium to capture page evidence and screenshots.

---

## Prerequisites & Verified Versions

| Component | Required / Verified Version | Purpose |
| --- | --- | --- |
| **Python** | `3.11+` | FastAPI backend, Alembic migrations, enrichment/inspection engine |
| **Node.js & npm** | `22.x+` / `npm 10+` | Frontend toolchain, Vite dev server, `node --test` suites |
| **PostgreSQL** | `16` (Docker Compose provided) | Multi-tenant persistence, sessions, audit trails, row-level security |
| **Playwright Chromium** | `playwright>=1.50` (`playwright install chromium`) | Headless browser inspection & screenshots when `inspect_websites` is enabled |

Optional server-side API keys (never exposed to the browser):
- `VIRUSTOTAL_API_KEY` or `URLHAUS_AUTH_KEY` — third-party reputation lookups during live enrichment (VirusTotal takes priority when both are set).
- `GEMINI_API_KEY` (with optional `PROTEUS_AI_MODEL` / `PROTEUS_AI_FALLBACK_MODEL`) — AI analyst investigation panels.

---

## Quick Start (Local Development)

### 1. Start PostgreSQL & Apply Migrations

```bash
cp .env.example .env
# Populate database passwords and URLs in .env:
#   PROTEUS_DB_SUPERUSER_PASSWORD, PROTEUS_DB_OWNER_PASSWORD, PROTEUS_DB_APP_PASSWORD
#   PROTEUS_DATABASE_URL=postgresql+asyncpg://proteus_app:<app_pw>@127.0.0.1:55432/proteus
#   PROTEUS_MIGRATION_DATABASE_URL=postgresql+asyncpg://proteus_owner:<owner_pw>@127.0.0.1:55432/proteus

docker compose -f docker-compose.dev.yml up -d
```

See `deploy/dev/README.md` for role separation details (`proteus_app` vs. `proteus_owner`).

### 2. Set Up Backend Environment & Run Migrations

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium        # Required for live website inspection; Linux: add --with-deps

# Export DATABASE_URL (runtime role) and MIGRATION_DATABASE_URL (migration role)
# from your Neon project. Neon hosts require TLS; no local PostgreSQL is needed.
python -m alembic upgrade head
```

Legacy `PROTEUS_DATABASE_URL` / `PROTEUS_MIGRATION_DATABASE_URL` names are still accepted, but a conflicting canonical and legacy value is rejected. See `.env.example` for the required Neon variables and GitHub Actions secret names.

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

For live end-to-end Vite -> FastAPI proxy verification (requires both `:3000` and `:8000` running, plus PostgreSQL):

```bash
PROTEUS_TEST_EMAIL="analyst@example.com" \
PROTEUS_TEST_PASSWORD="your-password" \
npm --prefix frontend run test:integration
```

### Backend Tests

```bash
pytest
```

---

## Live Enrichment Notes

Enable **Live Enrich** in the Workbench or send `"online_enrich": true` to `POST /api/scan`. Lookups can report `found`, `no_records`, `lookup_failed`, `source_unavailable`, or `not_collected`. Scans attempt live lookups for up to eight eligible candidates, ordered by initial technique weight, and up to four addresses per candidate. DNS and certificate searches query the exact hostname; domain RDAP queries the registrable domain.

---

## Additional Documentation

- **Repeatable Demo & Pre-Event Checklist**: [`docs/DEMO_AND_TESTING_RUNBOOK.md`](docs/DEMO_AND_TESTING_RUNBOOK.md)
- **Frontend Architecture & Proxy Details**: [`frontend/README.md`](frontend/README.md)
- **Local PostgreSQL Role Model**: [`deploy/dev/README.md`](deploy/dev/README.md)
