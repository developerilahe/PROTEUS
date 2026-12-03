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

## Database Setup (Shared Neon)

PROTEUS uses one shared Neon PostgreSQL **development** branch. No Docker Desktop, local PostgreSQL installation, database initialization scripts, or `alembic upgrade` is needed. The schema is already at the current revision (`0009_cp54_idempotency`).

1. **Obtain the connection URL.** Ask the project owner, through a secure channel, for the **restricted application** connection URL (`proteus_app` role). Never request migration-owner, admin, or `NEON_API_KEY` credentials for normal development.

2. **Configure `.env`:**

   ```bash
   cp .env.example .env
   ```

   Edit only these values:

   ```dotenv
   DATABASE_URL=<application connection URL from the owner>
   PROTEUS_DB_SSLMODE=verify-full
   PROTEUS_MAILER=unconfigured
   PROTEUS_RATE_LIMIT_SECRET=<shared development value from the owner>
   ```

   The existing shared environment uses the legacy name `PROTEUS_DATABASE_URL`; it is fully supported. If you use it, do **not** also set `DATABASE_URL` to a different value — conflicting canonical and legacy values fail closed. Never commit `.env`.

   Windows PowerShell alternative without `.env`:

   ```powershell
   $env:DATABASE_URL = '<application connection URL from the owner>'
   $env:PROTEUS_DB_SSLMODE = 'verify-full'
   ```

3. **Verify connectivity (read-only):**

   ```bash
   python scripts/check_neon.py
   ```

   Expected: a Neon endpoint, `tls=verify-full`, `role=proteus_app`, `superuser=False`, `bypassrls=False`, `alembic_revision=0009_cp54_idempotency`. The script never writes to the database.

4. **Start the backend:**

   ```bash
   uvicorn app:app --reload --port 8000
   curl -i http://127.0.0.1:8000/api/auth/me   # 401 JSON when signed out
   ```

5. **Shared-database safety rules:**

   - Do **not** run `alembic upgrade head`, downgrade, reset, truncate, re-seed, or delete data on the shared development branch. Schema changes require owner approval.
   - Do **not** point `PROTEUS_TEST_*` variables at the shared database; the test guard fails closed.
   - Do **not** use a privileged role for normal runtime requests. The app role is non-owner, non-superuser, and `NOBYPASSRLS`.
   - Normal authenticated API writes (scans, organizations, AI usage) are expected and tenant-scoped by PostgreSQL RLS.
   - Multiple developers/backend processes may connect concurrently; tenant context is transaction-scoped and cannot leak between requests.

If `DATABASE_URL` is missing or invalid, startup reports a clear configuration error; there is no localhost or SQLite fallback. Full onboarding details: [`docs/SHARED_NEON_DEVELOPMENT.md`](docs/SHARED_NEON_DEVELOPMENT.md).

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
---

## Platform Walkthrough & Positioning

PROTEUS turns passive domain monitoring into **actionable brand-abuse intelligence** — mapping lookalike infrastructure, correlating DNS, TLS, and RDAP signals, and giving security teams audit-ready proof before phishing campaigns reach targets.

### Why Teams Use PROTEUS
* **Early Lookalike Detection:** Surfaces typosquatting, homoglyph, combosquatting, subdomain, and lure candidates around a protected specimen domain (example.com reference specimen shown below).
* **Infrastructure & Topology Context:** Connects lookalike domains, hosting IPs, ASNs, and mail/TLS records so analysts can spot shared infrastructure across campaigns.
* **Weighted Risk & Provenance:** Separates observed telemetry from lexical signals, ranking candidates by risk score and severity tier (CRITICAL, HIGH, WATCH, LOW).
* **Demo-Ready & Live-Capable:** Runs deterministically out of the box in offline fixture mode, with opt-in live enrichment and headless Playwright Chromium evidence capture.

### Visual Walkthrough

#### 1. Hero & Brand Impersonation Entry
![PROTEUS Hero](docs/screenshots/Screenshot%202026-12-03%20105347.png)

#### 2. Global Threat Map & Regional Footprint
![Global Threat Map](docs/screenshots/Screenshot%202026-12-03%20105412.png)

#### 3. Infrastructure & Lookalike Topology Graph
![Infrastructure Topology](docs/screenshots/Screenshot%202026-12-03%20105445.png)

#### 4. Overview Analytics & Evaluated Lookalike Ledger
![Overview & Evaluated Lookalike Ledger](docs/screenshots/Screenshot%202026-12-03%20105501.png)

#### 5. Infrastructure, ASN & Protocol Coverage
![Infrastructure & Geo](docs/screenshots/Screenshot%202026-12-03%20105525.png)

#### 6. Proof, Signal Weights & Verified Protocol Evidence
![Proof & Signals](docs/screenshots/Screenshot%202026-12-03%20105542.png)
