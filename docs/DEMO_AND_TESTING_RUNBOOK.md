# PROTEUS Demonstration & Testing Runbook

This runbook provides a repeatable procedure for setting up, testing, and demonstrating PROTEUS end-to-end across PostgreSQL, FastAPI, and the React/Vite frontend.

---

## 1. Prerequisites & Dependency Matrix

| Dependency | Version / Package | Notes |
| --- | --- | --- |
| **Python** | `3.11+` | Virtual environment (`.venv`) with `requirements.txt` installed |
| **Node.js** | `22.x+` | Includes `node --test` runner; verified with `npm 10+` / `bun 1.4+` |
| **Neon PostgreSQL** | Project connection strings (TLS required) | All supported dev/test/CI environments use Neon; `docker-compose.dev.yml` is legacy diagnostics only |
| **Playwright Chromium** | `playwright>=1.50` | Required only when **Website Inspection** (`inspect_websites: true`) is enabled |
| **Optional Intel Keys** | `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`, `GEMINI_API_KEY` | Needed only for live reputation lookups or AI analyst summaries |

### Playwright Chromium Installation

```bash
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
# On headless Linux servers/containers, also install system browser libraries:
playwright install-deps chromium
```

If Playwright Chromium is unavailable or fails to launch, **fixture scans (`inspect_websites: false`)** continue to work normally without browser inspection.

---

## 2. Repeatable Startup Sequence (Database -> Backend -> Frontend)

### Step A — Connect to Neon & Run Migrations (supported workflow)

No local PostgreSQL server or Docker database service is required.

1. Create a Neon development branch/endpoint and the restricted `proteus_*` roles per `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`. Never use a production or shared development endpoint for automated tests.
2. Configure the repository-root `.env` from `.env.example` using the canonical names:
   - `DATABASE_URL` — application role, preferably the Neon pooled endpoint.
   - `MIGRATION_DATABASE_URL` — migration owner, direct endpoint.
   - `PROTEUS_DB_SSLMODE=verify-full` (Neon hosts require TLS).
   Legacy `PROTEUS_DATABASE_URL` / `PROTEUS_MIGRATION_DATABASE_URL` remain supported, but conflicting values are rejected.
3. Verify connectivity and apply migrations to the intended Neon branch:

```bash
source .venv/bin/activate
python - <<'PY'
import asyncio, os
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
async def main():
    engine = create_async_engine(os.environ["DATABASE_URL"])
    try:
        async with engine.connect() as conn:
            print((await conn.execute(text("select version()"))).scalar_one())
    finally:
        await engine.dispose()
asyncio.run(main())
PY
python -m alembic upgrade head
```

Back up the target Neon branch before migrating; do not reapply a revision that is already current. `docker-compose.dev.yml` is retained only as a legacy local diagnostic aid and is not part of the supported workflow.

### Step B — Provision a Demo Account (First-Time Setup)

PROTEUS uses invitation-only registration and session cookies bound to `http://127.0.0.1:3000` (or `http://localhost:3000`).

```bash
python scripts/invite_user.py --email demo@example.com
```

Save the printed registration link (`http://127.0.0.1:3000/register#invite=<TOKEN>`). You will open it once the servers are running (or sign in at `/login` if the account already exists).

### Step C — Start FastAPI Backend (`:8000`)

In Terminal 1 (with `PROTEUS_DATABASE_URL` exported, plus any optional API keys):

```bash
source .venv/bin/activate
uvicorn app:app --reload --port 8000
```

Verify the API responds (unauthenticated requests to protected endpoints return JSON `401`, confirming FastAPI is listening):

```bash
curl -i http://127.0.0.1:8000/api/auth/me
```

### Step D — Start Frontend Vite Dev Server (`:3000`)

In Terminal 2:

```bash
npm --prefix frontend install   # first time only (or `bun install` from repo root)
npm run dev
```

Verify Vite serves HTML at `http://127.0.0.1:3000/` and proxies `/api/auth/me` to FastAPI (`401 application/json` when signed out, never HTML):

```bash
curl -i http://127.0.0.1:3000/api/auth/me
```

Sign in at `http://127.0.0.1:3000/login` (or complete the invite at `/register#invite=<TOKEN>`), and confirm your active organization appears in the header switcher.

---

## 3. Demonstration Modes: Fixture vs. Controlled Live-Data

| Attribute | Fixture-Based Scan Mode (Default) | Controlled Live-Data Scan Mode |
| --- | --- | --- |
| **API Flags** | `online_enrich: false`, `inspect_websites: false` | `online_enrich: true`, `inspect_websites: true` (optional) |
| **Network Traffic** | **Zero external requests** — loads deterministic `data/fixtures/dns_fixture.json` | Queries public DNS, RDAP, Certificate Transparency logs, IP/ASN data, and optional VT/URLHaus/Playwright |
| **Finding Statuses** | Emits `FIXTURE` / modeled baseline indicators (clearly badged as non-live) | Emits `LIVE INFRA`, `DRIFT DETECTED`, or `UNRESOLVED` with observed timestamps |
| **Recommended Use** | Offline reliability checks, conference demos without guaranteed Wi-Fi, regression baselines | Demonstrating real-time infrastructure enrichment, TLS freshness, and headless inspection on an **authorized domain** |

### Running a Fixture-Based Scan (Deterministic Demo)

1. Open `http://127.0.0.1:3000/workbench` (and ensure you are signed in with an active organization selected).
2. Enter target brand `acmecorp.com` (or `example.com`).
3. Leave **Live Enrich** **OFF** and **Inspect Websites** **OFF**.
4. Select **Pass 1** and click **Start Scan**.
5. Observe real status polling (`pending` -> `running` -> `complete`) and inspect results.
6. *(Optional Drift Demo)* Run **Pass 2 (Rescan)** on the same domain to demonstrate change comparison.

### Running a Controlled Live-Data Scan

> Only target domains you own or are explicitly authorized to assess. Live website inspection fetches remote HTML/assets via Playwright Chromium.

1. Confirm Playwright Chromium is installed (`playwright install chromium`) and internet access is available.
2. *(Optional)* Export `VIRUSTOTAL_API_KEY` or `URLHAUS_AUTH_KEY` in the FastAPI shell before launching `uvicorn`.
3. In the Workbench, enter an authorized target domain (e.g., `example.com`), toggle **Live Enrich** **ON**, and optionally toggle **Inspect Websites** **ON**.
4. Click **Start Scan** and allow up to 30–60 seconds for bounded candidate lookups (up to 8 prioritized candidates, up to 4 IPs per candidate).
5. Note the **Observed UTC** / **Stale** freshness badges on DNS & TLS facts vs. the `Fixture` label from fixture mode.

---

## 4. Opening Investigation Findings & Checking Exports

### Investigating Findings in the Workbench

1. **Filter & Triage**: Use the status/tier filters (`ALL`, `LIVE`, `DRIFT`, `HIGH`, `WATCH`, `FIXTURE`) and search box to narrow results.
2. **Domain Dossier Drawer**: Click any finding row to inspect:
   - Risk score vs. confidence score (with confidence factors and missing evidence reasons)
   - DNS/Mail posture (`A`, `AAAA`, `MX`, `NS`, `SPF`, `DMARC`) and DNS/TLS observation timestamps
   - Redirect chains, HTML form evidence, and viewport screenshots (when website inspection ran)
   - Infrastructure clusters (shared IPs, nameservers, cores, bridges, and caveats)
3. **Takedown Preview**: Inside an active finding's dossier, open the **Takedown** modal to inspect generated registrar/host abuse notice templates (non-live fixture findings deliberately block takedown applicability).
4. **URL Risk Calculator & AI Panel**: Test single-URL inspection (`/api/inspect-url`) or, if `GEMINI_API_KEY` is configured on FastAPI, request a domain explanation.

### Checking Exports

From a completed scan in the Workbench (or directly via authenticated browser/API request with `scan_id`), verify all four export outputs:

1. **CSV Triage Export** (`/api/export/csv?scan_id=<SCAN_ID>`)
   - Downloads `proteus_triage_<SCAN_ID>.csv` containing `domain`, `score`, `confidence_score`, `tier`, `status`, and infrastructure columns.
2. **JSON Scan Export** (`/api/export/json?scan_id=<SCAN_ID>`)
   - Downloads `proteus_triage_<SCAN_ID>.json` containing `findings` and `clusters` arrays.
3. **MISP IOC Export** (`/api/export/misp/<DOMAIN>?scan_id=<SCAN_ID>`)
   - Available inside the finding dossier; returns a MISP Event JSON payload (`proteus_misp_<domain>.json`).
4. **Takedown Report Draft** (`/api/takedown/<DOMAIN>?channel=Domain%20Registrar&scan_id=<SCAN_ID>`)
   - Returns `{ "report": ..., "misp": ... }` for active infrastructure, or a structured non-applicable message when no active hosting is observed.

---

## 5. Automated Test Suites

### Offline Frontend Tests (No Backend / No Paid APIs Required)

```bash
npm --prefix frontend run lint    # TypeScript validation
npm --prefix frontend test        # Contract, Vite proxy, org/persistence, API reliability, and 3D scene tests
npm --prefix frontend run build   # Verify clean production bundle
```

### Live Proxy Integration Probe (Fixture Mode)

Requires a Neon development database, FastAPI on `:8000`, Vite on `:3000`, and an existing demo user:

```bash
PROTEUS_TEST_EMAIL="demo@example.com" \
PROTEUS_TEST_PASSWORD="<your-password>" \
npm --prefix frontend run test:integration
```

### Backend Tests

```bash
source .venv/bin/activate
pytest
```

### GitHub Actions Neon test branch lifecycle

Neon-backed CI is prepared but **not active** until the isolated parent and GitHub secrets below are provisioned. Until then, the published backend workflow remains the previously validated disposable local PostgreSQL service; development runtime itself is Neon-backed and does not require Docker. When activated, each run will create a schema-only, expiring `ci-*` branch from a dedicated empty test parent, run Alembic and the full suite, then delete that exact branch in an `always()` cleanup step. Fork pull requests will be rejected before any Neon credential is used.

Owner setup (GitHub repository, never in this repository's files):

- Variables: `NEON_PROJECT_ID`, `NEON_TEST_PARENT_BRANCH`, `NEON_TEST_DATABASE`, `NEON_TEST_ROLE`, `NEON_TEST_ADMIN_ROLE`.
- Secrets: `NEON_CI_API_KEY` (branch management), `NEON_TEST_APP_PASSWORD`, `NEON_TEST_OWNER_PASSWORD`, `NEON_TEST_MAINT_PASSWORD`, `NEON_TEST_OPERATOR_PASSWORD`, `NEON_TEST_ADMIN_PASSWORD`.

The test parent must contain synthetic data only and must never be production, staging, development or the default branch. The suite fails closed unless `PROTEUS_REQUIRE_NEON_TEST_DB=1` and the branch identity, host and TLS checks pass. Back up any populated Neon target before schema changes; never copy production data into CI.

---

## 6. Pre-Event Verification Checklist

Run through this checklist 15–30 minutes before a live demonstration:

- [ ] **Versions verified**: Python `3.11+`, Node `22+`, shared Neon development database reachable (`python scripts/check_neon.py`).
- [ ] **Migrations current**: `python scripts/check_neon.py` reports `0009_cp54_idempotency`; do not run Alembic against shared development without owner approval.
- [ ] **Frontend static checks green**: `npm --prefix frontend run lint && npm --prefix frontend test && npm --prefix frontend run build` all pass with exit code `0`.
- [ ] **Backend listening on `:8000` & proxy on `:3000`**: `curl -i http://127.0.0.1:3000/api/auth/me` returns `401` JSON (not `502` or SPA HTML).
- [ ] **Demo login works**: Signing in at `/login` loads user profile and active organization in the header switcher.
- [ ] **3D Briefing renders cleanly**: `/` displays the interactive 7-step WebGL "How It Works" walkthrough with `Prev`/`Next`, `Autoplay`, domain switcher, and `Details` drawer (or clean 2D fallback if hardware WebGL is disabled).
- [ ] **Fixture scan & exports tested**: One fixture scan completes (`complete`), finding dossier opens, and CSV/JSON/MISP exports download cleanly.
- [ ] **Live scan readiness (if presenting live mode)**: `playwright install chromium` verified, network connectivity confirmed, and target demo domain pre-approved.
