# PROTEUS Frontend (React 19 + Vite + TypeScript + Three.js)

This directory contains the active PROTEUS web application (`frontend/`), backed by the FastAPI server using the team's shared Neon PostgreSQL development database. Database credentials are never exposed to the frontend; it only calls FastAPI over `/api/*`.

## Scope & Architecture

- `src/app/` — Authenticated router, session bootstrap (`AuthProvider`), active tenant context (`OrganizationProvider`), pages (`BriefingPage`, `ScanPage`, `OrganizationsPage`, `LoginPage`, `RegisterPage`, `ResetPasswordPage`).
- `src/api/` — First-party auth (`auth.ts`), organization management (`organizations.ts`), and API DTO normalization (`normalize.ts`). Session cookies (`HttpOnly`) and CSRF headers (`X-CSRF-Token` from `proteus_csrf` / `__Host-proteus_csrf`) are handled with `credentials: 'include'`. Tenant-scoped routes pass `X-Organization-Id`.
- `src/components/` — Workbench (`ProteusWorkbench.tsx`), 3D "How It Works" briefing (`ProteusBriefing3D.tsx`), domain investigation dossier, threat map (`WorldThreatMap.tsx`), URL Risk Evaluator, takedown modal, and AI analyst panels.
- `src/proteus/` — Three.js pipeline scene (`scene3d.js`), deterministic scene math helpers (`sceneMath.js`), plain-language briefing presets (`scenario-data.js`), and briefing styles (`styles.css`).
- `src/lib/` — Presentation formatters, finding filters, and organization role helpers.
- `tests/` — Contract, Vite proxy configuration, organization/persistence, API reliability, 3D scene math, live proxy, and integration probe suites.

The Python FastAPI backend (`app.py`) remains the sole authoritative backend for scanning, scoring, enrichment, database persistence, authentication, and exports.

---

## Development Proxy & Environment

`frontend/vite.config.ts` binds the dev server to `0.0.0.0:3000` and proxies every `/api/*` request to `http://127.0.0.1:8000` with `changeOrigin: true` and no path rewrite. Non-API paths fall back to Vite's SPA `index.html`.

Override the backend proxy target without modifying source files using the server-side environment variable `PROTEUS_API_TARGET`:

```bash
PROTEUS_API_TARGET=http://127.0.0.1:9000 npm run dev
```

```powershell
$env:PROTEUS_API_TARGET = 'http://127.0.0.1:9000'
npm run dev
```

`PROTEUS_API_TARGET` is read only by Vite on the Node.js server side (never prefixed with `VITE_*`, so it is never bundled into browser code).

---

## Prerequisites & Commands

- **Node.js**: `22.x+` (verified on `v22.23.2` with `npm 10.9.8` / `bun 1.4.4`).
- **Package installation**: Run `npm --prefix frontend install` (or `bun install` from the repository root if using Bun).

Run from `frontend/` (or pass `--prefix frontend` from the repo root, or use root `package.json` wrappers):

```bash
npm run dev              # Vite dev server on :3000, proxying /api/* to FastAPI :8000
npm run lint             # TypeScript type check (tsc --noEmit)
npm test                 # Unit & contract suite (Node built-in test runner)
npm run build            # Production bundle output to frontend/dist/
npm run test:integration # Live proxy probe (requires Vite :3000 & FastAPI :8000)
```

### Automated Test Breakdown

- `npm test` runs offline unit/contract checks without needing external APIs or paid services:
  - `tests/contract.test.mjs` — API DTO normalization, DNS/TLS freshness, threat-intel evidence, forbidden legacy term checks.
  - `tests/vite-config.test.mjs` — `/api` proxy coverage, host/port binding (`0.0.0.0:3000`), and `PROTEUS_API_TARGET` validation.
  - `tests/organizations.test.mjs` — Tenant role matrix, invitation status, and organization selection logic.
  - `tests/persistence.test.mjs` — Header/CSRF usage and tenant state reset invariants.
  - `tests/api-reliability.test.mjs` — Mocked fetch/cookie tests for auth, organizations, scan lifecycle (`pending` -> `running` -> `complete`/`failed`), empty findings, and unresolved/drift states.
  - `tests/briefing-3d.test.mjs` — Pure 3D camera damping, parallax clamping, node-to-step routing, packet scheduling, and scenario presets.
  - `tests/proxy-live.test.mjs` — Live proxy assertions (automatically skipped if `:3000` or `:8000` is not running).
- `npm run test:integration` verifies `/` SPA serving, `/workbench` fallback, unauthenticated `401` JSON rejections on `/api/*`, and—when `PROTEUS_TEST_EMAIL` and `PROTEUS_TEST_PASSWORD` are set—logs in and runs a full fixture scan, status polling, results retrieval, CSV/JSON/MISP/takedown exports, and `404`/`422` JSON error checks.

---

## Full Demonstration & Testing Runbook

See [`../docs/DEMO_AND_TESTING_RUNBOOK.md`](../docs/DEMO_AND_TESTING_RUNBOOK.md) for the Neon connectivity preflight, authentication, fixture vs. live-data scan walkthrough, export checks, and pre-event verification checklist. Teammate setup is in [`../docs/SHARED_NEON_DEVELOPMENT.md`](../docs/SHARED_NEON_DEVELOPMENT.md).
