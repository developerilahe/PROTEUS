# PROTEUS React Frontend (Stage 5 integration)

This directory contains the React 19 + Vite + TypeScript frontend supplied from:

`C:\Users\hm\Downloads\3d-proteus-intro-nov-21-2026-7-35-07-am`

The original downloaded project is preserved unchanged.

## Scope of this copy

Included:

- React application shell and 3D hero/briefing components
- Workbench/dashboard components, dossier, threat map, takedown modal
- Frontend styles and scenario/3D assets
- Frontend API DTO types
- Vite/TypeScript configuration
- Frontend favicon

Excluded intentionally:

- `server.ts` (duplicate Node/Express backend)
- `src/server/` (older duplicate backend implementation, including PreCrime-era behavior)
- `src/data/dns_fixture.json` (backend fixture, not used by the frontend)
- `public/assets/aistudio/` (archived Python/CSV/JSON artifacts, not frontend assets)
- `.env.example` / `metadata.json` (AI Studio/backend metadata)

The Python FastAPI backend remains the only authoritative backend and source of truth.

## Status

Checkpoint 4 complete: dependencies install, TypeScript validation passes, the production build succeeds, and the Vite development server proxies `/api/*` to the existing FastAPI backend. FastAPI production static serving, the `/legacy` route switch, and browser parity testing are **not yet implemented**.

The existing static dashboard remains the legacy UI and is intended to remain at `/legacy` during migration. `/` has not yet been switched to React.

## Development proxy

`vite.config.ts` proxies every `/api/*` request to `http://127.0.0.1:8000` with no path rewrite. This covers scan creation/polling/results, CSV/JSON/MISP/takedown exports, and screenshot retrieval. Vite's SPA fallback still serves `index.html` for non-API routes.

The target can be overridden for local development without changing frontend code:

```powershell
$env:PROTEUS_API_TARGET = 'http://127.0.0.1:9000'
npm run dev
```

`PROTEUS_API_TARGET` is read only by the Vite config on the server side. It is deliberately **not** named `VITE_*`, so it is never embedded in the browser bundle. Do not put credentials in it.

## Commands

```bash
cd frontend
npm install
npm run dev              # Vite dev server on :3000, /api proxied to FastAPI :8000
npm run build            # production build into dist/
npm run lint             # TypeScript type check (tsc --noEmit)
npm test                 # contract + Vite config + live proxy tests
npm run test:integration # full dev probe (requires Vite :3000 and FastAPI :8000)
```

`npm test` includes live proxy checks that skip automatically when the two servers are not running. `npm run test:integration` runs a complete offline-fixture scan through the proxy and checks status polling, results, CSV/JSON/MISP exports, takedown, screenshot-route handling, validation errors, and SPA fallback.

## Build output

`npm run build` writes `dist/` (`index.html`, hashed CSS/JS assets, and `favicon.ico`). `dist/` and `node_modules/` are gitignored. Serving `dist/` from FastAPI is deliberately deferred to checkpoint 5.

Node/npm used for this checkpoint: Node `v24.21.0`, npm `12.2.1`. Dependencies are installed locally in `frontend/node_modules` and locked by `frontend/package-lock.json`.
