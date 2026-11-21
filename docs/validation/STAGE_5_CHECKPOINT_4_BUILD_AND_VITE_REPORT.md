# Stage 5 Checkpoint 4 — Build and Vite Development Integration Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3`
**Scope:** frontend dependency installation, TypeScript validation, production build, Vite development proxy, and development integration testing
**Status:** checkpoint 4 complete for the scope below; **not** full end-to-end or production parity.

No Python backend source, schemas, scoring, confidence, impact, or clustering logic was modified. No Stage 4 code or report was modified. No application route was changed. Nothing was staged, committed, or pushed.

---

## 1. Dependency and runtime versions

| Component | Version |
|---|---|
| OS | Windows 11 |
| Node.js | `v24.21.0` |
| npm | `12.2.1` |
| TypeScript | `7.0.2` (`tsc --noEmit`) |
| Vite | `8.3.8` |
| React / React DOM | `19.3.1` / `19.3.1` |
| `@vitejs/plugin-react` | `6.3.0` |
| `@tailwindcss/vite` / `tailwindcss` | `4.3.5` / `4.3.5` |
| Three.js | `0.187.0` |
| Firefox used for render check | `160.0.1` (headless, geckodriver 0.37.1) |

Full resolved top-level tree:

```text
@tailwindcss/vite@4.3.5
@types/d3-geo@3.1.1
@types/node@22.20.5
@types/react-dom@19.3.0
@types/react@19.3.0
@types/three@0.187.0
@types/topojson-client@3.1.5
@vitejs/plugin-react@6.3.0
autoprefixer@10.7.0
d3-geo@3.1.2
lucide-react@0.546.0
motion@12.43.0
react-dom@19.3.1
react@19.3.1
tailwindcss@4.3.5
three@0.187.0
topojson-client@3.1.0
typescript@7.0.2
vite@8.3.8
world-atlas@2.0.2
```

`package.json` still uses the original intended semver ranges; resolved versions moved only within those ranges. `react`/`react-dom` were declared `^19.0.1` and resolved to `19.3.1`.

---

## 2. Dependency installation results

### Planned command

```powershell
cd C:\Users\hm\PROTEUS\frontend
npm install
```

No `--force`, `--legacy-peer-deps`, or `--omit` flags were used.

### First attempt: concrete peer conflict

`npm install` failed with `ERESOLVE`:

```text
Found: esbuild@0.25.12
Could not resolve dependency:
peerOptional esbuild@"^0.27.0 || ^0.28.0" from vite@8.3.8
```

Cause: the copied `package.json` pinned `esbuild@^0.25.0`, but Vite 8 requires esbuild `^0.27.0 || ^0.28.0`. No frontend source or config imported esbuild directly; it was only an explicit pin on a package Vite manages.

### Resolution

The unnecessary explicit `esbuild` devDependency was removed from `frontend/package.json`. This was the only dependency change needed and it resolves the conflict honestly rather than suppressing it. Vite 8 builds through Rolldown; the final tree contains no direct `esbuild` dependency (`npm ls esbuild` is empty).

### Final install / prune

```text
npm install
added 81 packages, audited 88 packages, found 0 vulnerabilities

npm prune
removed 5 packages, audited 83 packages, found 0 vulnerabilities
```

The five removed packages were hoisted optional Tailwind WASI peers (`@emnapi/*`, `@napi-rs/wasm-runtime`, `@tybys/wasm-util`) left extraneous by npm's optional-dependency hoisting. The native Windows Tailwind binary is used; the build and dev server were re-verified after pruning.

### Warnings, audit, and lockfile

- Final install/prune produced **no peer warnings**.
- `npm audit --audit-level=low`: **0 vulnerabilities**.
- `npm ci --dry-run`: `up to date in 458ms`.
- `frontend/package-lock.json` generated with the install; SHA-256 `6C5CD2C227F5B2705A0566E22BFA4551915F4E1B8A2ADAD5CAF15740F09502CD`.
- No `esbuild` entry remains in the lockfile.
- `node_modules/` and `dist/` are gitignored.

### Dependency review notes (retained, not blocking)

- `vite`, `@vitejs/plugin-react`, and `@types/*` are declared under `dependencies` rather than `devDependencies` in the copied project. This does not affect the static build; moving them is a future cleanup, not a compatibility requirement.
- `autoprefixer` is unused with Tailwind CSS 4 + `@tailwindcss/vite`, but it is harmless and was retained to avoid unrelated churn.
- `@types/node@22.20.5` is older than the Node 24 runtime but supplies the APIs used by the config and typechecks cleanly.

---

## 3. TypeScript validation results

Command:

```powershell
cd C:\Users\hm\PROTEUS\frontend
npm run lint
```

`package.json` maps this to exactly:

```text
tsc --noEmit
```

Results:

- TypeScript `7.0.2` reported **no errors**; exit code `0`.
- The compiler checked application sources plus `vite.config.ts`; it did not emit output.
- No broad `any`, `@ts-ignore`, `skipLibCheck: false` suppression, or strictness reduction was added.
- Existing `skipLibCheck: true`, `allowJs: true`, and `allowImportingTsExtensions: true` were retained from the copied project.

No TypeScript errors required source changes in this checkpoint beyond the Vite config cleanup described in §5.

---

## 4. Production build results

Command:

```powershell
cd C:\Users\hm\PROTEUS\frontend
npm run build
```

Result: **success**, exit code `0`, 1693 modules transformed.

Output directory: `frontend/dist/`

```text
dist/index.html                     1.56 kB │ gzip: 0.66 kB
dist/assets/index-CdYQ6zV_.css     56.09 kB │ gzip: 10.77 kB
dist/assets/index-C8di7XYZ.js   1,067.01 kB │ gzip: 302.74 kB
dist/favicon.ico                  411,234 bytes
```

Checks performed:

- **No unexpected server-side files:** `dist/` contains only `index.html`, hashed CSS/JS, and the favicon. There are no `.ts`, `.tsx`, `.py`, `.map`, or `.env` files.
- **No embedded secrets or proxy target:** no matches for `API_KEY`, `SECRET_KEY`, `PASSWORD=`, `VITE_`, `PROTEUS_API_TARGET`, `127.0.0.1:8000`, or `localhost:8000` in the output.
- **Asset references:** `index.html` points to `/assets/index-*.js` and `/assets/index-*.css`. These root-relative paths anticipate root deployment; FastAPI serving is deferred.
- **External resource:** the document still preconnects to and loads Google Fonts from `fonts.googleapis.com` / `fonts.gstatic.com`. This is inherited from the supplied frontend.
- **Reproducibility:** two consecutive builds produced the same CSS and JS hashes.

Build warnings:

1. `Some chunks are larger than 500 kB after minification` — the main JS bundle is 1,067 kB (302.74 kB gzip), dominated by React/Three.js and the 3D scene code. This is a performance warning, not a build failure. Code-splitting is deferred.
2. `THREE.Clock: This module has been deprecated. Please use THREE.Timer instead.` — observed at dev runtime from the existing 3D code, not a build error. Not changed in this checkpoint.

### Build hygiene fix: Tailwind test scanning

After adding the new tests, the production CSS hash changed because Tailwind 4 auto-detected class-like strings in `frontend/tests/*.mjs`. `frontend/src/index.css` now contains:

```css
@source not "../tests";
```

This keeps test strings out of the production content scan. After the change, the build returned to the original CSS hash (`index-CdYQ6zV_.css`, 56.09 kB), and two consecutive builds were stable.

---

## 5. Vite proxy configuration and rationale

Actual frontend API calls inspected before configuration:

| Call site | Path |
|---|---|
| Scan creation | `POST /api/scan` |
| Status polling | `GET /api/scan/{scan_id}/status` |
| Results | `GET /api/scan/{scan_id}/results` |
| CSV export | `GET /api/export/csv?scan_id=...` |
| JSON export | `GET /api/export/json?scan_id=...` |
| MISP export | `GET /api/export/misp/{domain}?scan_id=...` |
| Takedown | `GET /api/takedown/{domain}?channel=...&scan_id=...` |
| Screenshots | `GET /api/screenshot/{scan_id}/{reference_id}` |

All use the `/api` prefix. `vite.config.ts` now configures:

```ts
server: {
  proxy: {
    '/api': {
      target: process.env.PROTEUS_API_TARGET || 'http://127.0.0.1:8000',
      changeOrigin: true,
    },
  },
}
```

Rationale and limitations:

- **Paths are preserved exactly.** No `rewrite` is configured, because FastAPI's routes already include `/api`. The test asserts that `rewrite` is absent.
- **All lifecycle, export, takedown, and screenshot routes are covered** by the single `/api` prefix.
- **The proxy runs before Vite's SPA fallback**, so `/api/*` cannot silently return `index.html`. This was tested with an unknown scan ID and an invalid request.
- **No second backend** was added. The proxy forwards to the existing Python FastAPI process on `127.0.0.1:8000`.
- **Target override is server-side only.** `PROTEUS_API_TARGET` deliberately does not use a `VITE_` prefix, so it is never inlined into the browser bundle. The default is `http://127.0.0.1:8000`. No `.env` file or secret was added or changed.
- **No WebSocket proxy was added** because the current API uses HTTP polling, not WebSockets. HMR websockets remain Vite-local.
- **Dev-only.** No FastAPI static serving, `dist` mounting, or `/` vs `/legacy` route change was implemented. `preview` was not given a proxy because production serving is checkpoint 5.

Other Vite config cleanup:

- `__dirname` was replaced with `import.meta.dirname` in the config and the `copy-unbundled-src-assets` plugin. This removes Vite 8's native-config-loader warning and is Node 24-compatible.
- Existing `host: '0.0.0.0'`, `port: 3000`, `allowedHosts`, and HMR/file-watching behavior were preserved.

---

## 6. Development integration tests and results

### How the servers were run

- **FastAPI:** an existing uvicorn process on port 8000 was found to be stale (started hours earlier, returning the pre-Stage-4 CSV header without confidence fields). It was stopped without source changes and restarted from `C:\Users\hm\PROTEUS\.venv`:

  ```text
  python -m uvicorn app:app --host 127.0.0.1 --port 8000
  ```

  The current CSV header now includes `confidence_score`, `confidence_level`, `impact_*`, `facts_source`, `dns_status`, `observed_at`, `tls_observed_at`, and `score_capped`.
- **Vite:** started separately from `frontend/`:

  ```text
  node .\node_modules\vite\bin\vite.js --port 3000 --strictPort --host 127.0.0.1
  ```

  Vite 8.3.8 reported ready in ~300 ms. It was restarted after `npm prune` to confirm a clean dependency tree.

### Automated integration probe

Command:

```powershell
cd C:\Users\hm\PROTEUS\frontend
npm run test:integration
```

The scan uses the repeatable offline fixture path: `online_enrich=false`, `inspect_websites=false`. All 12 checks passed:

| # | Check | Result |
|---|---|---|
| 1 | Vite serves the React entry document | `200 text/html`, root element present |
| 2 | Unknown API path reaches FastAPI, not SPA fallback | `404 application/json` |
| 3 | Scan creation reaches `POST /api/scan` | `200`, `scan_id` returned, status `pending` |
| 4 | Status polling reaches `GET /api/scan/{id}/status` | `complete`, `262/262` domains, final step `complete` |
| 5 | Results reach `GET /api/scan/{id}/results` | `200`, 262 findings, 2 clusters, tier counts returned |
| 6 | CSV export reaches `/api/export/csv` | `200`, 35-column current header |
| 7 | JSON export reaches `/api/export/json` | `200`, 262 findings and clusters |
| 8 | MISP export reaches `/api/export/misp/{domain}` | `200` |
| 9 | Takedown reaches `/api/takedown/{domain}` | `200`, structured report text (not an HTML fallback) |
| 10 | Screenshot route reaches `/api/screenshot/{scan_id}/{reference_id}` | `404 application/json` for an unknown opaque reference |
| 11 | Validation errors surface from FastAPI | `422 application/json` for invalid input |
| 12 | Non-API route uses SPA fallback | `200 text/html`, root element present |

Tier counts varied slightly between runs because the backend generates a candidate set per scan; the checks assert contract shape/lifecycle, not fixed finding counts.

### Browser render check

Headless Firefox via geckodriver loaded `http://127.0.0.1:3000/`:

- Document title: `PROTEUS — Brand Impersonation & Phishing Detection`
- React root rendered with content
- Visible launch UI: `How It Works`, `Proteus`, `Enter Your Domain`, `Live Enrich`, `Inspect Sites`, `Start Scan`
- Page height 1640 px; screenshot captured for evidence

This verifies the React application loads and hydrates through Vite. It is not a full visual-parity or interaction test.

### Limitations

- **Valid screenshot retrieval was not exercised end-to-end.** The offline fixture scan produces no screenshots, and no valid reference was fabricated. The route was verified to proxy correctly and return structured JSON for an unknown reference (`404`). A valid reference requires an inspection-enabled scan and a stored screenshot; that belongs to the later browser-parity checkpoint.
- **No live/public-domain scan was used**, by design. Inspection would contact external hosts and is not repeatable.
- **No full UI workflow test** (clicking through triage, dossier tabs, takedown modal, 3D briefing) was performed in this checkpoint.
- Browser console errors were not exhaustively captured; the Vite server log showed only the existing `THREE.Clock` deprecation warning.

---

## 7. Files changed

### Added

- `frontend/package-lock.json` — reproducible dependency lock.
- `frontend/tests/vite-config.test.mjs` — proxy/config assertions (4 tests).
- `frontend/tests/proxy-live.test.mjs` — live proxy checks; skip when servers are absent (2 tests).
- `frontend/tests/dev-integration.mjs` — full 12-check development probe (manual `test:integration`).

### Modified

- `frontend/package.json` — removed conflicting `esbuild@^0.25.0`; added `test` and `test:integration` scripts.
- `frontend/vite.config.ts` — `/api` proxy, server-side `PROTEUS_API_TARGET`, `import.meta.dirname` migration.
- `frontend/src/index.css` — `@source not "../tests"` to keep tests out of Tailwind's production scan.
- `frontend/README.md` — checkpoint 4 status, proxy behavior, commands, build output.

### Generated but gitignored

- `frontend/node_modules/`
- `frontend/dist/`

No file under `core/`, `app.py`, `tests/*.py`, or `docs/validation/` other than this new report was modified. The original downloaded frontend at `C:\Users\hm\Downloads\3d-proteus-intro-nov-21-2026-7-35-07-am` was not touched.

---

## 8. Warnings, failures, and unresolved risks

### Resolved during the checkpoint

- **`ERESOLVE` on first install** — fixed by removing the unnecessary explicit esbuild pin; no forced resolution.
- **Vite native-config warning for `__dirname`** — fixed with `import.meta.dirname`.
- **Extraneous optional Tailwind WASI packages** — removed with `npm prune`; build/dev re-verified.
- **Tailwind scanning test files** — fixed with `@source not "../tests"`; CSS output returned to the original stable hash.

### Remaining, non-blocking

1. **Bundle size:** 1,067 kB main JS (302.74 kB gzip) triggers Vite's 500 kB warning. No code-splitting was introduced in this checkpoint.
2. **`THREE.Clock` deprecation:** existing 3D code logs a deprecation warning in the browser. It does not break rendering.
3. **`npm ls` dependency placement:** build tooling and type packages remain under `dependencies`; `autoprefixer` is unused with Tailwind 4. Cleanup deferred.
4. **Screenshot valid-reference path:** proxying is verified; a successful image retrieval is not yet demonstrated.
5. **No production serving:** `dist/` is not served by FastAPI, and `/` still serves the legacy dashboard in production. No route switch was made.
6. **No full parity:** visual, interaction, accessibility, and 3D-scene parity remain for later checkpoints.
7. **External font dependency:** the app loads Google Fonts at runtime; offline use may fall back to system fonts.
8. **Root-relative build assets:** `/assets/...` assumes root deployment. Any future `/legacy` or subpath deployment must account for this.

### Test-skip behavior

`npm test` includes the two live proxy tests. When Vite or FastAPI is not running, those tests call `t.skip(...)` rather than failing. In this checkpoint both servers were running, so the final run was **18 passed, 0 failed, 0 skipped**.

---

## 9. Regression protection results

| Check | Command | Result |
|---|---|---|
| Contract tests (checkpoint 3) | included in `npm test` | 12/12 passed |
| Vite config/proxy tests | included in `npm test` | 4/4 passed |
| Live proxy tests | included in `npm test` | 2/2 passed (servers up) |
| TypeScript | `npm run lint` | exit 0, no errors |
| Production build | `npm run build` | exit 0 |
| Full dev integration | `npm run test:integration` | 12/12 checks passed |
| Dependency audit | `npm audit --audit-level=low` | 0 vulnerabilities |
| Lockfile consistency | `npm ci --dry-run` | up to date |

No backend test suite was run or modified, and no backend behavior was changed to make frontend tests pass.

---

## 10. Confirmation and Git status

### Backend and Stage 4

- No Python backend file, schema, route, scoring, confidence, impact, or clustering logic was modified.
- The backend process was restarted only to load the current, unmodified source; the previous process was stale.
- Stage 4 working-tree changes (`core/intel.py`, `tests/test_stage4_remediation.py`) and the two Stage 4 reports were preserved unchanged.
- The checkpoint 3 report was not modified.
- No dependencies were staged, committed, or pushed.
- No `.env` file or environment variable value was added or changed.
- No FastAPI static serving, `/` route switch, or `/legacy` route was implemented.

### Git status at the end of the checkpoint

```text
## main...origin/main
 M core/intel.py
 M tests/test_stage4_remediation.py
?? docs/validation/ACC_4_002_FRESHNESS_BOUNDARY_REPORT.md
?? docs/validation/STAGE_4_FINAL_ACCEPTANCE_REVIEW.md
?? docs/validation/STAGE_5_CHECKPOINT_3_API_COMPATIBILITY_REPORT.md
?? frontend/
```

`git diff --stat` remains limited to the two pre-existing Stage 4 files:

```text
 core/intel.py                    |  32 ++++-
 tests/test_stage4_remediation.py | 258 +++++++++++++++++++++++++++++++++++++--
```

The new checkpoint 4 report is untracked alongside the existing reports. Nothing was staged or committed.

### Runtime state after testing

- FastAPI remains running on `127.0.0.1:8000` with current source.
- The Vite dev server and geckodriver were stopped after verification to avoid leaving test-only processes behind.

---

## Reproduce

```powershell
cd C:\Users\hm\PROTEUS\frontend
npm ci
npm run lint
npm test
npm run build

# terminal 1: existing FastAPI backend
C:\Users\hm\PROTEUS\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000

# terminal 2: Vite dev server
npm run dev

# terminal 3: full proxy/API probe
npm run test:integration
```

Checkpoint 4 stops here. FastAPI production static serving, `/` / `/legacy` routing, and browser parity remain for subsequent checkpoints and require explicit authorization.
