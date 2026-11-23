# PROTEUS — Comprehensive Frontend Audit, Product UX Analysis & Development Roadmap

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `abc75a43046774f915daae53c1a357ded3681ad6`
**Scope:** Analysis only. No application code, configuration, dependencies, or commits were modified by this audit.
**Method:** Direct repository inspection — frontend source, FastAPI source, Pydantic schemas, validation reports, lockfile, and test suites. Every claim below cites a file, line, endpoint, or observable behavior.

---

## 1. Executive Summary

### 1.1 What PROTEUS is today

PROTEUS is a **single-purpose analyst console**, not yet a SaaS product. Its real, working capability is:

> Take a brand/domain string → generate lookalike candidates → score and tier them → optionally enrich live (DNS/RDAP/TLS/reputation) → optionally inspect candidate sites with a headless browser → present the results in a dense, professional intelligence workspace → export CSV/JSON/MISP and generate a takedown notice.

That loop **works**. It was verified end-to-end in this session: an offline scan completes in ~0.2 s, a live-enriched scan completes in ~12 s with a functioning progress bar, and 12/12 integration probes pass through the Vite→FastAPI proxy. The presentation layer is unusually disciplined about provenance — fixture, live, stale, unknown, and synthetic evidence are visibly distinguished rather than blurred. This is a genuine asset and must be preserved.

### 1.2 What it is not

The frontend contains **zero** account infrastructure and the backend contains **zero** persistence:

- No login, registration, session, token, password, `localStorage`, or cookie usage anywhere in `frontend/src` (verified by source-wide search).
- No database, ORM, migration, or user model anywhere in the Python backend (verified by search for `sqlite|SQLAlchemy|database|postgres|redis|jwt|oauth` → no matches).
- Scan jobs live in a process-local dict: `scan_jobs: dict[UUID, ScanJob] = {}` (`app.py:131`). A page refresh, a process restart, or a second worker loses every scan permanently.
- No monitoring, scheduling, alerting, notification, team, or organization concept exists in either layer.

Consequently, **the majority of the requested SaaS surface (dashboard, history, monitoring, alerts, reports, orgs, billing) cannot be built as a frontend task.** It requires a new persistence and identity foundation in the backend first. Any roadmap that treats these as "frontend stages" will fail at the first acceptance criterion that says "real user data."

### 1.3 The three structural risks

1. **Promise/product gap.** The 3D marketing walkthrough — the first thing a visitor sees — advertises `WATCHING 24/7`, `< 1 hr Alert Speed`, and `Takedown & Team Alert` (`frontend/src/proteus/scenario-data.js:304, 312, 330`). None of these capabilities exist. For a commercial product this is a credibility and sales-engineering liability, not just copy debt.
2. **State that evaporates.** `hasStartedScan`, `currentScanId`, and `currentData` are React state only (`ProteusWorkbench.tsx:55, 71, 72`). Refreshing `/dashboard` silently drops the user back to the launch form. There is no shareable, restorable scan URL.
3. **No authorization boundary.** Every endpoint accepts an unauthenticated `scan_id` (or `domain`). Today the exposure is limited because jobs are in-memory and short-lived; the moment persistence and multi-tenancy arrive, this becomes a direct object-level authorization (IDOR) vulnerability unless fixed at the same time.

### 1.4 Headline recommendation

Build PROTEUS as a **domain-intelligence workspace with an account layer underneath it**, not as a marketing site with a dashboard bolted on. The most logical first implementation stage is **Stage 1 — Frontend Foundation**, executed as a *shell and state-management* stage (navigation, routing, responsive layout, design tokens, loading/empty/error primitives, error boundary, scan-state URL persistence) — **explicitly excluding** anything that needs backend data that does not exist yet. Immediately behind it, and as a hard prerequisite for Stage 3, sits a **new backend foundation: persistence + identity**.

---

## 2. Existing Frontend Architecture

### 2.1 Technology stack

| Layer | Choice | Installed (lockfile) | Notes |
|---|---|---|---|
| UI framework | React | 19.3.1 | `main.tsx` renders `<App />` **without** `StrictMode` |
| Build | Vite | 8.3.8 | `@vitejs/plugin-react` 6.3.0 |
| Language | TypeScript | 7.0.2 | `npm run lint` = `tsc --noEmit` (type-check only, no ESLint) |
| Styling | Tailwind CSS 4.3.5 + hand-written CSS | 4.3.5 | **Tailwind is effectively vestigial** — see §2.5 |
| Icons | lucide-react | 0.546.0 | |
| Animation | motion | 12.43.0 | |
| 3D | three | 0.187.0 | Custom scene code, no R3F |
| Map | d3-geo + topojson-client + world-atlas | 3.1.2 / 3.x / 2.0.2 | `countries-110m.json` bundled |
| Router | **none** | — | Hand-rolled `window.history.pushState` in `App.tsx` |
| State manager | **none** | — | Local `useState` / `useMemo` / `useRef` |
| Data-fetch layer | **none** | — | Raw `fetch` with manual polling |
| Forms/validation | **none** | — | Uncontrolled logic in `handleLaunchSubmit` |
| Test runner | `node --test` | — | 3 unit/contract files + 1 integration probe |
| Lint | none (type-check only) | — | No ESLint, no Prettier |

Runtime per `frontend/README.md:67`: Node `v24.21.0`, npm `12.2.1`.

### 2.2 Directory structure

```
frontend/
├── index.html                 Vite entry
├── vite.config.ts             /api → http://127.0.0.1:8000 proxy, no rewrite
├── package.json  package-lock.json  tsconfig.json  README.md
├── public/favicon.ico
├── src/
│   ├── main.tsx               createRoot(<App/>) — no StrictMode, no ErrorBoundary
│   ├── App.tsx                4-route hand-rolled router + page composition
│   ├── index.css              Tailwind import + 3 CSS imports + base reset
│   ├── types/proteus-api.ts   341 lines — mirrors the Pydantic response schemas
│   ├── api/normalize.ts       45 lines — backend DTO → view-model adaptation
│   ├── lib/presentation.ts    160 lines — freshness, labels, provenance copy
│   ├── lib/filter.ts          47 lines — finding filters + search
│   ├── components/
│   │   ├── ProteusVoxelHero.tsx      168 — 3D landing hero
│   │   ├── ProteusBriefing3D.tsx     225 — /how-it-works and /demo walkthrough
│   │   ├── ProteusWorkbench.tsx     1194 — launch screen + full dashboard
│   │   └── workbench/
│   │       ├── DossierPane.tsx      1055 — 4-tab evidence dossier
│   │       ├── WorldThreatMap.tsx    524 — SVG world map + cluster arcs
│   │       ├── TakedownModal.tsx     131 — takedown report dialog
│   │       └── shared.tsx             92 — shared display helpers
│   └── proteus/
│       ├── workbench.css           2101 — primary design system
│       ├── styles.css               278 — briefing/hero
│       ├── editorial.css            128 — hero type
│       ├── voxelTypingScene.ts      679 — 3D typing hero
│       ├── scene3d.js               (bundled 3D scene)
│       └── scenario-data.js         marketing narrative content
└── tests/
    ├── contract.test.mjs       12 contract assertions on source + normalize
    ├── vite-config.test.mjs    proxy config assertions
    ├── proxy-live.test.mjs     live proxy checks (skip if servers down)
    └── dev-integration.mjs     full 12-check end-to-end probe
```

**Scale:** ~4,900 lines of TSX/TS, ~2,500 lines of CSS, ~700 lines of 3D scene code. Two components — `ProteusWorkbench.tsx` (1,194) and `DossierPane.tsx` (1,055) — hold **46% of all TSX** and are the primary maintainability risk.

### 2.3 Routing model

`App.tsx:14` defines exactly four routes:

```ts
type AppRoute = '/' | '/how-it-works' | '/demo' | '/dashboard';
```

| Route | Renders | Notes |
|---|---|---|
| `/` | `ProteusVoxelHero` + intro band + `ProteusWorkbench` (launch state) | Primary entry |
| `/how-it-works` | `ProteusBriefing3D` | Full-screen 3D walkthrough |
| `/demo` | `ProteusBriefing3D` | **Duplicate of `/how-it-works`** — same component, no distinguishing behavior |
| `/dashboard` | `ProteusWorkbench` (dashboard state) | **State-dependent, not URL-dependent** |

Routing defects:

- **No 404.** `readPathname()` (`App.tsx:16-22`) returns `'/'` for every unrecognized path. A typo'd URL silently shows the homepage instead of signalling an error.
- **No dynamic routes.** There is no `/scan/{id}`, `/domain/{name}`, `/report/{id}`. Nothing about a scan is addressable.
- **`/dashboard` is a lie after refresh.** `hasStartedScan` defaults to `false` (`ProteusWorkbench.tsx:55`) and is only set `true` inside `executeScan` (line 106). Refreshing `/dashboard` renders the launch form, not the dashboard.
- **Back/forward works only at the route level.** `popstate` is handled (`App.tsx:31-37`), but view tabs (`view-triage`/`view-constellation`/`view-osint`/`view-history`), filters, search query, and selected domain are all untracked state.
- **`/demo` and `/how-it-works` are redundant** and should collapse to one route with a query parameter or be retired.

### 2.4 State and data flow

All application state lives inside `ProteusWorkbench` (~40 `useState`/`useRef` hooks, `ProteusWorkbench.tsx:55-86`):

```
brandInput, scanPass, onlineEnrich, inspectWebsites   → scan request
hasStartedScan                                        → launch vs dashboard
activeView, activeFilter, searchQuery, filterOpen     → view state
dossierTab, mapTab                                    → pane state
scanning, scanError, progress, currentScanId, currentData → scan lifecycle
selectedDomain, activeOsintDomain, inspectedCountry   → selection
modalOpen, modalDomain, takedownChannel, reportText   → takedown dialog
```

Data flow is a single unmanaged pipeline (`executeScan`, `ProteusWorkbench.tsx:95-210`):

```
POST /api/scan  →  poll GET /api/scan/{id}/status @250ms  →  GET /api/scan/{id}/results
                                                                    ↓
                                                        normalizeScanResults()
                                                                    ↓
                                              findings / geo / clusters / impact state
```

Observations:

- **No cache, no dedupe, no request cancellation library.** Polling uses a manual `setTimeout` chain (`pollTimerRef`) with `mountedRef` cleanup. It works, but it is bespoke and untested in isolation.
- **No query invalidation model.** Because there is no cache, there is nothing to invalidate — but this also means re-running a scan is the only way to refresh anything.
- **`normalize.ts` is the single, well-placed seam** between backend DTO and view model. This is the right place to grow a typed API client and should be kept.
- **No optimistic UI, no retry/backoff, no offline detection.** A dropped status poll surfaces as `scanError` text only if the *initial* or *final* fetch throws; intermediate poll failures are caught at `line 162` and set `scanError`.

### 2.5 Styling system

Three hand-written CSS files (2,507 lines total) implement the design system with CSS custom properties scoped under `#proteus-workbench` / `#proteus-briefing`:

```
--bg #07080A   --surface #101318   --surface-2 #151921
--border #1E2430  --border-2 #283040
--text #f3f4f8  --text-dim #a9b2c1  --text-mute #7c8596
--accent #4246ce  --accent-text #8b90ff  --crit #FF5A5A
```

Findings:

- **Tailwind is installed and imported but essentially unused.** A utility-class scan across all 9 `.tsx` files found **one** usage (`className="w-full"` in `App.tsx:87`). Tailwind contributes only its preflight reset. Meanwhile there are **43 inline `style={{...}}` objects** in TSX, which bypass the token system entirely (e.g. `ProteusWorkbench.tsx:610-631`, `997-999`, `1007-1010`).
- **Two styling authorities.** Tailwind's reset + `index.css` base (`background: #0d0d0d`, `color: #b6b6b6`, `Poppins`) coexist with the workbench tokens (`#07080A`, `#f3f4f8`). The page background and workbench background are *different colors*.
- **Dark theme only.** No `prefers-color-scheme` anywhere. No light theme, no theme switcher, no `data-theme` attribute.
- **`prefers-reduced-motion` is respected** in `scene3d.js:168` and `voxelTypingScene.ts:186` — a genuine accessibility positive.

### 2.6 The dual-UI reality

Two frontends exist simultaneously and this is a frequent source of confusion:

| | React app | Legacy dashboard |
|---|---|---|
| Served at | `http://127.0.0.1:3000/` (Vite dev) | `http://127.0.0.1:8000/` (`app.py:755-757`) |
| Source | `frontend/src` | `static/index.html` + `static/app.js` (55 KB) + `static/styles.css` |
| Status | Checkpoint 4 complete; **production serving not implemented** | **Currently what `/` serves** |
| Planned | `/` after checkpoint 5 | `/legacy` (route **not yet created**) |

Per `frontend/README.md:32-34`, FastAPI static serving of `dist/`, the `/legacy` route, and browser parity are explicitly deferred. `static/index.html` mirrors the same four views (`view-triage`, `view-constellation`, `view-osint`, `view-history`) plus MISP export that the React app has — so the React app is a **replacement**, not an extension, of the legacy UI.

Also note `app.py` mounts `/static` **twice** (lines 65 and 752) — harmless but indicative of accreted code.

### 2.7 Build, test and dev tooling

| Command | What it does | State |
|---|---|---|
| `npm run dev` | Vite on `:3000`, `/api` proxied to `:8000` | Working |
| `npm run build` | Production build to `dist/` (hashed assets, no secrets) | Working |
| `npm run lint` | `tsc --noEmit` only | Passing; **no ESLint** |
| `npm test` | 3 `node --test` files (contract, vite config, live proxy) | 18/18 passing |
| `npm run test:integration` | 12-check live probe through the proxy | 12/12 passing |

Notable: `frontend/tests/contract.test.mjs` is a **source-scanning** test suite (12 assertions such as "frontend source contains no obsolete PRECRIME/SAFE/legacy-enrichment assumptions"). It guards against stale vocabulary but does not exercise rendering. There is **no component test framework** (no Vitest/Testing Library), no visual regression, no E2E framework beyond the hand-written `dev-integration.mjs`.

---

## 3. Current Functionality Inventory

### 3.1 Route-level inventory

| Route / view | Component | Status |
|---|---|---|
| `/` hero + intro band | `ProteusVoxelHero` | **Functional** (visual/marketing) |
| `/how-it-works`, `/demo` | `ProteusBriefing3D` | **Functional** (visual/marketing; duplicate routes) |
| `/` launch form | `ProteusWorkbench` launch branch | **Functional** |
| `/dashboard` → Domains (triage) | `ProteusWorkbench` `view-triage` | **Functional** |
| `/dashboard` → Threat Map | `view-constellation` + `WorldThreatMap` | **Functional** (backend `geo`/`clusters`) |
| `/dashboard` → OSINT | `view-osint` | **Partial** (fixture-tagged + outbound deep links) |
| `/dashboard` → Changes | `view-history` | **Partial** (requires `LIVE PUBLIC` findings + `scan_pass=2`) |
| Dossier tabs: Overview / Server & DNS / Brand Check / Actions & Links | `DossierPane` | Overview + Server & DNS **functional**; Brand Check **synthetic-labeled**; Actions & Links **functional** (deep links + MISP) |
| Takedown modal | `TakedownModal` | **Functional** |
| CSV / JSON export | toolbar buttons | **Functional** |
| MISP export | `DossierPane` | **Functional** |
| Screenshot viewer | `DossierPane` links to `/api/screenshot/...` | **Functional** (requires inspection enabled) |

### 3.2 Feature-by-feature status

| Feature | Evidence | Status |
|---|---|---|
| Domain/brand scan launch | `POST /api/scan` via `executeScan` | ✅ Implemented |
| Scan progress bar | `#scan-progress`, polled 250 ms, verified updating | ✅ Implemented |
| Scan failure surfacing | `scanError` + backend `run_scan_job` failure wrapper | ✅ Implemented |
| Finding list with search + 6 filters | `lib/filter.ts`, filter popover | ✅ Implemented |
| Keyboard navigation in list | `handleListKeyDown` (`ProteusWorkbench.tsx:332`) | ✅ Implemented |
| Risk tier/score presentation | `formatRiskLevel`, tier badges | ✅ Implemented |
| Confidence & business impact per finding | `FindingSchema.confidence_*`, `business_impact` | ✅ Implemented |
| Aggregate impact strip | `impact.triage_hours`, `exposure_low/high`, `defensive_cost` | ✅ Implemented (explicitly labeled "modeled") |
| Campaign clusters | `build_campaign_clusters` → `ClusterSchema` | ✅ Implemented |
| Geo threat map | `build_geo_data` → `GeoPointSchema` | ✅ Implemented |
| Live DNS enrichment | `online_enrich` toggle, bounded 12 s budget | ✅ Implemented |
| Website inspection | `inspect_websites` toggle + Playwright | ✅ Implemented (local browser service) |
| Takedown report generation | `GET /api/takedown/{domain}` | ✅ Implemented |
| CSV / JSON / MISP export | 3 endpoints | ✅ Implemented |
| Evidence provenance labels | `presentation.ts` freshness/provenance logic | ✅ Implemented (strong) |
| OSINT source matrix | `build_osint_matrix` | ⚠️ **Partial** — conclusions derived from fixture facts and tagged `OFFLINE FIXTURE`; links are outbound deep links, not collected intelligence |
| OSINT news feed | `get_osint_intel` returns `[]` when `online=True` (`core/intel.py:222`) | ⚠️ **Partial / inverted** — appears to return news only in offline mode |
| Observed changes / drift | `get_drift_status` requires `source == "LIVE PUBLIC"` + `past_ips` | ⚠️ **Partial** — correct honesty, but nearly always empty |
| Historical timeline | `get_historical_timeline` returns `[]` unless `LIVE PUBLIC` | ⚠️ **Partial** — usually empty |
| Brand Check (DNA) tab | `core/intel.py:30-45` hash-derived, `synthetic: true` | ⚠️ **Partial** — honestly labeled "deterministic heuristic (display only; not observed)" |
| 3D hero / briefing | `voxelTypingScene.ts`, `scene3d.js` | ✅ Visual only — **contains unbacked capability claims** (§4.7) |
| Scan history | — | ❌ Missing (in-memory `scan_jobs`) |
| Persistence across refresh | — | ❌ Missing (no `localStorage`/URL state) |
| Authentication / accounts | — | ❌ Missing entirely |
| Monitoring / alerts / notifications | — | ❌ Missing entirely (no scheduler in backend) |
| Reports library / export history | — | ❌ Missing |
| Settings / profile / API keys | — | ❌ Missing |
| Organizations / teams / roles | — | ❌ Missing |
| Subscription / billing / usage | — | ❌ Missing |
| Admin / moderation | — | ❌ Missing |
| 404 / not-found route | `readPathname` falls back to `/` | ❌ Missing |
| Error boundary / crash recovery | no `componentDidCatch` anywhere | ❌ Missing |
| Light theme | no `prefers-color-scheme` | ❌ Missing |
| Mobile layout | 1 real breakpoint (§4.4) | ❌ Effectively missing |

### 3.3 Data provenance honesty — a genuine strength to protect

The product's most defensible engineering trait is that it refuses to fabricate. Verified patterns:

- `presentation.ts:108-136` distinguishes **fixture / unavailable / unknown / stale / current** for DNS and TLS with five distinct copy strings.
- `presentation.ts:76-106` gives fixture findings the takeaway *"Fixture demonstration data; this is not a live observation."* and the recommended step *"Demonstration only. Do not treat as live evidence or initiate takedown."*
- `formatRiskLevel` returns **"Fixture / Modeled"** instead of a severity for `FIXTURE` findings (line 50).
- `core/intel.py:51-65` refuses to report drift unless facts are genuinely live and the address actually changed.
- `core/intel.py:79-84` refuses to render a timeline without a live source and a real timestamp.
- Backend tags every OSINT source row `OFFLINE FIXTURE` (`core/intel.py:257, 260, 264, 273, 276`).
- `DossierPane.tsx:907` appends ` · SYNTHETIC` to synthetic timeline entries.

**Any future work that flattens these distinctions into a single "risk score" UI would destroy the product's credibility.** The roadmap below treats this as a hard constraint.

### 3.4 Backend API surface (complete)

The entire contract the frontend consumes is **nine routes**:

| # | Method + path | Purpose | Auth |
|---|---|---|---|
| 1 | `POST /api/scan` | Start scan → `scan_id` | none |
| 2 | `GET /api/scan/{scan_id}/status` | Progress polling | none |
| 3 | `GET /api/scan/{scan_id}/results` | Full results | none |
| 4 | `GET /api/export/csv?scan_id=` | CSV export | none |
| 5 | `GET /api/export/json?scan_id=` | JSON export | none |
| 6 | `GET /api/export/misp/{domain}?scan_id=` | MISP bundle | none |
| 7 | `GET /api/takedown/{domain}?channel=&scan_id=` | Takedown report text | none |
| 8 | `GET /api/screenshot/{scan_id}/{reference_id}` | Screenshot PNG | none, **but has a per-scan allowlist** (403/404 distinction, `app.py:699-729`) |
| 9 | `GET /` | Legacy static dashboard | none |

`/static/*` is mounted for legacy assets. There is **no CORS middleware**, **no rate limiting**, **no security headers**, and **no `Depends(...)` authorization anywhere**.

Route 8 is the one place the codebase already models an ownership check correctly — it distinguishes "belongs to another scan" (403) from "does not exist" (404) and re-validates the resolved path is inside the screenshot directory (`app.py:738-743`). **This is the pattern every future object access must follow.**

---

## 4. UX/UI Problems

### 4.1 Information architecture and navigation

| # | Problem | Impact |
|---|---|---|
| UX-01 | **No persistent app shell.** Navigation exists only *after* a scan starts. Before a scan there is no header, no nav, no way to reach anything but the form. | First-time visitors see a form, not a product. No path to docs, pricing, or "how it works" except a 3D hero they may not scroll past. |
| UX-02 | **`/dashboard` is not a real page.** Refresh drops to the launch form. | Users lose work; support burden; no shareable links. |
| UX-03 | **Duplicate `/demo` and `/how-it-works`.** | Confusing IA; analytics ambiguity; wasted crawl surface. |
| UX-04 | **No 404.** Unknown URLs silently show `/`. | Broken links look like successes; debugging is harder. |
| UX-05 | **View tabs and filters are not in the URL.** | Cannot link a colleague to "High & Critical in Threat Map." |
| UX-06 | **Two exits from the dashboard with different semantics** — `New` (`resetToLaunch`) vs `onExitDashboard` (scrolls back to workbench on `/`). | Users cannot predict where they will land. |
| UX-07 | **Toolbar mixes concerns**: scan toggles (Live DNS, Inspect Sites), exports (CSV, JSON), and navigation (3D View) sit in one row with no grouping. | Cognitive load; accidental toggles after a scan already ran (changing them has no effect on completed results — not communicated). |

### 4.2 Session and state persistence

- **No `localStorage` / `sessionStorage` / cookie usage at all.** Nothing survives a refresh: not the last brand, not the toggles, not the scan.
- **No restore-on-load.** Even a completed scan is gone forever on refresh.
- **No "resume scan" path.** If a user closes the tab mid-scan, the job continues server-side and is then unreachable.
- **No undo for `New`**, which discards the current results.

### 4.3 Loading, empty, error and success states

Present and reasonable:

- Progress strip with `aria-live="polite"`, step text, counts, and a width-bound bar (`ProteusWorkbench.tsx:588-605`).
- `empty-state` for "Scanning domains…", "No domains match your filter.", "No domain selected." (lines 732, 734, 1002).
- Inline `scanError` in red (`line 727-730`).

Gaps:

| # | Gap |
|---|---|
| UX-08 | **No skeleton or shimmer states** for the dossier/map while `currentData` arrives — panes simply pop in. |
| UX-09 | **No retry affordance.** When `scanError` shows, the only recovery is re-running the scan. |
| UX-10 | **No global network/offline indicator.** A dropped proxy shows as a generic message. |
| UX-11 | **No success confirmation** beyond the results appearing; exports give no feedback other than a browser download. |
| UX-12 | **No timeout or progress ETA.** During a 12-second live scan the user sees a percentage but no estimate. |
| UX-13 | **No `ErrorBoundary`.** Any render exception blanks the entire app with no recovery path (`main.tsx` has none, no `componentDidCatch` in source). |
| UX-14 | **No React `StrictMode`**, so double-invoke bugs and effect-cleanup errors go undetected in development. |

### 4.4 Responsive design

Across ~2,500 lines of CSS there are only **five** media queries, of which just one is a real layout breakpoint:

```
workbench.css:2344  @media (max-width: 1020px)  → .wb-dashboard-screen { height:auto; min-height:100vh }
styles.css:293      @media (max-width: 860px)
workbench.css:1036,1053,1334  @media (min-width: 576px) → decorative card transforms
```

| # | Problem |
|---|---|
| UX-15 | **Desktop-first only.** The dashboard is a three-pane split (list · dossier · map) with fixed heights; there is no stacking strategy below ~1020 px. |
| UX-16 | **No touch targets or mobile navigation.** Tab row, filter popover, select dropdowns, and modal are desktop controls. |
| UX-17 | **The one breakpoint only relaxes height** — it does not reflow columns, collapse the map, or convert the top bar into a menu. |
| UX-18 | **Hero/3D scenes** assume pointer + large canvas; no small-viewport fallback strategy documented. |

**Verdict:** the product is a desktop analyst tool today. A mobile-responsive claim cannot be made.

### 4.5 Accessibility

Positives (verified):

- `role="tablist"` / `role="tab"` / `aria-selected` on the four view tabs (`ProteusWorkbench.tsx:484-521`).
- `aria-live="polite"` on the progress strip; `aria-label` on icon-only controls; `aria-hidden="true"` on decorative icons.
- `:focus-visible` outlines defined in `workbench.css:39-44`, `editorial.css:87-89`, `styles.css:288-289`.
- `prefers-reduced-motion` honored in both 3D scenes.
- Keyboard list navigation with Up/Down/Enter (`handleListKeyDown`).

Gaps:

| # | Gap |
|---|---|
| UX-19 | **Tabs lack `role="tabpanel"` / `aria-controls` linkage**, and focus is not moved when a view changes — screen-reader users get no announcement that the whole pane swapped. |
| UX-20 | **No skip link** to bypass the hero/3D sequence. |
| UX-21 | **No document-title updates per route** — `document.title` is never set in JS. |
| UX-22 | **Heading hierarchy is inconsistent** (`h2` launch title, `h3` view headings, `h1` only in legacy static markup). |
| UX-23 | **Color-only severity.** Tier badges do carry text labels (good), but the map legend and risk bars rely heavily on hue; contrast of `--text-mute #7c8596` on `--surface #101318` was not measured and is a likely AA risk. |
| UX-24 | **No `lang` attribute verification or landmark structure** beyond `<main>`; the 3D canvas has no text alternative. |

### 4.6 Visual consistency

| # | Problem | Evidence |
|---|---|---|
| UX-25 | **Two styling systems** (Tailwind reset vs custom tokens) produce a page background (`#0d0d0d`) different from the workbench background (`#07080A`). | `index.css:15` vs `workbench.css:4` |
| UX-26 | **43 inline `style={{}}` objects** bypass the token system for spacing, font size, and color. | `ProteusWorkbench.tsx:610-631`, `997-999`, `1007-1010` |
| UX-27 | **Typography not tokenized.** `index.css` declares `Poppins`; legacy static markup uses `var(--font-display)`. No type scale. | |
| UX-28 | **No spacing scale.** Ad-hoc values (`padding: '10px 24px'`, `gap: '8px 18px'`, `marginBottom: 18`) recur. | |
| UX-29 | **Monolithic components.** 1,194-line and 1,055-line TSX files make consistent spacing hard to enforce and review. | |

### 4.7 Trust, comprehension and unbacked claims

| # | Finding |
|---|---|
| UX-30 | **The marketing walkthrough advertises nonexistent capabilities**: `provenance: 'WATCHING 24/7'`, `label: 'Alert Speed', value: '< 1 hr'`, `detail: 'Takedown & Team Alert'`, `label: 'Prep Saved', value: '6.5 hrs'` (`scenario-data.js:304, 312, 330, 339`). None exist. This must be corrected before any external demonstration. |
| UX-31 | **Modeled numbers need in-context explanation.** The aggregate strip does say "modeled" and "Not a verified financial loss", which is good — but `triage_hours`, `exposure_low/high`, and `defensive_cost` have no tooltip or methodology link. |
| UX-32 | **Jargon is unexplained.** `tier`, `score`, `confidence_level`, `cohesion`, `infra_role`, `mutation_type`, `similarity_pct` appear without definitions or an info affordance. |
| UX-33 | **The OSINT view title — "Public Records & Threat Checks" — overstates what is shown.** The rows are fixture-derived conclusions plus *outbound links the user must click themselves*, not collected records. The `OFFLINE FIXTURE` tag is present but visually subordinate to the heading. |
| UX-34 | **"Live DNS" vs "Live Enrich" naming differs** between the launch screen (`Live Enrich`, line 414) and dashboard (`Live DNS`, line 534) for the same boolean. |

### 4.8 First-run experience

The default landing sequence is: 3D voxel hero with an autoplaying typing animation → intro band → scanner form below the fold. A visitor must scroll (or wait) to discover the actual product. There is no persistent CTA, no example-domain quick-fill, and no explanation of what a scan will produce or how long it takes.

**Priority ordering of UX problems:**

| Priority | Items | Rationale |
|---|---|---|
| **P0** | UX-30 (false claims), UX-13 (no error boundary), UX-02/4.2 (state loss), UX-04 (no 404) | Trust, stability, data loss |
| **P1** | UX-01 (no app shell), UX-15/16/17 (responsive), UX-08/09/10 (states), UX-19–21 (a11y), UX-31/32 (comprehension) | Blocks professional adoption |
| **P2** | UX-03, UX-05, UX-06, UX-07, UX-25–29, UX-33, UX-34, UX-4.8 | Polish and consolidation |

---

## 5. Missing Functionality

Grouped by the layer that must supply it.

### 5.1 Requires backend persistence (nothing exists today)

- Scan history and previous results
- Saved/monitored domain inventory
- Analysis history per domain; risk score over time
- Report library and export history
- Alert definitions and alert instances
- Monitoring schedules and the scheduler itself
- Usage metering (for plan limits)
- Audit log

### 5.2 Requires backend identity (nothing exists today)

- Registration, login, logout, session lifecycle
- Email verification and password reset (needs an email transport)
- Protected routes and server-side authorization
- Roles and permissions
- Organization creation, membership, invitations
- API keys and token issuance/revocation

### 5.3 Requires frontend-only work

- App shell, navigation, real routing, 404
- Responsive layout and mobile navigation
- Design tokens, removal of inline styles, type/spacing scales
- Error boundary, skeletons, retry/offline affordances
- Loading/empty/error/success state library
- Document titles, focus management, skip link
- URL-addressable view/filter/selection state
- Scan-state persistence across refresh
- Settings/profile screens (UI only; data needs §5.2)
- Dashboard layout (data needs §5.1)

### 5.4 Product gaps with no owner yet

- Notification delivery channels (email/webhook/Slack)
- Domain ownership verification
- Scheduled report delivery
- Data retention and deletion (privacy)
- Rate limiting and abuse prevention
- Multi-region / residency requirements (enterprise)

---

## 6. Proposed SaaS Architecture

### 6.1 Principles

1. **One backend.** FastAPI remains the only backend. No Node/Express service is introduced (consistent with `frontend/README.md:28`).
2. **The server owns authorization.** The frontend's route guards are convenience only. Every object access is verified server-side against the caller's identity and tenant.
3. **Provenance is non-negotiable.** Every rendered value keeps its fixture/live/synthetic/stale/unknown distinction (§3.3).
4. **Persistence before features.** No dashboard, monitoring, or reporting feature is scheduled before a database exists.
5. **Tenant-scoped by construction.** Every new query filters by `organization_id` from day one, even for single-user accounts.

### 6.2 Target layers

```
┌──────────────────────────────────────────────────────────────────┐
│  React SPA (Vite)                                                │
│  app shell · router · design tokens · state/query layer          │
│  route guards (UX only — never the security boundary)            │
└────────────────────────────┬─────────────────────────────────────┘
                             │ HTTPS, same-origin or explicit CORS
┌────────────────────────────▼─────────────────────────────────────┐
│  FastAPI — API layer                                             │
│  auth middleware (session/JWT verify) · tenant resolution        │
│  rate limiting · security headers · request validation           │
│  existing 9 routes (now authorized) + new account/domain routes  │
└───────┬───────────────────┬───────────────────┬──────────────────┘
        │                   │                   │
┌───────▼──────┐   ┌────────▼────────┐   ┌──────▼───────────────┐
│ Identity     │   │ Domain services │   │ Async workers        │
│ users,orgs,  │   │ scans, findings │   │ scan jobs, monitor   │
│ sessions,    │   │ monitoring,     │   │ scheduler, alerts,   │
│ roles, keys  │   │ reports, usage  │   │ enrichment (bounded) │
└───────┬──────┘   └────────┬────────┘   └──────┬───────────────┘
        │                   │                   │
┌───────▼───────────────────▼───────────────────▼──────────────────┐
│  Persistence (PostgreSQL or SQLite for MVP) + migrations         │
│  organizations · users · memberships · scans · findings ·         │
│  monitored_domains · alerts · reports · api_keys · audit_log     │
└──────────────────────────────────────────────────────────────────┘
```

### 6.3 Data model sketch (entities required by the proposed UI)

| Entity | Key fields | Enables |
|---|---|---|
| `organization` | id, name, slug, plan, created_at | Tenancy, billing anchor |
| `user` | id, email, password_hash, name, email_verified_at | Auth, profile |
| `membership` | user_id, organization_id, role | RBAC, invitations |
| `invitation` | org_id, email, role, token, expires_at | Team onboarding |
| `session` | id, user_id, expires_at, ip, ua | Logout, "sign out everywhere" |
| `scan` | id, org_id, created_by, brand, pass, options, status, progress, completed_at | History, dashboard, resume |
| `finding` | scan_id, org_id, domain, tier, score, status, facts, evidence | Inventory, history, diffing |
| `monitored_domain` | org_id, domain, added_by, interval, state, verified_at | Monitoring MVP |
| `alert` | org_id, monitored_domain_id, kind, severity, state, created_at | Alerts UI |
| `report` | org_id, scan_id, kind, format, storage_ref, created_at | Reports library |
| `api_key` | org_id, prefix, hash, scopes, last_used_at | API access tier |
| `usage_counter` | org_id, metric, period, value | Plan limits |
| `audit_log` | org_id, actor, action, target, at | Enterprise compliance |

> **Migration note:** the current in-memory `scan_jobs` must become a persisted `scan` row *before* multi-worker deployment, otherwise `--workers > 1` silently breaks status polling (each worker has its own dict). This is a latent bug independent of the SaaS roadmap.

### 6.4 State management direction

Today: ~40 local hooks in one component. Target:

- **Server state** (scan, findings, history) → a small typed query layer over `fetch`, built on the existing `api/normalize.ts` seam. Cache + refetch + cancellation replace the hand-rolled poller.
- **UI state** (tabs, filters, selection) → local, but **mirrored into the URL** so views are shareable and back/forward works.
- **Session state** (user, org, plan) → a single auth context consumed by the shell.

No global client store is required for MVP. Introduce one only if cross-tree writes become frequent.

---

## 7. Complete Frontend Sitemap

Legend: **MVP** = required for a commercially credible first release · **F2/F3** = later release · **BE** = needs new backend capability.

### 7.1 Public pages

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/` Home | Position product; lead into a scan | Anonymous | Hero, value props, sample scan CTA, capability matrix | none (static) | MVP |
| `/product` | What the platform actually does | Anonymous | Feature sections with **only real capabilities** | none | MVP |
| `/how-it-works` | Explain detection methodology | Anonymous | Existing 3D walkthrough **with corrected claims** (UX-30) | none | MVP |
| `/pricing` | Plans and limits | Anonymous | Plan comparison table | plan/limit config | MVP (copy only) |
| `/security` | Trust center: data handling, auth model | Anonymous/Enterprise | Static content | none | F2 |
| `/status` | Service health | All | Status indicators | health endpoint | F3 |
| `/terms`, `/privacy` | Legal | Anonymous | Static content | none | MVP |

### 7.2 Authentication pages

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/login` | Establish session | Anonymous | Email/password, SSO slot, error states | `POST /auth/login` | MVP |
| `/register` | Create account | Anonymous | Email/password, org name | `POST /auth/register` | MVP |
| `/verify-email` | Confirm address | New user | Token status + resend | `POST /auth/verify`, resend | MVP or deferred (§8) |
| `/forgot-password` | Request reset | Anonymous | Email form | `POST /auth/forgot` | MVP |
| `/reset-password` | Set new password | Token holder | Token + new password | `POST /auth/reset` | MVP |
| `/logout` | Terminate session | Authenticated | Confirm + redirect | `POST /auth/logout` | MVP |

### 7.3 Individual user dashboard

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/dashboard` | Home: what needs attention | Member | Recent scans, monitored-domain count, open alerts, risk distribution, recent findings, usage widget | scans, monitored_domains, alerts, usage | MVP (F2 for full set) |
| `/dashboard/activity` | Chronological feed | Member | Timeline of scans/alerts/changes | audit-ish activity feed | F2 |
| `/dashboard/usage` | Quota consumption | Member | Meters vs plan limits | usage counters | F2 |

**Only metrics with real backend support may be shown.** For MVP that is: scans run, findings by tier (from persisted scans), monitored domains, open alerts, quota used. "Risk score over time" and "threats blocked" are **not** available and must not be displayed.

### 7.4 Organization dashboard

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/org` | Org profile | Admin | Name, slug, plan | organization | F3 |
| `/org/members` | Team management | Admin | Member list, roles, invite form | membership, invitation | F3 |
| `/org/activity` | Org-wide audit | Admin | Filterable audit log | audit_log | F3 |
| `/org/usage` | Org quota & seats | Admin | Aggregated meters | usage, seats | F3 |

### 7.5 Domain intelligence

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/scan/new` | Launch a scan | Member | Brand input, options (Live Enrich, Inspect), progress | `POST /api/scan` + status | **exists today** as `/` launch |
| `/scan/{id}` | View one scan | Member | **Existing dashboard**, URL-addressable | scan + results (persisted) | MVP (needs persistence) |
| `/scan/{id}?view=&filter=&q=` | Shareable view state | Member | Same, with URL-synced tabs/filters | none extra | MVP |
| `/domains` | Cross-scan inventory | Member | Deduped domain table, sort, bulk actions | findings aggregated across scans | F2 |
| `/domains/{domain}` | Domain dossier over time | Member | Dossier + history + risk trend | finding history | F2 |
| `/scan/{id}/compare` | Diff two scans | Member | Side-by-side before/after | two persisted scans | F2 |

### 7.6 Monitoring and alerts

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/monitoring` | Manage monitored domains | Member | Add/remove, interval, status, last-checked | monitored_domains, scheduler | F2 |
| `/monitoring/{id}` | Single domain watch | Member | State, history, verification status | monitoring detail | F2 |
| `/alerts` | Alert inbox | Member | Severity-sorted list, acknowledge/mute | alerts | F2 |
| `/alerts/rules` | Notification preferences | Member | Channels, thresholds, quiet hours | preferences + delivery config | F2/F3 |

### 7.7 Reports

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/reports` | Report library | Member | List, type, date, download | reports | F2 |
| `/reports/new` | Generate a report | Member | Scope, format (PDF/CSV/JSON/MISP), preview | report generation | F2 |
| `/reports/{id}` | View/download | Member | Preview + export | report content | F2 |
| `/reports/ai` | AI-assisted narrative | Pro+ | Draft summary with **cited evidence and confidence**, human editable | LLM integration + evidence refs | F3 — must not fabricate |

### 7.8 Settings and account management

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/settings/profile` | Personal info | User | Name, email, avatar | user | MVP |
| `/settings/security` | Password, sessions, 2FA | User | Change password, active sessions list, sign out everywhere | session, password | MVP (2FA F3) |
| `/settings/notifications` | Channel preferences | User | Email/webhook toggles | preferences | F2 |
| `/settings/api-keys` | API access | Pro+ | Create/revoke, scopes, last used | api_keys | F3 |
| `/settings/billing` | Plan and invoices | Payer | Current plan, usage, invoices, change plan | billing provider | F3 |

### 7.9 Subscription and billing

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/billing/plan` | Current plan + upgrade | Payer | Tier comparison against actual usage | plan, usage | F3 |
| `/billing/payment` | Payment method | Payer | Provider-hosted fields only | payment provider | F3 |
| `/billing/invoices` | Invoice history | Payer | Table + PDF links | provider webhooks | F3 |

### 7.10 Administration

| Page | Purpose | User | Main UI | Backend data | Stage |
|---|---|---|---|---|---|
| `/admin/organizations` | Tenant oversight | Staff | Search, suspend, inspect | orgs | F3 |
| `/admin/users` | Account oversight | Staff | Search, impersonate-with-audit, disable | users | F3 |
| `/admin/jobs` | Scan/scheduler health | Staff | Queue depth, failures, retry | job metrics | F3 |
| `/admin/audit` | Staff action log | Staff | Filterable audit view | audit_log | F3 |

---

## 8. Authentication Architecture Recommendation

### 8.1 Evaluation of the existing architecture (required before choosing)

| Fact | Implication |
|---|---|
| No user model, no session store, no database anywhere in the backend | Any auth option requires **new persistence first** |
| Backend is a single-process FastAPI with in-memory `scan_jobs` | Stateless token auth is easy to *issue* but there is nowhere to record revocation, sessions, or password resets without a store |
| No email/SMTP configuration exists in `requirements.txt` | Email verification and password reset **require adding a transport** regardless of provider |
| `requirements.txt` is deliberately small (`fastapi`, `uvicorn`, `pydantic`, `pytest`, `dnspython`, `playwright`) | Adding an IdP SDK is a real dependency decision, not a free one |
| Existing authorization precedent is a manual allowlist check (`app.py:699-743`) | The team already understands object-ownership checks; that pattern scales to org scoping |
| Frontend has no HTTP client layer, no interceptors | Adding auth headers touches every `fetch`; a single client module must be introduced |

### 8.2 Options

**Option A — First-party authentication (FastAPI + local user store)**

- Implementation: `users` table, bcrypt/argon2 password hash, server-side session cookie (httpOnly, `SameSite=Lax`, `Secure`) or short-lived access token + refresh token; `POST /auth/*` routes; a `get_current_user` dependency; org membership resolved per request.
- Pros: zero external dependencies; one data model; full control over roles/tenancy; no vendor pricing or outage coupling; aligns with the "FastAPI is the only backend" constraint; the screenshot allowlist shows the codebase already does ownership checks correctly.
- Cons: **you own the hard parts** — brute-force lockout, reset-token entropy and expiry, session fixation, email deliverability, account enumeration resistance. Estimated security review burden is the main cost.

**Option B — External identity provider (Auth0 / Clerk / Keycloak / Supabase Auth / Firebase)**

- Implementation: redirect or embedded login, IdP-hosted pages for verify/reset, JWT validated in FastAPI middleware, user record mirrored locally keyed by IdP `sub`.
- Pros: password reset, email verification, MFA, social/SSO, and audit are solved on day one; fastest path to "secure enough"; enterprise SSO is available later for free.
- Cons: adds a runtime dependency and a second source of truth for identity; the app's *authorization* data (orgs, roles, scans) still lives locally, so you end up with two linked models anyway; vendor pricing at scale; a new environment secret; and the brief explicitly cautions against introducing a provider without evaluating this architecture — this evaluation says the backend has **no** existing integration point to reuse.

**Option C — Hybrid (recommended)**

- First-party session and authorization in FastAPI (Option A) for MVP.
- Design the login/registration UI behind a thin `authClient` interface so an external IdP can be slotted in later for enterprise SSO **without rewriting protected routes**.
- Use a transactional email provider only for verification/reset messages (the one piece genuinely worth outsourcing).

### 8.3 Recommendation

**Adopt Option C: first-party sessions in FastAPI for MVP, with an abstraction that permits later SSO.**

Rationale: the product's differentiating data (scans, findings, monitoring, orgs) must live in the local database regardless of who proves identity. Splitting identity to a vendor for MVP adds an environment dependency and a second user model without removing the need to build memberships, roles, and tenant scoping locally — which are the actual security-critical work. The cost of Option A is concentrated in password-reset and email-verification flows, which are well-trodden and can be reduced by deferring open self-service registration in favor of **invite-only** onboarding for the first release.

### 8.4 Non-negotiable invariants (apply to every option)

1. **The frontend is never the authorization boundary.** Hiding a button or a route is UX, not security.
2. **Every object read/write is scoped by `organization_id` derived from the verified session** — never from a request body, header, or query parameter.
3. **Uniform404 for unauthorized cross-tenant reads** where enumeration is a risk (the existing 403-vs-404 logic at `app.py:713-729` must be applied consistently, and the choice documented per route).
4. **`scan_id`, `domain`, `report_id`, `monitored_domain_id` are all treated as untrusted input** and re-authorized server-side.
5. **No secrets in the frontend bundle.** `vite.config.ts` already models this correctly with `PROTEUS_API_TARGET` deliberately not named `VITE_*` (`vite.config.ts:5-6`) — preserve that discipline.
6. **Rate limit authentication and scan creation** before launch. `POST /api/scan` currently spawns threads and optionally a browser with no throttle.

---

## 9. User and Organization Account Architecture

### 9.1 User

| Capability | MVP | Future |
|---|---|---|
| Email + password registration/login | ✅ | |
| Server-side sessions, logout, "sign out everywhere" | ✅ | |
| Profile (name, email) | ✅ | |
| Change password | ✅ | |
| Email verification | ⚠️ deferrable if invite-only | ✅ |
| Password reset via email | ✅ (or admin reset for invite-only MVP) | |
| Two-factor authentication | | ✅ |
| Social/SSO login | | ✅ (enterprise) |
| API keys | | ✅ (Pro+ tier) |

### 9.2 Organization

| Capability | MVP | Future |
|---|---|---|
| Organization created at registration (single-member org) | ✅ | |
| Organization as the tenant boundary for all data | ✅ | |
| Members list | ✅ (just the owner) | |
| Invitations by email | | ✅ |
| Roles: Owner / Admin / Analyst / Viewer | ✅ (Owner + Analyst minimum) | full matrix |
| Shared monitored domains and shared scans | ✅ (org-scoped by default) | |
| Org-level dashboard and usage rollup | | ✅ |
| SSO / SCIM provisioning | | ✅ |
| Custom roles, delegated admin | | ✅ |
| Billing entity per organization | | ✅ |

### 9.3 Roles (MVP subset)

| Role | Scan | View | Monitor | Manage members | Billing |
|---|---|---|---|---|---|
| Owner | ✅ | ✅ | ✅ | ✅ | ✅ |
| Analyst | ✅ | ✅ | ✅ | ❌ | ❌ |
| Viewer | ❌ | ✅ | ❌ | ❌ | ❌ |

Every one of these is enforced in FastAPI dependencies, not in React.

---

## 10. Commercial Product Experience

### 10.1 Plans (structure only — no prices invented)

| Plan | Positioning | Intended limits (to be configured, not hardcoded) |
|---|---|---|
| **Free** | Evaluate the detection engine | Very few scans per month, offline/fixture enrichment only, no monitoring, exports limited, single user |
| **Individual / Professional** | One analyst protecting one brand | Higher scan volume, live enrichment enabled, monitoring on a small domain set, full exports, CSV/JSON/MISP |
| **Business** | Team protecting a portfolio | Org seats, shared inventory, higher monitoring volume, alerting, report generation, API access |
| **Enterprise** | Regulated / large estate | SSO, SCIM, custom roles, audit log export, data retention controls, SLA, dedicated support |

Limit **metrics** to enumerate: scans per period, monitored domains, seats, live-enrichment quota, inspection quota, API requests, report generations, retention window, alert channels.

### 10.2 Premium feature candidates

| Feature | Justification for premium | MVP-demoable honestly? |
|---|---|---|
| Higher monitoring limits | Direct cost (scheduler + lookups) | ✅ once monitoring exists |
| Continuous monitoring | Ongoing infrastructure cost | ❌ not until a scheduler exists |
| Advanced / scheduled reporting | Generation cost + value | Partial — manual report generation only |
| AI-assisted threat analysis | Compute cost; highest perceived value | ⚠️ only if it cites real evidence and shows confidence; never free-form |
| Team collaboration | Seat-based value | ❌ not until orgs/memberships exist |
| API access | Integration value | ❌ not until API keys exist |
| Historical threat intelligence | Storage + query cost | ❌ not until persistence exists |
| Advanced notifications | Delivery cost | ❌ not until alerting exists |

**Honest MVP commercial surface:** a working scanner + exports + takedown workflow, a pricing page describing the tiers, and clearly-limited Free vs Professional behavior. **Not** demoable: monitoring, alerts, teams, API, AI reports — none may be shown as functional.

### 10.3 Critical caveat

The current 3D walkthrough presents several of the not-yet-built premium features as live behavior (`scenario-data.js:304, 312, 330, 339`). **Before any customer-facing demo, that content must be rewritten to describe only what ships**, or explicitly reframed as "roadmap." Selling against unimplemented capabilities is the single highest commercial risk identified in this audit.

---

## 11. Backend Dependencies

### 11.1 Endpoint gap analysis

| Proposed UI need | Existing endpoint | Gap |
|---|---|---|
| Login / register / logout / session | — | **New:** `/auth/*` + session store |
| Protected route data | — | **New:** `get_current_user` dependency on every route |
| Dashboard metrics | — | **New:** `/api/dashboard/summary` over persisted data |
| Scan history | — | **New:** `GET /api/scans?org_id=&limit=` + `scan` table |
| Resume/refresh a scan | `GET /api/scan/{id}/results` (in-memory only) | **Persist** scans; add ownership check |
| Domain inventory | — | **New:** `GET /api/domains` aggregated across scans |
| Domain history / risk trend | — | **New:** `GET /api/domains/{d}/history` |
| Monitoring CRUD | — | **New:** `/api/monitored-domains` + scheduler |
| Alerts list / acknowledge | — | **New:** `/api/alerts` + delivery |
| Report library / generate | — | **New:** `/api/reports` + storage |
| Settings / profile / password | — | **New:** `/api/me`, `/api/me/password` |
| API keys | — | **New:** `/api/api-keys` |
| Usage / plan | — | **New:** `/api/usage`, plan config |
| Billing | — | **New:** provider integration + webhooks |
| Org / members / invites | — | **New:** `/api/org/*` |
| Admin | — | **New:** `/api/admin/*` + staff roles |
| Existing 9 routes | ✅ | **Add authorization + rate limiting**; keep contracts |

### 11.2 Non-functional backend work required

- **Database + migrations** (and removal of reliance on in-memory `scan_jobs`).
- **Worker/scheduler** for monitoring (APScheduler or equivalent) and durable scan jobs — required before multi-worker deployment.
- **Rate limiting** on `POST /api/scan`, auth routes, and exports.
- **Security headers** (CSP, HSTS, X-Content-Type-Options, Referrer-Policy).
- **Audit logging** for auth, membership, and export actions.
- **Configurable live-enrichment budgets** (`LIVE_SCAN_BUDGET = 12.0`, `LIVE_DOMAIN_BUDGET = 3.0` in `core/resolver.py:34-35`) — today these are compile-time constants; a commercial tier needs them per-plan.
- **CORS policy** decision: today there is none, which works only because the Vite proxy makes the browser see one origin. If the SPA is ever served separately, an explicit allowlist is required.

---

## 12. Security Considerations

### 12.1 Current-state findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| SEC-01 | **Critical (post-persistence)** | No authentication or authorization on any route | No `Depends(...)` auth anywhere in `app.py` |
| SEC-02 | **High** | Object references are unauthenticated: any caller with a `scan_id` can read results, exports, and takedown text | `app.py:564-690` |
| SEC-03 | **High (post-persistence)** | In-memory `scan_jobs` will be shared across `--workers` incorrectly, and cross-tenant reads become trivial once persisted without org scoping | `app.py:131` |
| SEC-04 | **High** | No rate limiting on scan creation; each scan may spawn threads and a headless browser | `app.py:551` |
| SEC-05 | **Medium** | Dev server binds `0.0.0.0` with `allowedHosts: true` — reachable from the LAN | `vite.config.ts:56-58` |
| SEC-06 | **Medium** | No security headers (CSP, HSTS, X-Content-Type-Options) | No middleware configured |
| SEC-07 | **Medium** | No CORS configuration — correct today only because of the same-origin proxy; fragile under any deployment change | No `CORSMiddleware` |
| SEC-08 | **Medium** | Unvalidated brand input flows into scan work and outbound lookups | `POST /api/scan` schema allows arbitrary `brand` |
| SEC-09 | **Low** | Screenshot route is the *only* route with an ownership check — inconsistent security posture | `app.py:699-743` |
| SEC-10 | **Low** | Duplicate `/static` mount suggests accreted, lightly reviewed routing | `app.py:65` and `app.py:752` |
| SEC-11 | **Info** | No secrets are embedded in the frontend bundle (positive) | Verified in checkpoint 4 build report |
| SEC-12 | **Info** | `PROTEUS_API_TARGET` correctly excluded from `VITE_*` exposure (positive) | `vite.config.ts:5-6` |

### 12.2 Authorization boundaries for the proposed product

1. **Tenant boundary.** Every query filters by the caller's `organization_id` from the verified session. Request-supplied org/tenant identifiers are ignored.
2. **Membership boundary.** Role checks happen in FastAPI dependencies (`require_role("analyst")`), never in React.
3. **Resource boundary.** `scan`, `finding`, `monitored_domain`, `alert`, `report`, `api_key` all carry `org_id` and are fetched with it in the `WHERE` clause.
4. **Staff boundary.** `/api/admin/*` requires a separate staff claim; staff access is audited.
5. **Export boundary.** CSV/JSON/MISP/takedown/screenshot all re-authorize; they are the highest-risk exfiltration paths.
6. **Frontend guards are advisory.** Protected routes redirect for UX; the API still rejects.
7. **No security claims in marketing copy** that the implementation cannot substantiate (see UX-30).

### 12.3 Frontend-specific security posture

- Keep all API calls in a single client module so auth headers, error handling, and 401→login redirect are applied uniformly.
- Never store tokens in `localStorage` if a httpOnly cookie is available; if a token is used, keep it short-lived and refresh via a silent endpoint.
- Never render backend-provided HTML (`visible_text`, `brand_mentions`, report text) as `innerHTML`. Current code renders as text nodes — preserve this.
- Sanitize/validate any URL rendered as an `href` (OSINT deep links are currently constructed with `quote()` server-side — keep that).
- Do not log `scan_id`-scoped data to the console in production builds.

---

## 13. Prioritized Implementation Roadmap

> **Deviation from the suggested sequence, with justification.** The brief proposed Stage 3 (dashboard) before any persistence work. Because the backend has no database, "real user data" is impossible at that point. Persistence + identity are therefore inserted as an explicit foundation stage between frontend work and the dashboard. Stage 1 remains first because it is the only stage with zero backend dependency and it de-risks everything after it.

### Stage 1 — Frontend Foundation
**Complexity: Medium**

- **Objectives:** A credible application shell; predictable navigation; responsive desktop+tablet layout; consistent visual system; resilient error/loading states; shareable scan URLs.
- **Frontend changes:**
  - Introduce a real router (or extend the hand-rolled one) with **404**, document titles, and scroll restoration.
  - Add an application shell: persistent header, nav, user menu slot (disabled until Stage 2), content container.
  - Collapse `/demo` into `/how-it-works`; make `/scan/{id}` the canonical scan route; sync `view`, `filter`, `q`, `domain` into query params.
  - Persist launch preferences and last scan id so refresh restores context.
  - Add `ErrorBoundary` + `StrictMode`; add skeleton, retry, and offline states.
  - Extract design tokens (color, type scale, spacing scale); remove the 43 inline styles; decide Tailwind's role (adopt utilities *or* remove Tailwind) and make `index.css` and `workbench.css` share one background token.
  - Responsive: reflow the three-pane dashboard to a stacked layout ≤1020 px; add a mobile nav.
  - A11y: `role="tabpanel"`, focus management on view change, skip link, `document.title`, contrast audit.
  - **Rewrite `scenario-data.js` capability claims to match reality.**
  - Rename `Live Enrich`/`Live DNS` to one term.
- **Backend changes:** none.
- **Dependencies:** none.
- **Acceptance criteria:**
  - Deep link to `/scan/{id}?view=map&filter=high` restores the exact view after refresh.
  - Unknown URL renders a real 404 page.
  - A thrown render error shows a recovery UI, not a blank page.
  - Layout is usable at 1440 px, 1024 px, and 768 px with no horizontal scroll.
  - Zero inline `style={{}}` for color/spacing/type; one background token everywhere.
  - `npm run lint`, `npm test`, `npm run test:integration` all pass.
  - No capability claim in the walkthrough that the API cannot fulfill.

### Stage 2 — Identity & Persistence Foundation
**Complexity: High** *(backend-heavy; frontend is thin)*

- **Objectives:** A real database; real users; server-side authorization on every existing route.
- **Frontend changes:** login/register/forgot/reset pages; auth context; protected-route wrapper; 401 handling in the API client; profile + security settings pages.
- **Backend changes:** database + migrations; `user`, `organization`, `membership`, `session`, `scan` tables; persist scan jobs (retiring reliance on in-memory `scan_jobs`); `/auth/*` routes; `get_current_user` + org-scoping dependencies applied to all 9 existing routes; rate limiting; security headers.
- **Dependencies:** decision on DB (§14 D1) and auth approach (§14 D2).
- **Acceptance criteria:**
  - Unauthenticated access to any `/api/scan/*` returns 401.
  - User A cannot read User B's scan by `scan_id` (404/403 as specified).
  - Password reset works end-to-end (or admin-reset if invite-only).
  - A scan survives a backend restart and a browser refresh.
  - Rate limit returns 429 on scan flooding.
  - Backend test suite covers every authorization rule.

### Stage 3 — User Dashboard (real data)
**Complexity: Medium**

- **Objectives:** A dashboard that answers "what needs my attention?" using only persisted data.
- **Frontend changes:** dashboard shell, metric cards, recent-scans list, findings-by-tier distribution, monitored-domain count, open-alert count, usage meter (hidden until plans exist), empty states for zero-history users.
- **Backend changes:** `GET /api/dashboard/summary`; `GET /api/scans` (paginated); retention of scan results.
- **Dependencies:** Stage 2.
- **Acceptance criteria:** every displayed metric traces to a real query; no metric rendered when its source is null; empty states for new accounts; dashboard loads < 500 ms with 100 scans.

### Stage 4 — Domain Management & Monitoring
**Complexity: High**

- **Objectives:** Domains become first-class, persistent objects with history and watch state.
- **Frontend changes:** `/domains` inventory, `/domains/{d}` history view with risk-over-time chart, `/monitoring` CRUD, `/alerts` inbox, add-to-monitoring from the dossier.
- **Backend changes:** `monitored_domain` entity; scheduler; change detection reusing the existing drift logic (`core/intel.py:48-73`); `alert` entity and delivery; `GET /api/domains`, `/api/domains/{d}/history`, `/api/monitored-domains`, `/api/alerts`.
- **Dependencies:** Stage 2 (persistence), Stage 3.
- **Acceptance criteria:** adding a domain persists and appears after refresh; a genuine DNS change raises exactly one alert; alerts are org-scoped; scheduler survives restart; historical trend renders from stored observations only (never interpolated).

### Stage 5 — Reporting
**Complexity: Medium**

- **Objectives:** Repeatable, exportable, auditable reports.
- **Frontend changes:** `/reports` library, report builder with preview, export history; AI-assisted narrative view that shows cited evidence and confidence beside every claim.
- **Backend changes:** `report` entity + generation; storage; retention; optional LLM integration with strict grounding to finding evidence.
- **Dependencies:** Stage 3 (scans persisted), Stage 4 (for monitoring reports).
- **Acceptance criteria:** reports are reproducible from stored data; AI output shows citations and cannot introduce facts absent from evidence; downloads are authorized per org.

### Stage 6 — Organization & Commercial Features
**Complexity: High**

- **Objectives:** Teams, plans, limits, billing.
- **Frontend changes:** `/org/*`, invitations, roles UI, `/billing/*`, plan comparison against real usage, admin console.
- **Backend changes:** invitations, roles enforcement matrix, usage metering, plan limits (including per-plan live-enrichment budgets), billing provider + webhooks, audit log, `/api/admin/*`.
- **Dependencies:** Stage 2 (orgs), Stage 4 (the billable feature), billing provider decision (§14 D7).
- **Acceptance criteria:** role matrix enforced server-side for every mutating route; limit breaches return a clear 403/429 with upgrade path; seat changes take effect immediately; audit log records all admin actions; no billing claim on the marketing site that is not implemented.

### Complexity summary

| Stage | Complexity | Primary risk |
|---|---|---|
| 1 Frontend Foundation | Medium | Scope creep into backend-dependent features |
| 2 Identity & Persistence | **High** | Security correctness; migrating off in-memory jobs |
| 3 User Dashboard | Medium | Displaying metrics with no data source |
| 4 Domain Management & Monitoring | **High** | Scheduler reliability; alert noise |
| 5 Reporting | Medium | AI output accuracy and grounding |
| 6 Organization & Commercial | **High** | Billing correctness; RBAC enforcement coverage |

---

## 14. Critical Architectural Decisions Requiring Approval

| ID | Decision | Options | Recommendation | Why approval is needed |
|---|---|---|---|---|
| **D1** | Database | SQLite (MVP) vs PostgreSQL (day one) vs MySQL | **PostgreSQL if multi-worker/multi-tenant is certain; SQLite if single-node MVP** | Affects deployment, migrations, and every future query |
| **D2** | Authentication | First-party sessions vs external IdP vs hybrid | **First-party + SSO-ready abstraction (§8)** | Introduces a vendor dependency if changed later |
| **D3** | Registration model | Open self-service vs invite-only for MVP | **Invite-only for MVP** (removes email-verification dependency) | Determines whether email transport is required at launch |
| **D4** | Router | Keep hand-rolled pushState vs adopt a router library | **Adopt a router library** | New dependency; contradicts "no unnecessary dependencies" unless justified — justification: 404, dynamic params, nested layouts, and URL state are all required |
| **D5** | Styling direction | Adopt Tailwind utilities vs remove Tailwind and stay on custom CSS | **Remove Tailwind utilities, keep tokens; or commit fully to Tailwind** — not both | Two systems currently coexist with conflicting backgrounds |
| **D6** | Legacy UI retirement | Keep `/` serving legacy vs switch `/` to React with `/legacy` fallback | **Switch `/` to React in a dedicated checkpoint with parity testing** | Explicitly deferred in `frontend/README.md:32-34`; requires authorization |
| **D7** | Billing provider | Stripe vs Paddle/Lemon Squeezy vs manual | Deferred to Stage 6 | Commercial terms and tax handling |
| **D8** | Monitoring scheduler | In-process APScheduler vs separate worker vs external cron | **Separate worker process** | Affects reliability and multi-worker behavior |
| **D9** | AI-assisted reporting | Build vs vendor LLM API; data residency implications | Deferred to Stage 5 | Sending customer evidence to a third party is a policy decision |
| **D10** | Live-enrichment budgets per plan | Keep global constants vs per-plan config | **Per-plan config** | Currently hardcoded at `core/resolver.py:34-35` |
| **D11** | 3D hero retention | Keep as default landing vs move scanner above the fold | **Scanner primary, 3D as secondary "See how it works"** | Brand vs conversion trade-off |
| **D12** | Data retention | Retention window for scans/findings/screenshots | Required before GDPR/enterprise claims | Legal exposure |

---

## 15. Prioritized Feature Matrix

**Legend**
**Status:** 🟢 Already implemented · 🟡 Partially implemented · 🔴 Missing
**Backend:** ⬜ no backend change · 🟨 backend change required · 🟥 new subsystem required
**Stage:** where it lands per §13

| # | Feature | Status | Backend | Stage | Notes |
|---|---|---|---|---|---|
| 1 | Brand/domain scan launch | 🟢 | ⬜ | — | Working |
| 2 | Scan progress bar + polling | 🟢 | ⬜ | — | Fixed this session; 2–8 ms polls |
| 3 | Scan failure surfacing | 🟢 | ⬜ | — | `run_scan_job` wrapper |
| 4 | Findings list + search + 6 filters | 🟢 | ⬜ | — | |
| 5 | Keyboard navigation in list | 🟢 | ⬜ | — | |
| 6 | Risk tier / score display | 🟢 | ⬜ | — | Fixture→"Fixture / Modeled" |
| 7 | Confidence + per-finding impact | 🟢 | ⬜ | — | |
| 8 | Aggregate impact strip | 🟢 | ⬜ | — | Labeled "modeled" |
| 9 | Campaign clusters view | 🟢 | ⬜ | — | |
| 10 | Geo threat map | 🟢 | ⬜ | — | d3-geo + world-atlas |
| 11 | Live DNS enrichment | 🟢 | ⬜ | — | 12 s budget, bounded |
| 12 | Website inspection + screenshots | 🟢 | ⬜ | — | Local Playwright |
| 13 | Takedown report generation | 🟢 | ⬜ | — | |
| 14 | CSV / JSON / MISP export | 🟢 | ⬜ | — | |
| 15 | Provenance/freshness labeling | 🟢 | ⬜ | — | Core strength — protect |
| 16 | Dossier: Overview / Server & DNS | 🟢 | ⬜ | — | |
| 17 | Dossier: Brand Check (DNA) | 🟡 | ⬜ | — | Synthetic, honestly labeled |
| 18 | OSINT source matrix | 🟡 | 🟨 | 4 | Fixture-derived + deep links |
| 19 | Observed changes / drift | 🟡 | 🟨 | 4 | Needs persisted history |
| 20 | Historical timeline | 🟡 | 🟨 | 4 | Empty without live data |
| 21 | 3D hero / walkthrough | 🟢 | ⬜ | 1 | **Claims must be corrected** |
| 22 | App shell + persistent nav | 🔴 | ⬜ | 1 | |
| 23 | Real router + 404 | 🔴 | ⬜ | 1 | |
| 24 | URL-addressable view/filter state | 🔴 | ⬜ | 1 | |
| 25 | Scan state survives refresh | 🔴 | 🟨 | 1–2 | Needs persistence for full fix |
| 26 | Error boundary + crash recovery | 🔴 | ⬜ | 1 | |
| 27 | Skeleton / retry / offline states | 🔴 | ⬜ | 1 | |
| 28 | Responsive tablet/mobile layout | 🔴 | ⬜ | 1 | 1 breakpoint today |
| 29 | Design tokens; no inline styles | 🔴 | ⬜ | 1 | 43 inline styles |
| 30 | Light theme | 🔴 | ⬜ | 1/2 | Optional |
| 31 | A11y: tabpanels, focus, titles, contrast | 🔴 | ⬜ | 1 | |
| 32 | ESLint / component tests | 🔴 | ⬜ | 1 | Type-check only today |
| 33 | Authentication (login/register/logout) | 🔴 | 🟥 | 2 | |
| 34 | Password reset + email verification | 🔴 | 🟥 | 2 | Email transport needed |
| 35 | Protected routes + server authz | 🔴 | 🟥 | 2 | |
| 36 | Persistence (database) | 🔴 | 🟥 | 2 | In-memory today |
| 37 | Rate limiting + security headers | 🔴 | 🟥 | 2 | |
| 38 | User profile & security settings | 🔴 | 🟥 | 2 | |
| 39 | Dashboard with real metrics | 🔴 | 🟥 | 3 | |
| 40 | Scan history / list | 🔴 | 🟥 | 3 | |
| 41 | Domain inventory (cross-scan) | 🔴 | 🟥 | 4 | |
| 42 | Domain history + risk trend | 🔴 | 🟥 | 4 | |
| 43 | Monitoring (add/remove/schedule) | 🔴 | 🟥 | 4 | |
| 44 | Alerts inbox + delivery | 🔴 | 🟥 | 4 | |
| 45 | Domain ownership verification | 🔴 | 🟥 | 4 | |
| 46 | Report library + generation | 🔴 | 🟥 | 5 | |
| 47 | AI-assisted reporting | 🔴 | 🟥 | 5 | Must cite evidence |
| 48 | Organization accounts | 🔴 | 🟥 | 6 | |
| 49 | Team members + invitations | 🔴 | 🟥 | 6 | |
| 50 | Roles & permissions | 🔴 | 🟥 | 2 (base) / 6 (full) | Owner/Analyst/Viewer in MVP |
| 51 | Shared org inventory | 🔴 | 🟥 | 6 | |
| 52 | Usage limits / metering | 🔴 | 🟥 | 6 | |
| 53 | Subscription + billing UI | 🔴 | 🟥 | 6 | No prices invented here |
| 54 | API keys + public API | 🔴 | 🟥 | 6 | |
| 55 | Admin console | 🔴 | 🟥 | 6 | |
| 56 | SSO / SCIM | 🔴 | 🟥 | post-6 | Enterprise |
| 57 | Audit log export | 🔴 | 🟥 | post-6 | Enterprise |
| 58 | Status page | 🔴 | 🟥 | post-6 | |
| 59 | Multi-region / data residency | 🔴 | 🟥 | post-6 | Enterprise |

**Counts:** 🟢 16 · 🟡 5 · 🔴 38 · 🟥 (new subsystem) 27 · 🟨 (backend change) 3.

---

## 16. Final Recommendation

### What PROTEUS should look like as a complete product

> **A trustworthy domain-intelligence workspace that a security team logs into.**

Concretely:

1. **The front door is the product, not a spectacle.** A visitor lands on a clear statement of what PROTEUS detects, sees a domain input immediately available, and can run a scan without scrolling past an animation. The 3D sequence becomes an optional "See how it works" — and its content claims only what the product actually does.
2. **Every analyst has an account and an organization.** Scans, findings, monitored domains, alerts, and reports belong to an organization, survive refresh and restart, and are visible only to that organization's members. The server enforces this; the UI merely reflects it.
3. **The dashboard answers one question: what needs attention now?** Recent scans, open alerts, newly activated lookalike domains, and quota remaining — every number traceable to a real query, with honest empty states for a new account.
4. **Domains are durable objects, not scan by-products.** A domain enters the inventory once, accumulates history, and shows a genuine risk trend built only from stored observations.
5. **Monitoring and alerts are the commercial heart.** Continuous watch with change detection, an alert inbox, and notification channels — this is what converts a scanner into a subscription.
6. **Evidence discipline is the brand.** Fixture, live, synthetic, stale, and unknown remain visually distinct everywhere, including inside AI-generated narrative, which cites its evidence and shows confidence.
7. **Commercial surface matches reality.** Pricing tiers exist, limits are metered, and nothing on the marketing site promises 24/7 watching or sub-hour alerts until those features ship.

### The most logical first implementation stage

**Stage 1 — Frontend Foundation, followed immediately by Stage 2 — Identity & Persistence.**

Stage 1 first because it is the only stage with **zero backend dependency**, it fixes every P0 UX defect (false capability claims, no error boundary, state loss, no 404), and it creates the shell, routing, token system, and state model that every later stage builds inside. Doing it first means Stages 3–6 land in a structure that already exists rather than forcing a retrofit.

Stage 2 must follow before any dashboard work, because **there is no database**. The dashboard cannot show "real user data" until users and scans persist, and no route can be called protected until server-side authorization exists. Treating persistence as an invisible prerequisite is the most likely way this roadmap fails.

**Do not start with authentication UI alone** — without a user store it is a facade. **Do not start with the dashboard** — without persistence every metric is fictional. **Do not start with monitoring** — without a scheduler and stored history there is nothing to detect change against.

---

*End of analysis. No files outside this report were created or modified. No code, configuration, dependencies, or commits were changed. Awaiting approval before implementation.*
