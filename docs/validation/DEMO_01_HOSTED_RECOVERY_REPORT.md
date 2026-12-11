# DEMO-01 — Critical Hosted Application Recovery: Acceptance Report

**Date:** 2026-12-11 · **Deployed application commits:** `5a511ad2` (asset-serving fix) + `ef0471c8` (canonical build base), pushed to `origin/main`; Render redeployed automatically (Dockerfile `COPY .` serves the committed `static/`; no build step or migration runs at deploy).
**Expenditure: $0.** No migrations, reseeding, schema or data changes (hosted DB remains at head `0025`; the only hosted DB writes were the §7 credential rotation). New AI inferences: **0**.

## Verdict: **PASS** — hosted application renders and functions; correct asset responses verified server-side and in-browser.

## 1. Root cause (confirmed by reproduction, pre-deploy)

| Request | Status | Content-Type | Size | Actual format |
|---|---:|---|---:|---|
| `GET /` | 200 | text/html | 1,405 | SPA shell referencing `/assets/index-BGIImfw8.js` |
| `GET /assets/index-BGIImfw8.js` | 200 | **text/html** | 1,405 | HTML shell (SPA fallback) — **defect** |
| `GET /assets/index-BCjIsjj2.css` | 200 | **text/html** | 1,405 | HTML shell — **defect** |
| `GET /static/assets/index-BGIImfw8.js` | 200 | text/javascript | 2,907,950 | real bundle (already served correctly) |
| `GET /api/nonexistent` | 404 | application/json | 22 | correct JSON 404 |

Cause: pre-UIX deploys built with base `/static/` matching the backend's only mount; the UIX-FINAL rebuild used Vite's default `/assets/` base, and the SPA fallback returned the shell for asset paths. Every visitor got a blank page. This was **not** a browser-cache issue (UIX-FINAL's earlier diagnosis is corrected in §6).

## 2. Reviewed changes (complete pushed diff: 10 files)

- `app.py`: mount `/assets` → `static/assets` when present (compatibility for any stale cached shell referencing the old path — justified because such shells exist in long-lived caches); SPA fallback now excludes `assets/` so missing assets 404 as JSON.
- `static/index.html`: rebuilt shell referencing the one canonical path `/static/assets/…`.
- `frontend/package.json`: `"build": "vite build --base=/static/"` — the canonical base now comes from the normal production build command (`npm run build`, also what CI runs), not a manual one-off flag. This is the permanence fix.
- `tests/test_static_asset_serving.py`: 4 tests — shell asset refs exist on disk, refs are served as JS/CSS (never HTML), missing asset paths 404, and the build script carries the canonical base.
- DEMO-FINAL report/runbook/funnel artifacts (docs only).
Fully reviewed against Vite config, FastAPI mounts, the SPA fallback, and the Dockerfile (no deploy-time frontend build; committed `static/` is the production artifact, so the committed shell + build-script pin are the correct permanence points). No unrelated working-tree changes were included (push was commits only; the 213 pre-existing dirty entries remain untouched locally).

## 3. Hosted asset validation (post-deploy, server-side)

| Request | Status | Content-Type | Size | Hash vs release artifact |
|---|---:|---|---:|---|
| `GET /` | 200 | text/html | 1,419 | identical modulo CRLF→LF |
| `GET /static/assets/index-BGIImfw8.js` | 200 | text/javascript | 2,907,950 | SHA-256 `08e3b5e3…301f8` **identical** |
| `GET /static/assets/index-BCjIsjj2.css` | 200 | text/css | 300,735 | SHA-256 `eec56b18…5642` **identical** |
| `GET /static/favicon.ico` | 200 | image/vnd.microsoft.icon | 411,234 | — |
| `GET /assets/index-BGIImfw8.js` (compat mount) | 200 | text/javascript | 2,907,950 | identical |
| `GET /assets/definitely-missing.js`, `/static/assets/definitely-missing.js` | 404 | application/json | 22 | never SPA HTML |
| `GET /dashboard`, `/cases` (direct nav) | 200 | text/html | 1,419 | SPA shell |
| `GET /api/nonexistent` | 404 | application/json | 22 | unchanged |
| `GET /health/live` | 200 | application/json | 35 | unchanged |

Asset surface audit: the production build emits only JS + CSS + favicon (Google Fonts are external); no `/src/assets/` references exist in source, and the 3D bust is procedural inside the JS bundle (canvas verified in-browser).

## 4. Fresh-profile browser acceptance (hosted)

Method note: the automation Firefox profile is long-lived and held a stale pre-fix shell in cache; loads used unique cache-busting URLs so the browser fetched the fresh server HTML/JS (performance API confirms the new bundle decoded at full 2,907,950 bytes). A plain `/cases` direct navigation afterwards also rendered the new shell. A truly empty profile was not available in this harness; the server-side evidence in §3 is profile-independent, and all in-browser checks below ran against the deployed bundle.

| Check | Result |
|---|---|
| Landing renders; Three.js canvas present; wordmark animation cycles (PROTEUS → DECEPTION frames captured) | ✅ `hosted-landing-1440.png`, `hosted-briefing-1440.png` |
| Interactive briefing/specimen scroll lifecycle (Threat Map globe section) | ✅ `hosted-briefing-end-1440.png` |
| Sign-out → sign-in (explicit form submission) → dashboard | ✅ |
| Dashboard renders; organization switching personal → Demo Analyst Org A (2 open cases, 1 monitored entity, 4 priority findings) | ✅ `hosted-dashboard-org-a-1440.png` |
| Existing investigation opens (`96aedad4…`, 4 findings); Evidence sub-tabs render | ✅ `hosted-investigation-1440.png` |
| Saved AI Analyst assessment restores with "reopened without new inference" line | ✅ `hosted-ai-analyst-restored-1440.png` |
| Assistant conversation restores (investigation-scoped, 2 turns) | ✅ `hosted-assistant-restored-1440.png` |
| Reports list renders; **Download PDF via UI** completes; extracted text shows brand title `acme-updates.example.test — Investigation Report` | ✅ `hosted-reports-1440.png`, `report-downloaded-ui.pdf` |
| Cases page (2 cases incl. DEMO-FINAL case) | ✅ `hosted-cases-1440.png` |
| Monitoring page (entity listed, global DISABLED stated honestly); `#alert-inbox` deep link resolves to the inbox | ✅ `hosted-monitoring-1440.png` |
| Assets page (monitored entity, ownership "Not registered") | ✅ `hosted-assets-1440.png` |
| Direct navigation + refresh on authenticated routes (`/cases` plain URL) | ✅ |
| Mobile 390px: no horizontal overflow (`scrollWidth == innerWidth`), hamburger opens full nav | ✅ `hosted-dashboard-mobile-390.png`, `hosted-mobile-nav-open-390.png` |

Console capture is not configured in this browser harness (`get_firefox_output` reports no capture), so console-error verification is limited to: no failed page/API loads were observed across all flows (every screen rendered server data), and the performance entries show the bundle executing. Recorded as a remaining limitation, not a pass claim.

## 5. Regression results

- `tests/test_static_asset_serving.py` (4) + DIE-12 routing + cp91c2 intelligence: **29 passed, 1 skipped**.
- Frontend suite: **218 pass / 0 fail / 2 skipped** (pre-existing proxy-live skips).
- TypeScript: `npm run lint` (`tsc --noEmit`) exit 0. Production build via the canonical `npm run build` exit 0; generated HTML refs inspected (only `/static/assets/…` + external fonts).
- No tests weakened; one test added (build-base pin).

## 6. Documentation corrections and credential rotation (§7)

- `docs/design/UIX_FINAL_INTEGRATION_AND_DEPLOYMENT_REPORT.md`: dated DEMO-01 correction addendum appended (original text preserved) — the "poisoned cache" diagnosis and the misleading bundle-verification claim are explicitly retracted; root cause and fix references substituted.
- `docs/design/UIX_FINAL_PRESENTATION_RUNBOOK.md`: warm-up note corrected; hardcoded demo password removed (now "owner-held").
- `docs/peep/PEEP_05_DEMO_RUNBOOK.md`: hardcoded password removed. `DEMO_FINAL_*` reports already contained the correct server-side diagnosis and no password literal.
- **Hosted demo credentials rotated** through the authorized DB account workflow (Argon2id hash generated locally with the app's own `auth.passwords.hash_password`; transactional update of both `demo-analyst-a` and `demo-analyst-b`, 31 existing sessions revoked). Verification: new password login **200**, old password login **401**. The replacement password is **not printed here**; it is stored only in the owner-local file `C:\Users\hm\AppData\Local\Temp\opencode\demo01-rotated-credentials.txt`. Local disposable seeders keep their own seed password by design.
- Note: scrubbing removes literals from maintained docs; git history still contains the old value, which is precisely why rotation (not just scrubbing) was performed.

## 7. CI status

Not queryable from this environment (private repo; unauthenticated Actions API returns 404; no `gh` CLI/token available). **CI is therefore not claimed as passed.** All CI-equivalent local commands (frontend tests/lint/build, backend suites above) pass.

## 8. Remaining limitations

1. Browser console capture unavailable in this harness (see §4 method note); a truly-empty-profile load could not be run — mitigated by cache-busted fresh fetches + profile-independent server evidence.
2. CI green/red status remains unobservable from here.
3. Compatibility `/assets` mount is retained for stale cached shells; canonical path is `/static/` and new builds only emit that.
4. Out of scope per instructions (DEMO-02): report-content defects, duplicate-domain presentation, alert quality, evidence-integration problems; detection budgets/scoring untouched.
