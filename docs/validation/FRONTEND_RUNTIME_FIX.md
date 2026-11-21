# Frontend Runtime Fix — Dashboard Unusable

**Date:** 2026-11-21
**File:** `static/app.js`
**Scope:** three independent frontend runtime defects, unrelated to Stage 2A/2B. Minimal fixes only; no API, scoring, architecture, or design changes.

## Symptom

Opening the dashboard showed only the static shell: the Execute button did nothing, no findings rendered, and the browser console reported a parse error. The backend (`uvicorn app:app --port 8000`) returned HTTP 200 for `/`, `/static/app.js`, `/static/styles.css`, `/openapi.json`, and scans completed normally through the API (262 candidates → 262 findings), so the fault was entirely client-side.

## Defects

| ID | Defect | Effect |
|---|---|---|
| JS-001 | The DNS-tab branch of the dossier template opened a template literal (`${live ? liveDnsRows(live) : \``) but never closed it. | `SyntaxError: Missing } in template expression` at `static/app.js:491`; the entire script failed to parse, so no handler was ever attached. |
| JS-002 | Six call sites used `String.prototype.title()` (a Python-ism) on the technique label. | After fixing JS-001: `TypeError: ...title is not a function` during `renderTriageList`. |
| JS-003 | The renderers read `f.domain`, but findings expose the domain at `f.candidate.domain`. | After fixing JS-002: `TypeError: Cannot read properties of undefined (reading 'replace')` in `highlightConfusables(f.domain)`. |

## Fixes

1. Closed the template literal in the DNS tab (`\`}`) so the file parses.
2. Added a small `titleCase(value)` helper and replaced the six `.title()` calls with it.
3. Added `normalizeFindings(data)`, called after `/api/scan/{id}/results` is fetched, setting `f.domain = f.candidate.domain` when absent. The API contract is unchanged.

## Verification

- `node --check static/app.js` → exit 0.
- Headless Chromium against the running app (`http://127.0.0.1:8000/`, viewport 1440×900):
  - page load HTTP 200, title `PROTEUS - Threat Intel`;
  - Execute clicked → POST `/api/scan` → status poll → results;
  - **262 findings rendered** (`.finding-row`), KPI bar populated (`TOTAL CANDIDATES 262`, `LIVE THREATS 14`), dossier drawer populated for the first finding;
  - **zero** `pageerror` events, **zero** console errors, **zero** failed requests.
- Before the fixes the same harness recorded the `SyntaxError` (page unusable) and then the two `TypeError`s.

## Notes

- This work is not part of Stage 2A or Stage 2B validation and is committed separately.
- No live external testing was performed; only the local dashboard was exercised.
