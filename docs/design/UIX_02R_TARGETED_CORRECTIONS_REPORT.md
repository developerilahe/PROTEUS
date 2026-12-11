# UIX-02R — Targeted Application Shell Corrections Report

**Date:** 2026-12-11 · **Checkpoint:** UIX-02R (implementation) · **UIX-02 architecture preserved, no feature removed, no backend/deployment change.**

## 1. Issues, root causes, before/after

### §2 Standalone URL Check unstyled — FIXED (verified)
- **Root cause:** every evaluator rule lives in `proteus/workbench.css` scoped under `#proteus-workbench`. The standalone Tools page has no such ancestor, so computed styles were `display:block`, `border:0px`, button `background:none` (captured before-fix). The embedded investigation tab styled correctly, proving scope — not the component — was the defect.
- **Fix:** new `frontend/src/styles/url-risk.css` replicating the workbench declarations scoped to a new component-root class `.url-risk-evaluator` (added to the evaluator root; no logic/contract change). ID-scoped workbench rules still win when embedded (verified: embedded computed `flex/1px` unchanged), so both mounts now render identically. Also added `aria-invalid`/`aria-describedby` on the URL input and `role="alert"` + id on the error block; visible focus ring via `:focus-within` accent border + 1px shadow (verified `rgb(56,189,248)`).
- **Before/after:** `urlcheck-standalone-before-1440.png` → `urlcheck-standalone-after-1440.png`, `urlcheck-standalone-focus-1440.png`; embedded pair `urlcheck-embedded-before/after-1440.png`.

### §3 Duplicate AI entry points — FIXED (verified)
- **Root cause:** UIX-02 top-bar button forwarded DOM clicks to the floating widget's trigger — fragile, and both entry points were visible together.
- **Fix:** small shared bus `app/assistant/assistantBus.ts` (`requestAssistantOpen`/`onAssistantOpenRequest`, CustomEvent-based). The top-bar button now requests the panel via the bus (toggle); `ProteusBottomRightChat` subscribes and **suppresses its floating square while mounted inside `.app-shell`**, keeping it for any non-shell mount. API/conversation/persistence untouched. (First attempt used a `hideTrigger` prop from App.tsx; the pre-existing contract test `current-investigation.test.mjs` forbids props on that mount, so detection moved to a MutationObserver that disconnects once the shell appears — the chat mounts during ProtectedRoute session resolution, before `.app-shell` exists, which is why a mount-time query raced and lost. Verified after fix: `floatingTrigger:false`, panel opens/closes via top-bar on desktop and 390px.)
- **Evidence:** `ai-entry-topbar-after-1440.png` (panel open, no floating square).

### §4 Visual consistency — FIXED (targeted)
- Empty states: `.state-block` vertical padding 40px→24px (compact 32px→16px) in `shell.css` (Cases empty block measured 199px after).
- Primary-button glow removed: `.auth-submit` halo and `.wb-btn` outer glows (`0 0 24px/32px`) deleted in `auth.css`/`workbench.css`; drop shadows retained.
- Secondary text: `.quiet-note` 12.5px/`--text-mute` → 13px/`--text-dim`.
- Mobile domain wrapping: finding-row domains now wrap (`overflow-wrap:anywhere`) at ≤640px instead of clipping with ellipsis; dashboard recent-scan domains already wrapped.

### §5 Analyst language — FIXED (targeted)
- Monitoring scope paragraph moved into a collapsed "About monitoring scope" disclosure (text byte-identical, still rendered). Cases scope note already lived in an About disclosure (UIX-02). Overview/Reports/Settings copy reviewed — already plain; semantics of unavailable/disabled/not-collected/no-records distinctions untouched (empty-state kinds unchanged).

### §6 Count & identical-domain discrepancy — ROOT CAUSE TRACED; frontend defect found & fixed; data cause is fixture, backend correction proposed (not applied)
Traced end-to-end (API payloads captured live):
- **"1 finding" (Overview/History)** comes from `GET /api/scans` → `findings_count = scans.findings_so_far` (`persistence/routes.py:104`). The demo seeder hardcodes `findings_so_far=1, domains_total=1, generated_count=1, tier_counts={"WATCH":1}` (`scripts/create_demo_data.py:145,159`) while inserting **4** `scan_findings` rows.
- **"4 findings" (investigation)** is the live `GET /api/scan/{id}/results` payload length; the coverage line derives `generated = findings.length + discovery_candidates_total` (`ProteusWorkbench.tsx:570`) — faithful to the payload.
- **Identical domain names:** all four fixture findings share `candidate.domain = "acme-updates.example.test"` (pure ASCII — verified codepoints, not a Unicode confusable trick), differing by technique/tier/score (`create_demo_data.py:320-377`, `DEMO_DOMAIN` ×4). It is intentional fixture design: one domain, four evidence angles.
- **Confirmed frontend defect (fixed):** workbench selection was keyed by domain string only (`findings.find(f => f.domain === selectedDomain)`, row `isActive` by domain equality, keyboard nav by domain index). With duplicate domains, rows 2–4 could never be selected — the dossier always showed finding #1 (score 65) and **all four rows highlighted active**. Fix: position-aware selection key (`<domain>::<index into findings>`) via `indexOf` at every selection call site, object-identity row highlight, index-based keyboard navigation; domain-only flows (session restore, takedown modal) keep the existing fallback. **Verified in browser:** clicking row 3 → exactly 1 active row, dossier shows score **55 / Visual-Similarity** (previously stuck at 65/Homoglyph).
- **Proposed backend/fixture correction (separate, not applied):** in `create_demo_data.py`, set `findings_so_far`/`generated_count` from `len(findings_data)` (=4) and `tier_counts` from the actual findings (`{"WATCH":3,"LOW":1}`), or compute aggregates in `persistence/routes.py` from `scan_findings` row counts. No detection logic involved. Counts were **not** manipulated in the frontend, per brief.

### §7 Opaque report titles — FIXED (verified)
- Report metadata (`GET /api/reports`, `/{id}`) contains only a backend-generated title embedding the investigation UUID; no brand field exists in report or scan-status payloads. The scans list (`GET /api/scans`) does carry `scan_id → brand`. `ReportsPage` now maps investigation→brand from that existing endpoint: title cell shows the brand (e.g. `acme-updates.example.test` / "Investigation report") with report/investigation IDs preserved in the row `title` attribute, download filename, and routing. Fallback to the backend title when the scan isn't in the list — nothing fabricated.
- **Evidence:** `reports-after-1440.png` (before: "Investigation Report: 96aedad4-…").

## 2. Files changed (UIX-02R only)

New: `frontend/src/styles/url-risk.css`, `frontend/src/app/assistant/assistantBus.ts`, `frontend/tests/uix02r-corrections.test.mjs`, this report, `docs/design/uix02r/screenshots/*` (17 files).
Modified: `UrlRiskEvaluator.tsx` (root class, aria wiring), `index.css` (one import), `ProteusBottomRightChat.tsx` (bus subscription + in-shell trigger suppression via MutationObserver), `AppLayout.tsx` (bus call replacing DOM-click), `ProteusWorkbench.tsx` (position-aware selection), `ReportsPage.tsx` (brand titles), `MonitoringPage.tsx` (scope disclosure), `styles/shell.css` (state-block padding), `styles/app-pages.css` (quiet-note), `styles/auth.css` + `proteus/workbench.css` (glow removal, phone domain wrap), `tests/uix02-shell.test.mjs` (D7 assertion updated to the bus contract), `frontend/package.json` (test list).
Not touched: backend, detection, DB, deployment, landing/briefing/hero/specimen components, Threat Map, any dependencies.

## 3. Regression results

- Baseline (start of UIX-02R): 176 pass / 2 skipped (UIX-02 state).
- Final: **183 pass / 0 fail / 2 skipped** (`npm test`), including 7 new UIX-02R tests (evaluator scope both mounts, bus/in-shell suppression, selection disambiguation, visual tokens, monitoring disclosure, report titles). `tsc --noEmit`: exit 0. Production build: exit 0 (pre-existing chunk-size warning).
- One mid-flight failure was instructive and resolved without weakening tests: `current-investigation.test.mjs` asserts the chat mounts with no props; the first AI fix used a prop, so the implementation was changed to observer-based detection and the original test passes unmodified.
- Browser verification at 1440/1280/768/390: standalone + embedded URL Check styled (computed styles captured), selection fix live-verified, AI single-entry + toggle on desktop and mobile, drawer behavior, no horizontal overflow (`scrollWidth == innerWidth` at 390/768). Screenshot set in `docs/design/uix02r/screenshots/` incl. `landing-after-1440.png` / `briefing-after-1440.png` (hero, specimen, 7-phase briefing text identical to UIX-01/02 captures).

## 4. Working-tree preservation evidence

Non-destructive baseline before editing: `git stash create` commit `713f4f2048d5935aeec8c8c5096df4bb92c22cc9` + status/diff snapshots in `%TEMP%\opencode\uix02r-baseline\` (tree untouched, nothing staged/committed/reset). Post-work status: 260 entries = pre-existing WIP (255 at start) + the §2 files. No secrets/datasets/artifacts added to version control. Note: the pre-existing `:3000` dev-server process (PID 7272, not started by this task) exited during the session — the same periodic Vite deaths hit every instance started during verification; none of the `Stop-Process` calls targeted it (only self-started PIDs). Public-page verification was therefore done on the identical code via the `:3001` instance.

## 5. Feature preservation results

Landing/3D bust/briefing unchanged (DOM text + screenshots identical); Threat Map, all investigation tabs, AI conversations/persistence/contracts, monitoring/alerts, cases, Mail Shield, Research, org switching/permissions, all routes and API contracts intact. URL evaluator logic/endpoints untouched (styling + aria only). No dependencies added/removed.

## 6. Unresolved limitations

1. **Fixture aggregates (backend, proposed in §1/§6):** demo seed counts (`findings_so_far=1`) disagree with seeded finding rows (4). Frontend now surfaces both faithfully; fixing the seed/aggregate is a backend-side decision. Until then Overview will read "1 finding" for this demo scan while the investigation shows 4 rows — explained, not masked.
2. **URL Check submit flow** was not executed in-browser (brief prohibits initiating external collection for visual validation); loading/error/result rendering is verified by code + ARIA wiring and shared component reuse, not by a live submit.
3. **Floating AI square flash:** during session resolution on hard reload, the square can render for a few hundred ms before the shell detector suppresses it (chat mounts before `.app-shell` exists). Final state is correct; eliminating the flash needs the UIX-05 assistant rework.
4. Assets navigation remains deferred (UIX-03+), Monitoring tables and Organizations page unchanged per checkpoint scope.

## 7. Readiness for UIX-03

**Ready.** All seven correction items are implemented and browser-verified; the two non-frontend items (fixture aggregates) are precisely documented with a proposed correction. Stopping here as instructed — UIX-03 not started.
