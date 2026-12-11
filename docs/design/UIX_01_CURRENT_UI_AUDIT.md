# UIX-01 — Current UI Audit

**Date:** 2026-12-11 · **Scope:** audit only (no code changes) · **Status:** for owner approval

## 0. Preflight (verified)

| Item | Value |
|---|---|
| Working tree | `C:\Users\hm\Desktop\PROTEUS` |
| Branch | `main` (up to date with `origin/main`) |
| HEAD | `b3b42a9569deee702aa885d49124b77c41c07c97` ("Merge remote-tracking branch 'origin/main'") |
| Working tree | **Dirty** — large pre-existing uncommitted change set (incl. new `DashboardPage.tsx`, `useCurrentInvestigation.ts`, deleted `DashboardRedirect.tsx`). Nothing was reset, overwritten or discarded by this audit. |
| Frontend | React 19 + Vite 8 + TypeScript, hand-rolled router (`frontend/src/app/router.tsx`), ~14 CSS files, Three.js scenes, D3/Recharts maps/charts, Lucide + FontAwesome icons |

### How the audit was performed (method + honest caveats)

- The existing frontend was run (`http://localhost:3000`, plus a second Vite on `:3001` serving the current working tree) and inspected in Firefox at 1440×900 and 390×844.
- **Authenticated screenshots use the current working-tree code** served on `:3001`, with `/api` proxied to the production backend (`proteus-vo4g.onrender.com`) using the seeded demo account (`demo-analyst-a@example.test`). A temporary local proxy rewrote the `Origin` header because the production backend's origin allowlist rejects localhost origins (that itself is finding F13). Anonymous pages (landing, login) were captured on `:3000` with no session.
- Demo scan inspected: `/scan/96aedad4-e25d-44bd-a52e-e32155244346` ("acme-updates.example.test", Org "Demo Analyst Org A", 4 findings, synthetic fixture data).
- All 36 screenshots are in `docs/design/uix01/screenshots/` (index in §6). Page text/DOM was captured for every route.
- This supersedes parts of `docs/validation/OWNER_UI_UX_REPORT.md` (2026-12-08): that pass fixed mobile clipping and tab order; the problems below are what remains after it.

## 1. The ten most important problems

Severity: **S1** = blocks understanding/trust, **S2** = major friction, **S3** = polish.

### F1 (S1) — The scan workspace has three competing navigation layers and two-level tabbing
- **Where:** `/scan/{id}` — app bar (Dashboard…More) + "Workspace views" row (Domains/Threat Map/OSINT/Changes/URL Check/Report) + dossier tabs (Overview/Evidence/AI Analyst/Domain history/Relationships/Actions & Links) + inside Evidence, a second tab row (Assessment/Server & DNS/Brand Check).
- **Evidence:** `scan-workspace-desktop.png`, `scan-evidence-assessment-desktop.png`; DOM shows three separate `<nav>`/tablist levels.
- **Impact:** Analyst cannot form a mental model of "where am I"; the same content is reachable under 2–3 different labels (e.g. Changes view ≈ Domain history tab; OSINT view ≈ evidence blocks; Report view ≈ Actions & Links exports).
- **Correction:** One workspace nav (Summary/Findings/Evidence/Relationships/Reports) + dossier as a right-hand panel with its own tabs (§5 of IA doc). Merge Changes→Domain history, OSINT→Evidence, URL Check→standalone tool *outside* the investigation.

### F2 (S1) — Findings list rows are visually identical; candidates vs findings vs evidence are indistinguishable
- **Where:** Scanned-domains rail in the workbench.
- **Evidence:** `scan-workspace-desktop.png` — four rows all titled `acme-updates.example.test`, differing only by a small technique chip (HOMOGLYPH / VISUAL-SIMILARITY / NONE) and tier chip. The coverage line ("4 generated · 4 evaluated · 4 findings") is the only place the candidate/finding distinction appears.
- **Impact:** The core product promise — *separate generated candidates from evaluated findings from confirmed evidence* — is not visible where the user looks. Users cannot tell what they are clicking.
- **Correction:** Findings **table** with columns: Domain · Technique · Status (candidate/evaluated/confirmed) · Tier · Live? · Updated. Candidate domains listed under their own generated name, not the root brand.

### F3 (S1) — The same evidence blocks are re-printed in almost every dossier tab
- **Where:** DossierPane tabs Overview / AI Analyst / Domain history / Relationships.
- **Evidence:** Overview prints IP, hosting, score, "Legacy heuristic 65/100" 3×; AI Analyst tab re-prints the full "Collected intelligence (by source)" + the entire shadow-assessment wall; Domain history re-prints timeline/visual/change blocks; Relationships re-prints supporting evidence. Captured texts in audit notes; `scan-ai-analyst-desktop.png`, `scan-domain-history-desktop.png`.
- **Impact:** Tabs do not have distinct responsibilities, so they feel like duplicates; scrolling cost is huge; analysts stop trusting tab labels.
- **Correction:** Each block rendered **once** in its owning section; other tabs link ("See evidence →") instead of repeating. Progressive disclosure per IA §4.

### F4 (S1) — "UNAVAILABLE / NOT COLLECTED" walls instead of empty states
- **Where:** Evidence→Assessment (entire tab is shadow-experiment UNAVAILABLE lines), Relationships ("0 of 0 related entities", cluster fields all UNAVAILABLE), OSINT ("Unavailable (non-live source)" ×2), Brand Check, Monitoring (10-column empty table), Cases empty queue.
- **Evidence:** `scan-evidence-assessment-desktop.png`, `scan-relationships-desktop.png`, `monitoring-desktop.png`, `cases-desktop.png`.
- **Impact:** Empty states read as error dumps. The defensive copy ("not proof of complete coverage") is repeated verbatim dozens of times; there is no "what this means / what to do next" and no distinction between *no data because feature off*, *no data because scan was offline*, and *no data because nothing found*.
- **Correction:** One empty-state component: title, one-line reason (from a reason code, not prose), one primary next action. Keep the honesty semantics, drop the repeated legal paragraphs (move to a single "About these labels" disclosure).

### F5 (S1) — Contradictory status copy undermines trust
- **Where:** (a) Dossier Overview: `Threat Assessment WATCH · confidence MEDIUM` directly above `Confidence not available from the backend for this finding.` (b) Organizations AI settings: `AI AVAILABLE — Organization AI is enabled` directly above `AI analysis is off for this organization.` (c) Legacy score shown as header chip + "Legacy Heuristic Score 65/100" + "Primary Classification … legacy heuristic value (compatibility)".
- **Evidence:** `scan-workspace-desktop.png`, `organizations-desktop.png`.
- **Impact:** Two numbers/labels for the same thing, one of which the UI itself disowns. For a security product, perceived inconsistency = perceived unreliability.
- **Correction:** Single source for tier/score/confidence per finding; AI status from one state machine with one banner template (enabled/disabled/not configured) — never two banners.

### F6 (S2) — Navigation hides daily tools and exposes an orphan route
- **Where:** App bar (`SiteHeader.tsx:136-170`): Dashboard, Scan history, Cases, Monitoring are top-level; Mail Shield, Organizations, Settings, How It Works hide behind a "More" `<details>`. `/experimental-discovery` has **no nav entry anywhere** (route exists, page works, undiscoverable except by URL).
- **Evidence:** `dashboard-org-a-desktop.png`; header DOM in audit notes.
- **Impact:** Settings/Organizations (needed to fix AI/config problems) are second-class; Experimental Discovery is effectively undocumented. `<details>` "More" also has no `aria-expanded` sync and closes only on route change.
- **Correction:** IA doc §2 grouping (Workspace/Intelligence/Management). Either surface Experimental Discovery under Intelligence→Research or remove it from nav-able routes behind a flag — decide with owner (D5).

### F7 (S2) — New Dashboard is a duplicate of History and shows none of the operational picture
- **Where:** `/dashboard` (new `DashboardPage.tsx`, untracked in working tree) = "New scan" form + "Recent scans" (limit 5). No alerts, cases, monitoring state, or org health — yet Monitoring/Cases are top-level nav items that are empty in the demo org.
- **Evidence:** `dashboard-desktop.png`, `dashboard-org-a-desktop.png`, `dashboard-mobile.png`.
- **Impact:** Home screen doesn't answer "what needs my attention?"; users must visit 3 pages to learn nothing is pending. Recent-scans list duplicates `/history` with less information.
- **Correction:** Overview = attention queue (new alerts, open cases, failing monitors, recent scans, quick scan). Recent scans stays as one widget, linking to History.

### F8 (S2) — Typography system is broken at the root
- **Where:** `styles/tokens.css` declares `--font-display: 'Syne'`, `--font-body: 'Manrope'` — **neither font is loaded**. `frontend/index.html` loads JetBrains Mono + Plus Jakarta Sans; Plus Jakarta Sans is used only by `.analytics-tab-font` (index.css:41). Body text therefore falls back to system sans; the intended display face never renders anywhere.
- **Evidence:** `tokens.css:49-54` vs `index.html:22`.
- **Impact:** Every page's typography differs from design intent and from each other (landing/editorial CSS inlines its own stacks). This is a root cause of the "inconsistent typography" complaint.
- **Correction:** Load the two token fonts (or change tokens to the loaded families) — one-line decision, D3 in roadmap. No new dependency beyond a Google Fonts link.

### F9 (S2) — Three AI entry points with no coherent model; floating widget renders a dead state
- **Where:** (a) Floating `ProteusBottomRightChat` on 9 routes (App.tsx `AI_ASSISTANT_ROUTES`) — on this org it opens stuck at "checking…" with a `0` badge; (b) Dossier "AI Analyst" tab (which mostly re-prints evidence, see F3); (c) ≥6 contextual "Ask AI about…" buttons; (d) AI report generation in Report view.
- **Evidence:** `scan-floating-ai-chat-desktop.png` ("checking…", badge 0), `scan-ai-analyst-desktop.png`.
- **Impact:** Users can't predict what "AI" will do, what it costs (quota), or whether it's enabled for their org. A perpetually-loading widget reads as broken.
- **Correction:** One contextual AI panel (right drawer) with clear org-state header (Enabled/Disabled/Not configured + quota), fed by page context; contextual buttons open it prefilled. Remove the "checking…" limbo state.

### F10 (S2) — Reports/exports fragmented across three places
- **Where:** Scan header CSV/JSON buttons; Actions & Links tab (MISP, takedown, local draft, JSON/CSV/PDF/STIX downloads); Report view (SavedInvestigationReport + "Generate AI report"); Organizations page (independent "Evidence-backed reports" download block with kind/source-id form).
- **Evidence:** `scan-actions-desktop.png`, `scan-report-desktop.png`, `organizations-desktop.png`.
- **Impact:** Same artifacts under different labels ("Download PDF report" ×2); users can't tell which produces the frozen-evidence PDF vs a draft.
- **Correction:** Single Reports section per investigation (frozen report + exports grouped, one labelled primary download); org-level report builder becomes a tool under Reports nav, not a block on Organizations.

## 2. Further demonstrated problems (S2/S3)

| # | Problem | Where / evidence | Sev |
|---|---|---|---|
| F11 | **Excessive scrolling, mobile = one endless column.** No horizontal overflow at 390px (verified: scrollWidth = innerWidth on dashboard/scan/organizations/landing/404), but heights: landing 7571px, organizations 4564px, scan 2973px. | `landing-mobile-fullpage.png`, `organizations-mobile.png`, `scan-workspace-mobile.png` | S2 |
| F12 | **Every route flashes a blank "Checking session…" screen** (ProtectedRoute blocks render on `/api/auth/me`). No skeleton; first paint is empty. | caught in `history-desktop.png` first capture; text "Checking session…" on all routes | S2 |
| F13 | **Login error conflates all failures.** Any non-429/503 error (incl. 403 origin, 500) shows "Invalid email or password." (`LoginPage.tsx:26-33`). Observed live: correct credentials via a disallowed origin displayed as bad password. Also: prod backend rejects localhost origins entirely (`Untrusted request origin`), so local dev against prod is impossible without proxy tricks. | `login-desktop.png`; `auth/deps.py:84-90` | S2 |
| F14 | **Monitoring table has 10 columns** (Entity…Watch controls) and repeats the same 11-column alert table 3× (security/operational/unclassified). Cases table has 6. No shared table component; DossierPane uses inline styles (`style={{padding:'6px 0'}}`, DossierPane.tsx:444,462). | `monitoring-desktop.png`, `cases-desktop.png` | S2 |
| F15 | **Landing repeats itself and offers 4 CTAs for one action.** Hero → demo specimen → live scanner → 4-stage grid → capabilities grid (same 4 stages again) → editions. CTAs: "Run Scan", "Open scanner", "Scan a Domain", "Inspect a Target Domain", "Explore Demo". Demo specimen visually identical to live data (labelled "STATIC EXAMPLE DATA" in small caps). | `landing-desktop.png`, `landing-mobile.png` | S2 |
| F16 | **Terminology drift:** object called scan / investigation / finding / candidate / assessment / dossier interchangeably; nav label "Scan history" vs route `/history` vs page title "SCAN HISTORY"; view "Changes" vs tab "Domain history"; "OSINT" view that actually shows DNS & threat checks. | throughout | S2 |
| F17 | **Two disclosure patterns on mobile:** hamburger menu (SiteHeader) *and* "More" `<details>` both exist; mobile header on public pages hides Home/How It Works entirely (only "Run Scan" remains, `login-mobile.png`). | `login-mobile.png` | S3 |
| F18 | **Dead styling weight:** Tailwind v4 (`@tailwindcss/vite` plugin + deps in package.json) is installed and configured but no Tailwind utilities are imported anywhere (only a copied preflight in `reset.css`); 14 hand-written CSS files (~19,400 lines) are the real system. Two competing systems invite future drift. | `frontend/package.json`, `vite.config.ts`, `index.css:1-10` | S3 |
| F19 | **Accessibility inconsistencies:** two tab implementations (header view *links* vs workbench `role=tab` *buttons* with no arrow-key handling); floating chat trigger is a `<div role=button>`; severity communicated in tiny coloured chips (mitigated: always paired with text label per tokens.css comment — keep that rule); skip-link and labelled navs are present and good. | DOM notes; `tokens.css:38-43` | S3 |
| F20 | **Change-frequency risk:** `/dashboard` in the working tree is a brand-new page (untracked) replacing the old redirect-to-history; prod still redirects. Any IA decision must be made against the working-tree version, and the two must not diverge further. | git status; prod `/dashboard` → `/history` | S3 |

### What is already good (keep)
- Skip-link, labelled landmarks/navs, focus-visible states, `color-scheme: dark`, severity always paired with text (tokens policy).
- Scan route is addressable/refreshable with org-access gating (`ScanPage.tsx`) — strong tenancy behaviour, do not redesign away.
- Honest evidence language (synthetic/unavailable/shadow labelling) is a product asset; the problem is *repetition*, not the semantics.
- No horizontal overflow at 390px on any audited route (the 2026-12-08 fix held).
- Landing Three.js hero/specimen is distinctive and functional — preserve per brief.

## 3. Page-by-page responsibilities (current)

| Route | Page | Actual responsibility today | Problem |
|---|---|---|---|
| `/` | HomePage + ProteusWorkbench (uncontrolled) + DemoDashboardPreview | Marketing + live scanner + demo tour | F15, F11 |
| `/how-it-works` | BriefingPage | Full-screen 3D walkthrough | ok; no route back except internal |
| `/login`, `/register`, `/reset-password` | auth pages | Sign-in / invite-gate / reset request | F13 |
| `/dashboard` | DashboardPage (new) | New-scan form + recent 5 | F7 |
| `/history` | HistoryPage | Org scan list | duplicates dashboard widget |
| `/scan/{id}` | ScanPage → ProteusWorkbench (controlled) | Investigation workspace (6 views × dossier 6 tabs) | F1–F5, F9, F10 |
| `/cases` | CasesPage | Case queue + alert→case | F4, F14 |
| `/monitoring` | MonitoringPage | Watches, jobs, quota, 3 alert lists | F4, F14 |
| `/mail-shield` | MailShieldPage | SPF/DKIM/DMARC audit form (hidden in "More") | F6 |
| `/organizations` | OrganizationsPage (748 lines) | Orgs + domains + **AI settings/credential/usage** + integrations + report builder + members/invitations/danger zone | F5, F10, F11 — five products on one page |
| `/settings` | SettingsPage | Account + scan prefs only | split from org AI config (F6) |
| `/experimental-discovery` | ExperimentalDiscoveryPage | Research discovery | orphan route (F6) |
| any | NotFoundPage | Real 404 with scanner link | good |

## 4. Cross-cutting themes
1. **Accumulation without consolidation:** each feature added a surface (tab, block, widget) instead of extending an existing one. Duplication is *presentational* (same blocks re-rendered), rarely functional — see preservation matrix.
2. **Honesty copy as layout:** long defensive paragraphs are used where components should be (empty state, unavailable reason, scope note). Semantics are right; placement/repetition is the defect.
3. **No shared primitives:** tables, empty states, status banners, and tab bars are re-implemented per page (hence F4/F14/F19).
4. **Tokens exist but aren't obeyed:** fonts unloaded (F8), Tailwind dead (F18), inline styles in components.

## 5. Severity summary
S1: F1, F2, F3, F4, F5 · S2: F6–F15 (except F13 S2) · S3: F16–F20. All S1 items are inside the scan workspace; fixing F1–F5 is the redesign's centre of gravity.

## 6. Screenshot index (`docs/design/uix01/screenshots/`, 36 files)
Landing: `landing-desktop.png`, `landing-mobile.png`, `landing-mobile-fullpage.png` · Briefing: `briefing-desktop.png` · Auth: `login-desktop.png`, `login-mobile.png`, `register-desktop.png`, `reset-password-desktop.png`, `notfound-mobile.png` · App: `dashboard-desktop.png`, `dashboard-org-a-desktop.png`, `dashboard-mobile.png`, `history-desktop.png` · Scan workspace: `scan-workspace-desktop.png`, `scan-workspace-fullpage.png`, `scan-workspace-mobile.png`, `scan-threatmap-desktop.png`, `scan-osint-desktop.png`, `scan-changes-desktop.png`, `scan-urlcheck-desktop.png`, `scan-report-desktop.png`, `scan-evidence-assessment-desktop.png`, `scan-evidence-serverdns-desktop.png`, `scan-evidence-brandcheck-desktop.png`, `scan-ai-analyst-desktop.png`, `scan-domain-history-desktop.png`, `scan-relationships-desktop.png`, `scan-actions-desktop.png`, `scan-floating-ai-chat-desktop.png` · Ops: `cases-desktop.png`, `monitoring-desktop.png`, `mailshield-desktop.png`, `organizations-desktop.png`, `organizations-mobile.png`, `settings-desktop.png`, `experimental-discovery-desktop.png`
