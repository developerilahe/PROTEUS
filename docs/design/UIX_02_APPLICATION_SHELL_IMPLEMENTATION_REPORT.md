# UIX-02 — Application Shell & Design System Implementation Report

**Date:** 2026-12-11 · **Checkpoint:** UIX-02 (implementation, not design-only)
**Baseline:** `main` @ `b3b42a9569deee702aa885d49124b77c41c07c97`, dirty tree preserved (see §7).

## 1. Implementation summary

The authenticated top-bar navigation is replaced by a persistent left sidebar shell on every authenticated route:

- **Persistent desktop sidebar** (240px expanded / 68px icon-only collapsed, persisted in `localStorage`), with grouped navigation, active-route indicators, organization switcher, and an account footer (name/email + sign-out).
- **Compact contextual top bar** (60px): mobile menu button, breadcrumb (`PROTEUS / <section>`), and a reserved **AI assistant** entry point (D7) that drives the existing floating assistant — no parallel chat.
- **Mobile/tablet drawer**: same nav content in an overlay dialog; closes on Escape, overlay click, close button, and on navigation.
- **Scan workspace views row** (Domains/Threat Map/OSINT/Changes/URL Check/Report) preserved verbatim under the top bar on `/scan/{id}`; the workbench itself is untouched.
- **Dashboard renamed to Overview** (D2): route `/dashboard` unchanged, nav label and `document.title` now "Overview".
- The legacy top-bar **"More" menu is eliminated** — all its destinations (Mail Shield, Organizations, Settings) plus How-It-Works access (public header/landing) have accessible locations. `SiteHeader` component is retained unused-by-AppLayout (public variant), per "do not remove components this checkpoint".
- **Two thin new pages** so every nav item is real: `/reports` (list over existing `GET /api/reports`, blob PDF download mirroring `ReportDownloads`) and `/tools/url-check` (existing `UrlRiskEvaluator` mounted standalone; same endpoints). **Alerts** nav item deep-links to the existing monitoring alert inbox (`/monitoring#alert-inbox` + hash-scroll). **Assets is deferred** (no aggregating page yet; URLs/endpoints exist separately under Organization/Monitoring) — listed in Remaining Limitations, no dead link created.

### Final navigation hierarchy
```
WORKSPACE     Overview /dashboard · Investigations /history · Cases /cases
              Monitoring /monitoring · Alerts /monitoring#alert-inbox
INTELLIGENCE  Reports /reports · Research (Experimental) /experimental-discovery
TOOLS         URL Check /tools/url-check · Mail Shield /mail-shield
MANAGEMENT    Organization /organizations · Settings /settings
```

## 2. Design tokens & shared components

**Tokens** (`styles/tokens.css`, appended `:root` block; public palette untouched): `--app-bg #0B0E12`, `--app-sidebar #101419`, `--app-surface #141A21`, `--app-elevated #1B222C`, `--app-border #27313B`, `--app-text #E2E8F0`, `--app-text-dim #94A3B8` (AA on surface), `--app-accent #38BDF8`, `--app-font` (Plus Jakarta Sans), sidebar/topbar metrics. D3 verified: Plus Jakarta Sans is loaded by `index.html` (Google Fonts, `display=swap`) and is **not** bundled locally (no font files in repo); authenticated scope consumes the already-loaded family — `document.fonts`/computed style confirmed `Plus Jakarta Sans` in browser. JetBrains Mono (`--font-data`) untouched for technical values; public Syne/Manrope declarations untouched.

**Shell CSS** (`styles/app-shell.css`, imported last, everything scoped under `.app-shell`): grid shell, sidebar states, top bar, drawer, primitive styles, breakpoints (drawer ≤1024px, phone ≤640px), `:focus-visible` indicators, `prefers-reduced-motion` guard. Public pages render no `.app-shell` ancestor.

**Shared components:**
- `app/ui/primitives.tsx` (new): `PageHeader` (title/description/actions + collapsed "About this workspace" note), `Section`, `Button` (primary/secondary/ghost/danger), `DataTable`, `StatusChip` (tone + mandatory text label), `StatusBanner`, `Tabs` (link-based, matching existing URL-state pattern), `Drawer` (dialog semantics, Escape close).
- `app/ui/states.tsx` (extended, backwards-compatible): `EmptyState` gains `kind` (`no-records | not-configured | disabled | not-collected | unavailable | error | forbidden`) with canonical captions and a collapsed **Details** disclosure for technical explanations (meaning preserved: missing evidence is never rendered as a clean result); `LoadingSkeleton` added over the existing `Skeleton`. `ErrorState` unchanged.
- Applied as first examples: **Dashboard** (PageHeader/Section/EmptyState/LoadingSkeleton/ErrorState/StatusBanner) and **Cases** (PageHeader, Section, DataTable, StatusChip tones, EmptyState with the original `CASE_NONE_RECORDED` text preserved in Details). ProtectedRoute loading now renders the skeleton instead of a blank screen (sr-only "Checking session…" retained for the DIE-09C contract test).

## 3. Before / after screenshots

All in `docs/design/uix02/screenshots/` (19 files). Before: `before-dashboard-1440.png`, `before-landing-1440.png` (copied from UIX-01 baseline).
After: `dashboard-1440-expanded.png`, `dashboard-1440-collapsed.png` (68px verified), `dashboard-1440-org-a.png` (org switch in sidebar), `dashboard-1280.png`, `dashboard-390.png`, `mobile-drawer-390.png` (Escape-close verified), `cases-1440.png`, `cases-768.png`, `cases-390.png`, `monitoring-1440.png`, `monitoring-alerts-anchor-1440.png` (Alerts deep-link), `settings-1440.png`, `reports-1440.png` (real report row + PDF action), `urlcheck-1440.png`, `scan-workspace-1440.png` (views row + workbench intact), `landing-1440-after.png`, `briefing-1440-after.png` (public site unchanged).

Verified live: sidebar 240px→68px collapse with `localStorage` persistence; active indicator follows route (incl. hash-aware Monitoring vs Alerts); org switch re-scopes Dashboard data; drawer opens/closes (button, Escape, navigation); no page-level horizontal overflow (`scrollWidth == innerWidth` at 1440/1280/768/390 on dashboard, cases, monitoring, settings, scan).

## 4. Changed files (UIX-02 only)

New: `frontend/src/app/layouts/AppSidebar.tsx`, `frontend/src/app/ui/primitives.tsx`, `frontend/src/styles/app-shell.css`, `frontend/src/app/pages/ReportsPage.tsx`, `frontend/src/app/pages/UrlCheckPage.tsx`, `frontend/tests/uix02-shell.test.mjs`, this report + screenshots.
Modified: `AppLayout.tsx` (rewritten shell), `router.tsx` (additive routes/titles, `Link title` prop), `App.tsx` (route cases), `tokens.css` (appended palette), `index.css` (one import), `ui/states.tsx` (EmptyState kinds + LoadingSkeleton), `DashboardPage.tsx` (primitives; file was pre-existing untracked WIP — edits additive), `CasesPage.tsx` (primitives), `MonitoringPage.tsx` (`#alert-inbox` anchor + scroll effect), `ProtectedRoute.tsx` (skeleton), `frontend/package.json` (test list).
Not touched: backend, database, deployment, landing/briefing components, workbench/dossier/threat-map code, `SiteHeader` (retained), any apparently-unused components or dependencies.

## 5. Feature preservation results (vs UIX-01 matrix)

All routes preserved incl. `/scan/{id}` org-access gate, scan view/filter URL state, floating AI assistant (still mounted on the same 9 routes + reports/url-check), conversations, Threat Map/Landing workbench dual chrome, Cases/Monitoring full logic, Mail Shield, Experimental Discovery (now nav-visible, badged — D5), Organization/Settings bodies unchanged (AI settings/integrations/reports **not** relocated, per §6 of the brief; only the Reports *list* is new, reading the existing endpoint). No endpoint, permission, or tenancy behaviour changed. Pre-existing frontend tests all pass unweakened.

## 6. Test & build results

- Baseline (before changes): 160 pass / 2 skipped (pre-existing proxy-live skips), `tsc` clean.
- After: **176 pass / 2 skipped / 0 fail** (`npm test`), including **16 new UIX-02 tests** (`tests/uix02-shell.test.mjs`): nav model/no-dead-links, active indicators, collapse persistence, drawer Escape/navigation close, org switcher presence, auth-gated account block, route preservation, public/auth separation, More-menu elimination, scan views row, D7 AI entry, tokens, typography scoping, Dashboard/Cases primitive adoption, empty-state kinds, Reports/URL-Check page wiring, focus/skip-link.
- `npm run lint` (`tsc --noEmit`): exit 0. `npm run build`: exit 0 (pre-existing chunk-size warning only).

## 7. Working-tree preservation evidence

Preflight recorded 242 `git status` entries at HEAD `b3b42a9`. Non-destructive baseline created **before** any edit: `git stash create` commit `4e0c8b75d4ceeda430d6eb90947638ef9249aa7c` (tracked WIP snapshot; working tree untouched, stash list unchanged), plus `tracked-diff.patch`, `git-status.txt`, `untracked.txt` under `C:\Users\hm\AppData\Local\Temp\opencode\uix02-baseline\`. Nothing was staged, committed, stashed, reset, or discarded; no secrets/datasets/artifacts were added to version control (baseline lives outside the repo). Post-work `git status` shows exactly the pre-existing WIP set plus the §4 files. Overlap note: `DashboardPage.tsx` was already untracked WIP — UIX-02 edited it in place additively (no conflict encountered); `SiteHeader.tsx`, `shell.css`, `app-pages.css` (pre-modified) were **not** edited in UIX-02.

## 8. Remaining limitations

1. **Assets nav deferred** — no aggregating page exists; protected domains stay under Organization, watches under Monitoring. No dead link was created.
2. **Alerts is a deep link** to the monitoring inbox section, not a standalone inbox page (UIX-04 territory); hash-scroll verified working.
3. **Collapsed sidebar hides the org switcher** (icon-only has no select) — expand or use mobile drawer to switch organizations.
4. **Top-bar AI button** drives the existing floating chat by activating its trigger (D7 bridge until the UIX-05 drawer); if the floating widget is ever unmounted first, the button becomes inert — flagged for UIX-05.
5. **Dashboard content** is layout-only (per brief); operational Overview widgets are UIX-03.
6. **Monitoring tables** (10-column entities, triple alert tables) and the Organizations mega-page are unchanged — later checkpoints.
7. Font loading still depends on Google Fonts (no local font files in repo); offline builds fall back to system sans in the shell as elsewhere.

## 9. Readiness for UIX-03

Ready. The shell drops new pages in via `AppSidebar` nav groups + `AppLayout` (already used by every authenticated route), the primitive set covers the Overview widgets, and the preservation matrix remains the contract. Suggested UIX-03 order: Overview attention widgets (existing endpoints only) → Assets aggregation decision → monitoring table/card work.
