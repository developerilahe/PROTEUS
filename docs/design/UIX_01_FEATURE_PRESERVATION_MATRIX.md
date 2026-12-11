# UIX-01 — Feature Preservation Matrix

**Purpose:** preservation contract for the redesign. Every existing feature is mapped to its current home and its approved future home. **No row may be dropped, merged away, or have its endpoint/auth semantics changed without owner sign-off recorded against that row.**

Disposition codes: **KEEP** (same route/component, restyle only) · **MOVE** (new home, same component/logic) · **MERGE-PRESENTATION** (same data rendered once instead of 2–3×; functionality identical) · **VERIFY** (apparently unmounted — confirm reachability before touching).

## 1. Public & auth

| Feature | Current route / component | Endpoint(s) | Future home | Disposition / risk |
|---|---|---|---|---|
| Landing page + Three.js marble-bust hero | `/` HomePage → ProteusVoxelHero, ScrollDepthStage | — | `/` unchanged | **KEEP.** Brief §8 mandates preservation. Risk: any CSS-token change (F8) affects hero; screenshot-diff before/after. |
| Demo specimen (static preview) | `/` DemoDashboardPreview | — (static) | `/` unchanged | **KEEP.** Must remain visually-labelled static data. |
| Landing live scanner embed | `/` ProteusWorkbench (uncontrolled mode) | POST `/api/scan` | `/` unchanged | **KEEP.** Uncontrolled workbench chrome (`wb-dash-topbar`, ProteusWorkbench.tsx:916) is a *second presentation* of the same workbench — do not delete while landing embeds it. |
| Landing sections (architecture/capabilities/editions) | `/` ProteusLandingSections incl. Stage2AnalyticsView | — | `/`, de-duplicated grid | **MERGE-PRESENTATION** (D6). Stage2AnalyticsView is live here — keep. |
| How-It-Works 3D briefing | `/how-it-works` BriefingPage | — | unchanged | **KEEP** |
| Sign in | `/login` LoginPage | POST `/api/auth/login`, GET `/api/auth/me` | unchanged; error copy fix only (F13) | **KEEP** |
| Invite-only registration gate | `/register` RegisterPage | POST `/api/auth/accept-invitation` (via auth.ts) | unchanged | **KEEP** |
| Password reset request/confirm | `/reset-password` ResetPasswordPage | POST `/api/auth/password-reset/request` · `/confirm` | unchanged | **KEEP** |
| Session + CSRF + sign-out | AuthProvider, sessionEvents, api/client.ts | `/api/auth/logout`, CSRF cookies | unchanged | **KEEP.** Redesign must not alter cookie/CSRF/origin handling. |

## 2. Organizations, tenancy, settings

| Feature | Current route / component | Endpoint(s) | Future home | Disposition / risk |
|---|---|---|---|---|
| Organization switcher | SiteHeader → OrganizationSwitcher (all app pages) | org list via organizations.ts | unchanged (app bar) | **KEEP.** Owner-approval D1. |
| Org list/create, rename, transfer ownership, deactivate | `/organizations` OrganizationsPage | orgs API (organizations.ts) | Management → Organization | **KEEP** (blocks move out, see below) |
| Members, invitations, accept-invitation | `/organizations` OrganizationsPage | orgs API | Management → Organization | **KEEP** |
| Protected domains + DNS ownership verification | `/organizations` DomainManagement block | domain_ownership API | Management → Organization **and** surfaced read-only on Assets | **MOVE (link, don't duplicate editor).** Risk: two editors diverging — one editor only. |
| Personal workspace semantics | OrganizationProvider (personal vs shared) | orgs API | unchanged | **KEEP.** Private-by-default copy preserved. |
| Org AI settings (mode/authorization, save) | `/organizations` OrganizationAiSettings (OrganizationSettingsPage.tsx) | `/api/organizations/{id}/ai/settings` | Management → Settings → "AI provider" section | **MOVE.** Risk: discoverability during transition — keep deep link redirects. |
| Org AI credential (write-only) | `/organizations` | `/api/organizations/{id}/ai/credential` | Settings → AI provider (same move) | **MOVE** |
| Org AI usage summary | `/organizations` | settings readback | Settings → AI provider | **MOVE** |
| Account + scan preferences | `/settings` SettingsPage | GET/PUT `/api/preferences` | Management → Settings (top section) | **KEEP** |
| SOC/report integrations (create disabled, destinations) | `/organizations` IntegrationSettings | integrations API | Settings → "Integrations" | **MOVE** |
| Integration delivery history | `/organizations` | integrations API | Settings → Integrations (history tab) | **MOVE** |

## 3. Scans & investigation workspace

| Feature | Current route / component | Endpoint(s) | Future home | Disposition / risk |
|---|---|---|---|---|
| Scan creation (pass, live lookups, website inspection) | DashboardPage form; workbench launch form; landing scanner | POST `/api/scan`, GET `/api/scan/{id}/status` | Overview widget + landing (unchanged calls) | **KEEP.** `buildScanRequest` semantics unchanged. |
| Scan polling + progress | ScanPage, ProteusWorkbench | `/status` poll, `/results` | unchanged | **KEEP** |
| Demo scan | `/scan/demo-example-com` (ScanPage special-case) | local fixture | unchanged | **KEEP** |
| Org-access gate before render | ScanPage (status 403/404 → message; org auto-align) | `/api/scan/{id}/status` | unchanged | **KEEP — security boundary. Do not simplify.** |
| Recent scans widget | DashboardPage (`/api/scans?limit=5`) | `/api/scans` | Overview widget | **KEEP** |
| Scan history list | `/history` HistoryPage | `/api/scans` | Workspace → Investigations (relabel) | **KEEP** (label only, D2) |
| Findings/domain list + search + filter | Workbench Domains view (`view-triage`) | results payload | Findings tab (table §6.3 IA) | **MOVE + restyle.** Risk: row identity (F2) — key by candidate id, not display name. |
| Detection coverage counts | Workbench coverage line | results payload (counts) | Findings header + investigation header | **MERGE-PRESENTATION** (one rendering) |
| Dossier Overview (fact grid, score, tier, signals, impact) | DossierPane `tab-overview` | results payload | Dossier default section | **MERGE-PRESENTATION** (de-dupe score ×3, F5) |
| Risk trend chart | RiskTrendChart (dossier overview) | `/api/scans?limit=24` + per-scan | Dossier Summary section | **KEEP** |
| Evidence: unified/shadow assessment (DIE-10) | DossierPane `tab-assessment` | operations readback | Evidence → "Assessment (experimental)" collapsed section | **MERGE-PRESENTATION.** Honesty labels preserved; all-UNAVAILABLE → one reason row (F4). |
| Evidence: Server & DNS / normalized intelligence | `tab-infra` | results/operations | Evidence → Infrastructure | **KEEP content, restyle as table** |
| Evidence: Brand Check (visual/behaviour DNA) | `tab-dna` | results payload | Evidence → Brand & visual | **KEEP** |
| Domain history + observed changes + change check | `tab-history`; view `view-history` (temporal) | temporal endpoints (`core/temporal/*`), durable observations | Evidence → History & changes (one section; "Run change check" action kept) | **MERGE-PRESENTATION** (two surfaces → one) |
| OSINT view (DNS/observation + threat intel evidence) | `view-osint` | results payload | Evidence → External checks | **MOVE** |
| Relationships (graph, list table, explanation, cluster) | DossierPane `tab-relationships` | `/api/ai/operations` readback | Relationships tab (graph/list toggle) | **MERGE-PRESENTATION + restyle.** Accessible list view retained (already good). |
| Threat Map (D3 geo, shared servers/clusters, server matrix) | `view-constellation` (WorldThreatMap/D3ThreatMap) | results payload | Relationships tab → Map sub-view | **MOVE.** D3 + Three scenes preserved; no map library change. |
| URL risk evaluator + recent inspections | `view-url-risk` UrlRiskEvaluator | POST `/api/inspect-url`, GET `/api/url-inspections` | Tools → URL Check page | **MOVE** (component unchanged) |
| Scan-level CSV/JSON export buttons | Workbench header (`exportActions`) | `/api/export/csv`, `/api/export/json` | Investigation header Export menu | **MERGE-PRESENTATION** (one export menu, F10) |
| Report view (saved report + generate AI report) | `view-report` SavedInvestigationReport | `/api/reports…`, `/api/ai/report-summary` | Reports tab | **MOVE** |
| Actions & Links: takedown notice, MISP JSON, local takedown draft | DossierPane `tab-osint`, TakedownModal | `/api/takedown/{domain}`, `/api/export/misp/{domain}`, local draft | Reports/response actions block + dossier header action | **KEEP all three actions; regroup only** |
| Evidence & report exports JSON/CSV/PDF/STIX | Actions & Links; ReportDownloads (IntegrationSettings.tsx) | org report download endpoint | Reports tab (single block) | **MERGE-PRESENTATION** |
| Screenshot retrieval | evidence views | `/api/screenshot/{scan}/{ref}` | unchanged | **KEEP** |
| Quick-lookup links | Actions & Links | external | Reports tab bottom | **KEEP** |

## 4. AI features

| Feature | Current route / component | Endpoint(s) | Future home | Disposition / risk |
|---|---|---|---|---|
| Floating AI chat (investigation-scoped) | ProteusBottomRightChat (9 routes) | `/api/ai/chat`, conversations CRUD, turns | **Contextual AI drawer** (§4 IA), mounted in app pages | **MOVE.** Highest-risk row: conversation persistence + citations must survive. The "checking…" state bug (F9) must be fixed in the move. |
| AI Analyst tab (explain, suggested questions, takedown draft prompt) | DossierPane `tab-ai`, DomainAiPanel | `/api/ai/explain-domain`, settings read | AI drawer (actions row + prefilled prompts) | **MOVE content, delete tab shell.** Its duplicated evidence dumps (F3) are *not* preserved — they live once in Evidence. |
| "Ask AI about…" contextual buttons (≥6) | DossierPane sections | drawer prefill | Evidence/Relationships/History sections → open drawer | **KEEP** (repointed) |
| AI assistant (legacy endpoint consumer) | FloatingAiAssistant.tsx | `/api/ai/assistant` | — | **VERIFY:** no importer found in src. Confirm unmounted before any deletion; deletion itself needs owner approval. |
| Standalone chat panel component | AIConversationPanel.tsx | `/api/ai/chat` | — | **VERIFY:** no importer found. Same rule. |
| Bottom-left chat | ProteusBottomLeftChat.tsx | `/api/chat` | — | **VERIFY:** no importer found. Same rule. |
| AI operations readbacks (relationships/assessment evidence) | DossierPane, lib/cases.ts `operations` | `/api/ai/operations` | unchanged calls from new sections | **KEEP** |
| AI report summary | SavedInvestigationReport | `/api/ai/report-summary` | Reports tab (unchanged action) | **KEEP** |
| Analytics launcher/view | AnalyticsLauncher.tsx → Stage2AnalyticsView | local | — | **VERIFY:** Launcher has no importer; Stage2AnalyticsView **is** mounted in landing sections — do not remove Stage2. |

## 5. Operations pages

| Feature | Current route / component | Endpoint(s) | Future home | Disposition / risk |
|---|---|---|---|---|
| Cases queue/filters/detail/comments/tasks/evidence/transitions/archive/activity | `/cases` CasesPage (+lib/cases.ts) | `/api/cases…` (16 routes) | Workspace → Cases (unchanged route) | **KEEP.** Table restyle only. |
| Alert → case linking | CasesPage + MonitoringPage | `/api/alerts/to-case` | unchanged (both entry points) | **KEEP**. Idempotency copy/semantics preserved. |
| Monitoring overview (global control, entities, jobs, quota, history) | `/monitoring` MonitoringPage | `/api/monitoring/overview`, `/health`, `/jobs`, `/history`, `/watchlist`, watches pause/resume | Workspace → Monitoring | **KEEP.** 10-col table → card rows on mobile (F14). |
| Alert inbox (security/operational/unclassified lists, acknowledge) | `/monitoring` MonitoringPage | `/api/monitoring/alerts`, `/acknowledge` | Workspace → Alerts (section of Monitoring phase 1) | **MERGE-PRESENTATION:** 3 tables → 1 inbox + category filter. Dedup/occurrence semantics unchanged. |
| Mail Shield audit | `/mail-shield` MailShieldPage | POST `/api/mail-shield/audit` | Tools (promoted from "More") | **MOVE nav only** |
| Experimental discovery (captured investigations, brands, detect, screenshots) | `/experimental-discovery` | `/api/experimental/discovery/…` | Intelligence → Research (badged) or flag-hidden | **KEEP route+page** (D5 decides nav visibility only) |
| Org-level evidence report builder (kind/source/format downloads) | `/organizations` block + ReportDownloads | report download endpoint | Intelligence → Reports (builder tool) | **MOVE component, keep endpoint + frozen-evidence semantics** |
| Reports list/detail/edit/PDF | SavedInvestigationReport + reports pages | `/api/reports`, `/api/reports/{id}`, `/pdf`, PATCH | Reports tab + Reports page | **KEEP** |

## 6. Cross-cutting contracts (no row, but binding)

- All existing backend contracts, CSRF/cookie/origin handling, `X-Organization-Id` scoping, and ScanPage org-access gating are **frozen** by this redesign.
- URL state for scan view/filter (`?view=`, `?filter=`) keeps working; *new* tab values are additive aliases, old values keep resolving (redirect-map in code, not server).
- Existing frontend tests (159, per OWNER report) must pass after each phase; screenshot-diff on landing/briefing is the visual regression gate.
- Severity chips always pair colour + text (tokens.css policy) — preserved in the new Chip primitive.
