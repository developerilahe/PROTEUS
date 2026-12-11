# UIX-04 — Assets, Organization Management and Operational Workflows Report

**Date:** 2026-12-11 · **Baseline:** UIX-03 complete (`main` @ `b3b42a9`, dirty tree preserved; pre-work snapshot `git stash create` = `b28b6d2e…` in `%TEMP%\opencode\uix04-baseline\`; 262 status entries at start → 266 after, delta = UIX-04 files only). Not deployed, not pushed.

## 1. Outstanding UIX-03 corrections (§2)

### Dashboard metric semantics — FIXED
- Chart renamed **Detection activity → Investigation activity** (it plots scan `created_at`, not detection timestamps).
- Pagination honesty: scans fetch is capped at 100; when `next_offset` is present the widget now states counts cover "the first 100 saved investigations". Cases fetch raised to `?limit=100` (API max). Unavailable states unchanged (never partial-as-total).

### Seeder aggregates — VERIFIED on a disposable local database
Disposable PostgreSQL 18 cluster in WSL (`/tmp/uix04pg`, port 55440) + full Alembic migration to head (68 tables; required creating the migration role set locally: `proteus_owner/app/maint/operator`, cp5 fn-owners, `neondb_owner`). Ran corrected `scripts/create_demo_data.py` end-to-end. Independently confirmed via SQL:
- Scan A: `findings_so_far=4`, `generated_count=4`, `tier_counts={"WATCH":3,"LOW":1}`, `domains_total=1` — matches 4 `scan_findings` rows for 1 distinct domain.
- Scan B: 3 findings. Totals: **7 finding records, 1 distinct domain, 9 embedded evidence observations** (payloads; `evidence_observations` table itself is unused by the seeder).
- One defect in my own UIX-03 seeder edit was caught by this run (`:param::jsonb` mixing broke SQLAlchemy binding) and fixed to `CAST(:param AS jsonb)` in all three seeders — exactly why executable verification mattered.
- **Production was not touched.** Remediation for already-seeded hosted rows (runbook, NOT executed): rerun the corrected seeder, or `UPDATE scans/scan_summaries` with counts recomputed from `scan_findings` exactly as `setup_demo_data.py` now does.

### Case creation — EXECUTED end-to-end in an isolated synthetic organization
Created org "UIX-04 Verification (synthetic)" (`9300a7ad…`) via API, switched context in the browser, then:
- **Browser form submission** (title/priority) → case created, queue refreshed, detail auto-opened.
- **Persistence:** survived full page reload/navigation (2 cases in queue after refresh).
- **Duplicate submission:** API replay with same `Idempotency-Key` → `409`, no duplicate record (2 total incl. probe).
- **Validation:** missing title → `422`; empty-title submit blocked client-side.
- **Investigation linkage:** in Demo Org A, created "UIX-04 verification — linked investigation (synthetic)" via the UI investigation select. First render exposed a real readback gap: linkage persists as `source_investigation_id`, but the UI only rendered `investigations[]`. Fixed frontend (`CaseDto.source_*` fields + synthesized linked row) — detail now shows the linked investigation as a navigable `/scan/{id}` link, verified in browser. (Additive demo record only; synthetic org was deactivated after verification — records retained per deactivation semantics, context correctly fell back to personal workspace.)
- Alert→case: existing workflow preserved; selects now populate from real alerts/cases when loaded, manual reference fallback when not (demo orgs currently have 0 alerts, so no live alert-link was executed — documented, workflow unchanged).

### AI regression — VERIFIED (one bounded inference, persisted)
- Availability transitions: `checking…` → `investigation assistant` (Org A, restored conversation with citations) → `no investigation open` (synthetic org after org switch) — all truthful, no fabricated response.
- **One bounded inference executed** in Org A against the synthetic-evidence investigation: new user turn persisted and a new assistant turn persisted server-side (conversation turns 4–5, read back via API). UI delivery through the local audit proxy chain lagged (panel stayed in "Thinking…" during the observation window); closing/reopening the panel restored the full conversation including the new answer. Blocker documented: response *delivery* through Vite→audit-proxy buffering, not inference or persistence. Broader assistant work remains UIX-05.

## 2. Protected Assets workspace (§3–§4)

**Models reused (no second registry):** `ProtectedDomain` (domain-ownership API) is the canonical protected-asset record; monitoring watchlist entities (`/api/monitoring/overview`) are the monitored-asset source; scans/cases/alerts matched by brand/domain/entity.

**Field → source map**

| Field | Source |
|---|---|
| Asset name / primary domain | `ProtectedDomain.normalized_domain`; watch `entity`/`brand` for watch-only assets |
| Additional domains | All other `ProtectedDomain` rows (each is its own asset row; scope shown in detail) |
| Ownership verification | `verification_status/method/verified_at/last_checked_at` (chip + detail facts) |
| Reference profile | Watch `reference_profile_id` (detail; "Not configured" when absent) |
| Monitoring status | `watchedEntityState` + global activation override (distinct DISABLED/PAUSED/UNAVAILABLE) |
| Most recent investigation | Latest matching scan (`brand == asset`), linked |
| Investigation/finding counts | Matching scans; findings = API `findings_count` sum, labelled "recorded" |
| Cases / alerts | Cases matched by `domain`/`entity`/`entities[]`; alerts by `entity` (deduped inbox) |

Detail panel (`?asset=` deep-linkable): verification facts, monitoring facts (last/next/profile), investigations list, cases links (`/cases?case=`), alert count → inbox, actions: **Start investigation** (`/dashboard?brand=` prefill — additive URL param), View monitoring, View reports, Domain verification. Candidates explicitly excluded (copy + design). Populated state demonstrated in the synthetic org (registered `acme.example.com`, verification `UNKNOWN`, watch created via canonical `POST /api/monitoring/watchlists`); empty state demonstrated in demo orgs. Note: frontend constant `MONITORING_ENDPOINTS.watchlist` points at singular `/watchlist` (405) — unused by UI; canonical plural endpoint documented here, constant left untouched to avoid churn.

## 3. Organization management (§5)

Tabbed sections on the existing page — **Overview | Protected assets | Members & invitations | Configuration** — with all panels kept mounted (`hidden`) so DomainManagement/AI/integrations form state survives tab switches. Creation, switching, rename, members, invitations, transfer, danger zone, accept-invitation all preserved in place; nothing relocated between routes. Known pre-existing contradictory AI-settings copy ("AI AVAILABLE" vs "AI analysis is off") remains inside `OrganizationSettingsPage` — untouched per scope, flagged for a later checkpoint.

## 4. Monitoring & Alerts (§6, §8)

- Entities table: 10 cols → **6** (Entity, Status, Last, Next, Configuration▸details, Watch controls). Interval/scope/profile/collection/limits moved into a per-row collapsed Configuration disclosure (content preserved). Entity names link to Assets detail when domain-shaped. Controls unchanged (disabled-state semantics intact).
- Mobile (≤640px): entity rows become labelled cards (`data-label` fields) — verified at 390px with a populated watch; no horizontal overflow.
- Alerts: category filter (All/Security/Operational/Unclassified) over the existing three tables; unread/acknowledged counts from the deduped inbox; case-linking per row preserved; anchor deep-link verified (scrollY 1241). No severity column added — the row model carries no severity field (kind/state only), documented rather than invented.

## 5. Operational workflow integration (§7) — browser-verified

| Flow | Result |
|---|---|
| Asset → investigation | Assets detail lists investigations; Start investigation prefills Dashboard scan form (`?brand=`) |
| Investigation → case | Create-case with investigation select (demo org, linked case created + persisted) |
| Alert → case | Existing workflow intact; selects populate when alerts exist (0 alerts in demo orgs — fallback inputs shown) |
| Case → linked investigation | Fixed rendering of `source_investigation_id`; navigable link verified |
| Investigation → report | Report view + exports unchanged |
| Report → investigation | Reports list "Open investigation" (UIX-02) verified earlier, unchanged |

## 6. Files changed

New: `frontend/src/app/pages/AssetsPage.tsx`, `frontend/tests/uix04-assets-operations.test.mjs`, this report, `docs/design/uix04/screenshots/` (19 files).
Modified: `AppSidebar.tsx` (Assets nav), `router.tsx` + `App.tsx` (`/assets` route), `DashboardPage.tsx` (activity rename, truncation note, limit=100 cases, `?brand=` prefill), `CasesPage.tsx` (create form, record selects, disclosures, source-investigation rendering), `lib/cases.ts` (`source_*` fields), `OrganizationsPage.tsx` (tabs), `MonitoringPage.tsx` (entities restructure, alert filter), `styles/app-shell.css` (dashboard facts, entities cards), `frontend/package.json` (test list), `tests/uix02-shell.test.mjs` + `uix03-workspace.test.mjs` (assertions updated to renamed Assets/activity — intent preserved), `scripts/create_demo_data.py`, `scripts/setup_live_demo.py`, `scripts/setup_demo_data.py` (canonical counts + CAST fix).
No runtime backend/API/detection/deployment changes.

## 7. Test results

- Frontend: **200 pass / 0 fail / 2 skipped** (192 baseline + 8 UIX-04); `tsc --noEmit` exit 0; production build exit 0.
- Backend: seeders `py_compile` clean (WSL) + **executed against disposable Postgres with SQL-verified counts** (§1); `test_die12_monitoring` 21 passed (WSL pytest). No runtime backend code changed.
- Browser workflows executed (not just rendered): synthetic-org creation → case create/refresh/duplicate-409/validation-422 → linked case in demo org → domain+watch registration → Assets populated/detail → AI inference + restore + org-switch states. Responsive: 1440/1280/768/390 checked, no horizontal overflow.

## 8. Feature preservation evidence

Landing/3D bust/briefing: untouched components, verified live in UIX-03 pass and unchanged since. Threat Map/OSINT/Changes/URL Check/AI Analyst/Relationships/Domain History/Reports/Mail Shield/Research: routes, tabs, endpoints intact (no diffs to those components this checkpoint except dossier disclosures from UIX-03). Org isolation: all new fetches org-scoped; synthetic-org data never leaked into demo org views and vice versa (verified by switching). Synthetic org deactivated post-verification; linked demo case remains as a labelled synthetic record.

## 9. Remaining blockers / unsupported

1. Hosted demo aggregates reconcile only on reseed (procedure documented; not executed against production by design).
2. `MONITORING_ENDPOINTS.watchlist` (singular) is a dead constant — canonical is `/monitoring/watchlists`; no UI uses it today.
3. AI response *delivery* lagged through the local proxy chain (persistence/readback verified; direct-to-backend delivery is UIX-05 polish, incl. the brief floating-square flash during session resolution).
4. Alert→case live execution needs a populated alert inbox (demo orgs have none; creating alerts would require monitoring activation/collection — out of scope).
5. Assets: no brand-name registry exists — asset naming is domain-based; reference-profile *creation* UI is part of monitoring configuration elsewhere, not duplicated here.
6. Organizations AI-settings contradictory banner copy (pre-existing) unchanged.

## 10. Screenshots

`docs/design/uix04/screenshots/`: `before-{overview,cases,monitoring,organizations}-1440.png`, `overview-1440.png`, `assets-1440.png` (honest empty), `assets-populated-1440.png`, `assets-detail-1440.png`, `organizations-overview-tab-1440.png`, `organizations-configuration-tab-1440.png`, `cases-1440.png` (created cases in synthetic org), `monitoring-1440.png` (populated entity + banner), `monitoring-390.png` (cards), `alerts-1440.png` (inbox anchor), `ai-panel-1440.png`→`ai-panel-after-1440.png`, `ai-panel-thinking/waiting-1440.png`, `investigation-1440.png`.

**UIX-04 complete. Not deployed/pushed; UIX-05 not started.**
