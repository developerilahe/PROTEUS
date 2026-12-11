# UIX-03 — Intelligence Dashboard and Analyst Experience Report

**Date:** 2026-12-11 · **Baseline:** UIX-02R (`main` @ `b3b42a9`, dirty tree preserved; pre-work snapshot `git stash create` = `45b6957e…` in `%TEMP%\opencode\uix03-baseline\`, 260 status entries → 262 after, delta = UIX-03 files only).

## 1. UIX-02R defect closure (§2)

| Defect | Resolution | Evidence |
|---|---|---|
| Fixture aggregate mismatch ("1 finding" vs 4 rows) | **Canonical counting applied in all three seeders.** `scripts/create_demo_data.py`: `findings_so_far`/`generated_count` = `len(findings_data)`, `tier_counts` computed from rows, `domains_total` = distinct domains. `setup_live_demo.py` / `setup_demo_data.py`: post-insert UPDATEs recomputing counters from inserted rows (SQL `GROUP BY tier` in the latter). Semantics match `persistence/service.py:415` (`findings_so_far=len(findings)`). Seeders compile (`py_compile` via WSL). **Already-seeded production rows are not mutated** — they reconcile on reseed; remediation SQL is exactly the seeder UPDATEs. | `scripts/create_demo_data.py:137-175`, `setup_live_demo.py` (post-loop UPDATE), `setup_demo_data.py` (pre-commit UPDATE) |
| Unique domains vs finding records vs observations | Dashboard/investigation now label distinctly: scans show `findings_count` (finding records, API), coverage line separates generated/evaluated/findings, priority rows show evidence-recorded state from `evidence_observations`. No domain invented; duplicate-domain rows remain four records for one domain (fixture truth). | Overview/investigation screenshots |
| Selection identity | Position key `<domain>::<index>` retained from UIX-02R and verified stable across **filtering** (key indexes the canonical findings array, validated against domain), **refresh** (server order = DB position order; no persistent finding id is emitted by the API — checked `FindingDto`/payload keys), and keyboard navigation (index-based). No user sorting exists in the workbench. | Browser: row 3 → dossier 55/Visual-Similarity (UIX-02R), re-verified this pass |
| Duplicate AI entry points (all routes/viewports) | Single top-bar entry on every shell route; floating square suppressed in-shell (MutationObserver), panel unchanged. Re-verified at 1440 and 390 (icon-only top-bar button opens panel; toggle closes). | `ai-panel-1440.png` |
| AI states truthful | Loading → `checking…`; available → context label + restored conversation readback (verified live against persisted demo conversation — real backend text, nothing simulated); unavailable (org-disabled) → existing explanatory box; **new:** status-read failure → explicit "status unavailable" + Retry (chat stays off, never optimistic). | `ai-panel-1440.png` |

## 2. Overview dashboard (§3) — metric → data-source map

All widgets org-scoped (`X-Organization-Id`), independent loading/error states; failures render `unavailable`, never zero.

| Widget | Source | Live demo-org value |
|---|---|---|
| Open cases | `GET /api/cases` (open = not CLOSED/RESOLVED) | 0 |
| Unread alerts | `GET /api/monitoring/alerts` → `buildAlertInbox(...).newCount` | 0 |
| Monitored entities | `GET /api/monitoring/overview` → `monitoredEntities()` | 0 |
| Monitoring status | `monitoringActivation` + `formatMonitoringActivation` | `DISABLED — … reason: monitoring_ready` |
| New scan | Existing `POST /api/scan` flow (unchanged) | — |
| Priority findings | Latest complete scan from `GET /api/scans` → `GET /api/scan/{id}/results` (normalized), top 5 by tier/score, evidence-recorded flag from `evidence_observations` | WATCH 70/65/55, LOW 20, all "Evidence recorded" |
| Detection activity | `GET /api/scans?limit=100` `created_at`, 14-day bars (CSS, title per day) | 1 on 2026-12-08 |
| Recent investigations | Same scans list, slice 5 (existing row design) | acme-updates… Dec 8 |
| Recent reports | `GET /api/reports` slice 5, brand via scans map | 1 draft |

Unsupported-by-endpoint metrics are omitted rather than invented (no global threat score, no trend extrapolation). One issue caught during verification and fixed: priority findings initially rendered empty domains (raw payload needs `normalizeScanResults`); now normalized and asserted by test.

## 3. Cases (§5), Monitoring (§6), Reports/URL Check (§7), Investigation (§4)

- **Cases:** visible **Create case** form (title/priority/description/optional investigation select from `/api/scans`) over existing `POST /api/cases` with `Idempotency-Key`, 409 handling, list refresh + auto-select created case. **Alert-to-case** now uses selectable existing alerts (`/api/monitoring/alerts`) and cases when loaded, falling back to manual reference inputs on failure/empty. Ordering + idempotency explanations moved into collapsed disclosures (text preserved; DIE-14 test string contracts intact). Create was **not submitted** during verification (would mutate shared demo data) — wiring verified by code/tests; manual entry fallback preserved.
- **Monitoring:** status banner (`Monitoring is DISABLED`, tone by activation state — ENABLED/PAUSED/DISABLED/UNAVAILABLE distinct), Quota and History demoted into collapsed details sections. Entities/jobs/alerts unchanged; no collection activated, scope untouched.
- **Reports:** status chips (tone by status), client-side status filter over existing statuses, brand titles + PDF/version preserved.
- **URL Check:** redundant standalone section heading removed; evaluator heading normalized h3→h2 (H1→H2 verified in DOM); shared styling from UIX-02R retained both mounts.
- **Investigation:** synthetic-fixture chip in dossier header when observations' provenance/provider is synthetic (historical dimension remains in Evidence); legacy score/classification rows and the experimental unified-assessment categories demoted into collapsed disclosures (scope/honesty note stays visible above). All tabs/actions preserved; detection/scoring untouched.

## 4. Screenshots (`docs/design/uix03/screenshots/`, 16)

Before pairs copied from UIX-02/02R baselines (`before-overview-1440.png`, `before-cases-1440.png`, `before-monitoring-1440.png`, `before-reports-1440.png`, `before-urlcheck-standalone.png`). After: `overview-1440.png`, `overview-1280.png`, `overview-390.png`, `cases-1440.png`, `cases-768.png`, `monitoring-1440.png`, `reports-1440.png`, `urlcheck-standalone-1440.png`, `investigation-1440.png`, `ai-panel-1440.png`, `landing-1440.png`. No horizontal overflow at 390/768 (`scrollWidth == innerWidth` measured).

## 5. Files changed

Frontend: `DashboardPage.tsx` (rewritten widgets), `CasesPage.tsx` (create form, selects, disclosures), `MonitoringPage.tsx` (banner, disclosures), `ReportsPage.tsx` (chips/filter), `UrlCheckPage.tsx` (heading), `UrlRiskEvaluator.tsx` (h2), `ProteusBottomRightChat.tsx` (availability failure+retry), `DossierPane.tsx` (disclosures, synthetic chip), `styles/app-shell.css` (dashboard widgets), `proteus/workbench.css` (disclosure/chip styles), `tests/uix02-shell.test.mjs` (one assertion renamed to the UIX-03 section title), `tests/uix03-workspace.test.mjs` (new, 9 tests), `frontend/package.json` (test list).
Backend/scripts (justified §2): `scripts/create_demo_data.py`, `scripts/setup_live_demo.py`, `scripts/setup_demo_data.py` — canonical aggregate counts only. **No runtime API, detection, schema, or deployment change.**

## 6. Test results

- Frontend: **192 pass / 0 fail / 2 skipped** (baseline 183; +9 UIX-03). `tsc --noEmit` exit 0. Production build exit 0.
- Backend (WSL Kali, py_compile + targeted suites): all three seeders compile; `tests/evaluation/test_die12_monitoring.py` 21 passed; `test_die14_ai.py` 6 passed. Full backend suite not run (DB-backed integration tests target shared Neon state; no runtime code changed).
- Mid-flight catches (both fixed, none papered over): raw results payload missing normalized `domain`; UIX-02 test asserted old section title.

## 7. Feature preservation verification

Landing + Three.js bust + briefing: unchanged components, verified live (text/DOM identical). Threat Map/OSINT/Changes/URL Check/AI Analyst/Relationships/Domain History/Reports/Mail Shield/Research: all reachable, tabs and endpoints untouched. Org isolation: every new fetch carries `X-Organization-Id`; ScanPage access gate untouched. No dependencies added; no styles outside `.app-shell`/`#proteus-workbench` scopes changed except the UIX-02R-targeted ones previously approved.

## 8. Remaining limitations

1. Already-seeded production demo rows keep stale aggregates until reseed (seeder fix is forward-looking; remediation = rerun seeder or the included UPDATE statements). Overview will show "1 finding" for that seeded scan until then — investigation truth (4 records) is unaffected.
2. No persistent finding ID in the API payload; selection identity is canonical position (stable across filter/refresh; documented).
3. Create-case submit not executed against shared demo data during verification (read-only validation policy); covered by contract tests + identical `mutate` pattern used by comments/tasks.
4. Monitoring entities table (10 columns) and alert triple-table remain as-is (mobile card conversion deferred); Organizations mega-page unchanged.
5. AI panel availability "checking…" can flash the floating square briefly on hard reload before shell detection suppresses it (UIX-05 territory).

## 9. Readiness

UIX-03 acceptance conditions met within the stated constraints. Stopping for owner review — not deployed, not pushed, UIX-04 not started.
