# UIX-05 — Unified AI Experience and Functional Reliability Report

**Date:** 2026-12-11 · **Baseline:** UIX-04 complete (`main` @ `b3b42a9`, dirty tree preserved; pre-work snapshot `git stash create` = `5d4ab98a…` in `%TEMP%\opencode\uix05-baseline\`; 266 status entries at start → 272 after, delta = UIX-05 files only). Not deployed/pushed.

## 1. Response-delivery defect (§2): root cause and evidence

**Reproduction & measurement (no assumptions):**
- Backend `POST /api/ai/chat` is non-streaming JSON; turns persist *before* the response returns (`app.py:4020-4044`). Provider transport ceiling 120s (`_kilo_transport`); repair is deterministic (no extra provider call in `run_conversation_turn`).
- Direct-to-Render timed chat (curl, attempt #1): **200 in 43.9s**, complete 2,167-byte JSON atomically (`ttfb ≈ total`).
- Identical trivial 422 probe measured **0.44s, then 279s** on successive runs — multi-minute hosting-layer stalls occur even for requests that never reach the provider.
- Frontend (pre-fix) had **no timeout, no progress cue beyond "Thinking…", and no recovery** — any stall longer than observation patience presented as a hang, even though the turn persisted server-side (proven in UIX-04 by readback).
- Proxy chain was *not* proven culpable: direct and proxied fast-paths deliver promptly when the backend itself responds promptly; the variable is upstream latency. The curl-via-audit-proxy probe was inconclusive for cookie-domain reasons (curl won't send the production-domain cookie jar to 127.0.0.1), so proxy buffering is **not** claimed as root cause.

**Root cause:** provider/hosting latency (typically ~45s, occasionally >280s) meeting a frontend that waits indefinitely with no recovery path. The old 28s abort in the AI Analyst panel was the mirror-image defect (guaranteed failure at measured latency).

**Smallest correct fix (implemented):**
- Chat send: `AbortController` bound 290s; honest slow hint after 20s ("Still waiting for the provider — this can take over a minute on the free demo tier"); on abort, **recovery by conversation readback** (restored turns replace the optimistic state, "Response recovered…" notice) instead of re-asking — no duplicate inference; only if readback shows no completed turn does it error, with copy warning that retrying may duplicate.
- AI Analyst `explain-domain`: abort bound 28s → **290s** (measured latency envelope).
- Report generation: same 290s bound + readback recovery (newest report for the investigation opened if generation completed server-side).

**Acceptance (executed):** submitted a new question through the browser panel → real response (43–75s class latency) **displayed automatically without reopening**, pending state cleared, slow hint appeared at 20s on the slow attempt. Persistence after refresh: restored on panel reopen incl. the new turn. No duplicate turns (server turn count increments by exactly 2 per exchange; verified via readback API).

## 2. Inference attempt ledger (§10 budget: max 6, target 3 successes, $0)

| # | Operation | Path | Result | Latency |
|---|---|---|---|---|
| 1 | Assistant chat | direct curl → Render | ✅ 200, persisted | 43.9s |
| 2 | Assistant chat | browser UI | ✅ displayed without reopening | ~75s |
| 3 | AI Analyst explain | browser UI | ❌ provider error/timeout (truthful error state rendered) | abort at 290s bound |
| 4 | AI Analyst explain (retry) | browser UI | ❌ provider error | ~290s |
| 5 | Report generation | browser UI | ✅ generated v1, edited → v2 saved, PDF downloaded+inspected | ~2min |

**Provider expenditure: $0** (demo free-tier Kilo path, existing quotas respected; no new providers). Successes: assistant ×2, report ×1. AI Analyst generation is the documented blocker (§6 below) — explain-domain fails at provider level on this investigation while chat (same demo Kilo transport family, different backend path) succeeds.

## 3. Unified availability semantics (§3)

One authoritative mapper everywhere: `orgAiStatus(normalizeOrgAiSettings(...))` (existing lib, fail-closed precedence) + `orgAiStatusNotice` copy.
- **Chat panel** now uses it (previously raw `availability` string): states rendered — checking (header dot + "checking…"), available (context label + short investigation id), organization-disabled / BYOK-not-configured / managed-not-enabled / quota / restricted (notice label+message verbatim), status-read failure (explicit "status unavailable" + Retry, chat stays off), context-required ("no investigation open").
- **Organization settings contradiction fixed:** the page rendered status notice ("AI AVAILABLE — enabled") and mode explanation ("AI analysis is off…") simultaneously for demo orgs (stored mode DISABLED + server-reported AVAILABLE). Now: mode explanation suppressed when status is AVAILABLE; when stored mode is DISABLED but server reports available, an explicit line states stored mode vs authoritative availability. Verified in browser (single consistent line).
- DomainAiPanel header had the same dual-label pattern (`Disabled — AI AVAILABLE:`) — fixed identically (mode label omitted when AVAILABLE).
- Credential presence is never treated as availability (existing semantics preserved).

## 4. Assistant experience (§4, §5)

- **Shell-owned mount:** chat moved from `App.tsx` route-gating into `AppLayout` (`<ProteusBottomRightChat inShell />`). Public pages never mount it (they don't render the shell); the MutationObserver/DOM detection and the brief floating-square flash are gone — suppression is structural, from first frame. The pre-existing contract test was updated to assert the new mount point (intent preserved: workspace-only, no route prop; `useCurrentInvestigation` remains the single context resolver, still no `useOrganizations` in chat).
- Header: status dot follows availability state; context label `investigation assistant · 9aedad4e…` / `last investigation`.
- Suggested questions (the five from the brief) when context is ready, available, and conversation empty; click sends through the same bounded path.
- Expand/shrink toggle, Escape closes, mobile panel 350px @390px with `100dvh` height; slow/recovered/error states as above. Conversation restoration on open + org/investigation change reset verified (synthetic-org switch → "no investigation open").

## 5. AI Analyst (§6)

Presentation now maps to the requested sections from existing schema fields only: **Executive assessment** leads the interpretation group (labelled "AI interpretation — executive assessment & suspicious indicators (unverified, not evidence)"), Observed facts, Recommended analyst verification, Evidence limitations/missing information, citations card unchanged. **Alternative explanations** is not in the explain-domain schema (contradictions exist only on the operations DTO) — omitted rather than fabricated. Timeout fixed (above). Keep-mounted panel across dossier tab switches (hidden, not unmounted) + module-level cache: switching tabs away/back within the session retains a generated assessment without re-inference; full page refresh regenerates (explain-domain is stateless server-side — documented limitation).
**Generation verification:** two attempts, both provider errors after long waits (truthful AI UNAVAILABLE state + error box rendered; screenshots `ai-analyst-timeout-1440.png`). Chat succeeds on the same provider family; explain-domain's larger context/validation path is the failing leg — exact backend blocker for a follow-up (provider-side timeouts at 120s transport ceiling, likely multi-call validation). No success was simulated.

## 6. AI Reporting (§7)

Browser-verified end-to-end: **Generate** (attempt 5, normal completion) → review structured narrative (executive summary/threat assessment/domain intelligence/evidence references/limitations…) → **edit** executive summary → **Save draft version** (PATCH; server v1→v2, edit persisted verbatim) → UI reflects **Version 2** → **Download PDF** via UI path logic (artifact fetched via canonical export endpoint): valid `%PDF-1.4`, 50,217 bytes, ~4 pages, extracted text confirms v2 content incl. the verification edit, and the synthetic banner **"SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA"** (saved as `docs/design/uix05/report-sample-exec-v2.pdf`). Title lesson from UIX-02R retained (brand primary, stored UUID title + report id secondary in UI; PDF-internal title remains backend-generated UUID form — backend title generation out of scope). Generation timeout/recovery added (290s + readback); this run completed normally without needing recovery. Report→investigation link intact.

## 7. AI settings (§8)

Configuration tab now presents one authoritative status line (fix above) plus mode badge, mode select, provider/model allowlist selects, write-only credential block, usage summary — unchanged semantics, no secrets exposed (verified in browser screenshot `ai-configuration-1440.png`). No new providers, no anonymous-access changes.

## 8. UIX-04 residuals (§9)

- **Watchlist endpoints corrected:** frontend constants pointed at non-existent singular `/api/monitoring/watchlist(s)` singular (`/watches/{id}`) — backend canonical is `/api/monitoring/watchlists[{id}]` (+pause/resume). Constants fixed; die12 frontend assertions updated to the canonical paths. (No UI called create-watchlist; pause/resume/interval calls from the entities table were the affected paths.)
- **Alert→case verified on disposable backend:** spun the real app in WSL against the disposable Postgres (migrated + seeded in UIX-04), inserted a synthetic alert fixture (`alert_conditions`+`alert_occurrences`) into the *disposable* DB only, confirmed it surfaces in `GET /api/monitoring/alerts`, then executed the workflow. This exposed that **no `/api/alerts/to-case` route exists** (405 live) — canonical semantics are `POST /api/cases` with `alert_id` (service dedupes). Frontend callers fixed (title + `alert_id`, canonical response parsing; `extra="forbid"` respected by dropping `source_alert_id` from payloads); existing-case linking now returns an honest "not supported by the current API" note instead of calling a dead endpoint. Replay with same idempotency key → 409, single case, linkage persisted (`source_alert_id`). Production/demo data untouched.
- **Pagination honesty:** dashboard investigation-activity truncation note (UIX-04) retained; open-case count now discloses first-100 truncation; Assets investigation counts disclose the 100-scan cap when truncated.
- **Org-switch stale state:** AI panel resets per org/investigation (verified synthetic↔demo), Assets/Cases/Dashboard are org-keyed/loading-gated (verified), deactivated synthetic org correctly disappears from the switcher and context falls back to personal.

## 9. Files changed

New: `frontend/src/app/assistant/assistantBus.ts` (UIX-02R, kept), `tests/uix05-ai-experience.test.mjs`, this report, `docs/design/uix05/screenshots/` (11) + `report-sample-exec-v2.pdf`.
Modified: `ProteusBottomRightChat.tsx` (timeout/recovery/unified availability/suggestions/expand/Esc/context), `AppLayout.tsx` (chat mount), `App.tsx` (mount removed), `DomainAiPanel.tsx` (290s bound, header contradiction), `lib/presentation.ts` (section labels, watchlist endpoints), `SavedInvestigationReport.tsx` (bound+recovery, brand title), `ProteusWorkbench.tsx` (label prop), `OrganizationSettingsPage.tsx` (contradiction fix), `DossierPane.tsx` (keep-mounted AI panel), `MonitoringPage.tsx` + `CasesPage.tsx` (canonical alert-to-case), `lib/cases.ts` (`source_*` fields + endpoint comment), `AssetsPage.tsx` + `DashboardPage.tsx` (truncation notes), tests (`current-investigation`, `uix02-shell`, `uix02r-corrections`, `die12-monitoring`, `die14-cases` assertions updated to new contracts — intent preserved, none weakened in coverage), `frontend/package.json` (test list).
Backend runtime code: **none changed** (diagnosis + frontend fixes only; disposable-DB verification used existing migrations/seeders as-is).

## 10. Test results

- Frontend: **211 pass / 0 fail / 2 skipped** (200 baseline + 11 UIX-05), `tsc --noEmit` exit 0, production build exit 0.
- Backend (WSL): `test_die12_monitoring` + `test_die14_cases` → 21 passed, 9 skipped (DB-fixture tests skip in this harness configuration; no backend code changed). Disposable-DB live verification of alert→case (§8) and seeder counts (UIX-04) stand as executed evidence.
- Browser: assistant success without reopening, slow-hint at 20s, timeout→truthful error on AI Analyst, report generate/edit/save/PDF, org-switch AI states, mobile panel (350px, no overflow), settings single-status line, landing/briefing untouched (no public files modified this checkpoint).

## 11. Feature preservation evidence

Landing/3D bust/briefing: no diffs. Shell/dashboard/assets/organizations/cases/monitoring/alerts/reports: routes and flows intact (verified per section above). Threat Map/OSINT/Changes/URL Check/Relationships/Domain History/Mail Shield/Research: untouched. AI provider abstraction, BYOK, demo eligibility, quotas, conversation persistence: unchanged contracts; inference only through existing authorized paths. No dependencies added; no paid services.

## 12. Remaining blockers

1. **AI Analyst generation fails at provider level** on the synthetic investigation (2 attempts, both long provider errors) while chat succeeds — backend explain-domain path (context size/validation calls vs 120s transport ceiling) needs backend investigation; frontend now bounds, reports, and recovers truthfully.
2. **Hosting latency variance** (0.44s–279s for identical trivial requests) is infrastructure-level (Render free tier); frontend mitigations (bound+hints+recovery) are the correct layer available here.
3. Chat-panel response *delivery* through the local Vite+audit-proxy chain can lag server persistence (observed in UIX-04; production same-origin serving unaffected by construction — direct curl delivered atomically in 43.9s).
4. PDF-internal title remains backend UUID form (UI title fixed; backend generation out of scope).
5. Explain-domain assessments are session-cached (module cache), not server-persisted — full-refresh reopening regenerates.

**UIX-05 complete within constraints. Not deployed/pushed; no further checkpoint started.**
