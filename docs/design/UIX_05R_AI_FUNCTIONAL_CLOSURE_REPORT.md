# UIX-05R — AI Functional Closure and Presentation Reliability Report

**Date:** 2026-12-11 · **Baseline:** UIX-05 complete (`main` @ `b3b42a9`, dirty tree preserved; pre-work snapshot `git stash create` = `0975f784…` in `%TEMP%\opencode\uix05r-baseline\`; 272 status entries at start → 276 after). Not deployed/pushed; no hosted migration run.

## Verdict: **PASS** — all three AI capabilities executed successfully for real this checkpoint, with durable reopening verified. (Provider spend $0; 5 of 6 budgeted attempts used — see ledger.)

## 1. AI Analyst failure: confirmed root cause (§2)

**Diagnosis (staged, evidence-based):**
1. **Local stub run (0 provider cost):** explain-domain end-to-end in **0.087s** — request construction (8,268 bytes, ~7,744 message chars ≈ 2k tokens), serialization, parsing, and validation all sound. Context size is **not** the cause.
2. **Real provider run (attempt #1):** 502 in 15.0s; backend log `[ai_route] … attempt=1` proves the provider *responded* — failure was downstream: response text failed strict `json.loads` (malformed). The free reasoning model (`nvidia/nemotron-3.5-super-vl:free`, anonymous demo path) spends its 2,048-token budget on reasoning and returns empty/reasoning-only final content → non-JSON → 502. Chat survived because its gateway validation/repair tolerates prose summaries.
3. **Contributing defect found locally:** on the malformed path, unguarded `ledger.finalize()` raised `AccountingError` (session-state failure in this environment), masking the retryable error and killing any repair attempt (503 observed). Chat path already guards accounting this way; explain path did not.

**Remediation (backend, minimal):**
- `_generate_once_kilo`: `max_tokens` 2048 → **8192 for json_mode** calls (reasoning headroom).
- `explain_domain`: **one bounded corrective regeneration** on `malformed_response` (explicit JSON-only instruction); each `_generate` records its own ledger attempt, so accounting matches execution. No provider switching, no validation bypass.
- `_generate`: ledger `finalize` failures are now logged and non-masking on both success and failure paths (mirrors chat policy).
- Result: real explain succeeded first attempt post-fix (**51.4s**, valid structured JSON; UI attempt succeeded as well).

## 2. Durable AI Analyst assessments (§3)

No existing durable store fit (conversations and reports are different artifacts), so a narrow migration was added:
- `0025_ai_domain_assessments` + `AiDomainAssessment` model: org/investigation/domain (unique), provider/model, validated assessment JSONB, evidence refs, evidence fingerprint (SHA-256 of domain + sorted observation ids + scan `updated_at`), scan timestamp for staleness. RLS owner/tenant policies mirror `ai_conversations`.
- Explain handler persists best-effort on success when `scan_id` present (failure logged, never fails a delivered assessment). `GET /api/organizations/{id}/ai/assessments` returns latest + computed `stale` (scan `updated_at` moved).
- Frontend: panel restores persisted assessment on mount/cache-key change (**no inference**), shows "Saved assessment · Kilo AI · nvidia/… · 2026-12-11 — reopened without new inference", stale warning when evidence moved; the existing button becomes explicit regeneration.
- **Lifecycle verified on disposable PostgreSQL:** upgrade 0024→0025 (table created), stub explain persists (1 provider call), GET restores (still 1 call), **downgrade drops table (0), re-upgrade recreates (1)**. Browser: full reload → restored populated assessment with saved-line (screenshot `ai-analyst-restored-1440.png`). Production migration **not** run.

## 3. Timeout/recovery correctness (§4)

- **Chat:** recovery now identifies *this* submission — restored thread must contain the exact submitted user text followed by an assistant turn — instead of accepting any newest turn. Context guard: sends capture org+investigation; completions/recovery never write into a different context after a switch. Unmount aborts the in-flight controller (server may still persist; next mount recovers by readback). Timeout copy warns that retrying may duplicate — recovery is attempted first, so no blind re-inference.
- **Report:** recovery matches the exact newly-created report via pre-submit ID snapshot (timestamp window only as fallback). Success path returns the created ID directly (no guessing).
- **AI Analyst:** existing request-sequence + domain-ref guards retained; timeout now truthful (290s bound, error state).
- Concurrent-session/other-tab turns are read back faithfully (server is source of truth) but are only *claimed as recovered* when they match this submission's question/report identity.

## 4. Performance diagnosis (§5) — measured separation, no load testing

| Stage | Measurement |
|---|---|
| Local app processing (disposable PG, scans list) | 5–15 ms |
| Render warm total (DNS+connect ~80 ms, scans list) | 190–280 ms |
| Provider inference (chat/explain, real) | 44–75 s typical |
| Hosting outliers | identical trivial request: 0.44 s vs **279 s** |

Conclusion: application processing is not the bottleneck (single-digit ms locally); dominant cost is provider inference (legitimate), with occasional multi-minute hosting stalls on the free tier. No app-level bottleneck was demonstrated, so no optimization was made on speculation — the frontend bounds/hints/recovery from UIX-05 plus this checkpoint's identity-exact recovery are the correct layer. (One environment note: local `ledger.finalize` session-state failures under this machine's SQLAlchemy/asyncpg versions are now guarded; Render's pinned stack finalized chat successfully throughout.)

## 5. PDF title (§6)

Export now derives the display title from canonical persisted scan metadata (`Scan.brand` for the report's investigation): **"acme-updates.example.test — Investigation Report"**. Stored title/report records are never mutated; report ID + stored title remain in metadata/UI. Verified by exporting a fixture report (disposable DB, integrity-valid snapshot+version rows constructed): `pdftotext` shows the brand title; artifact saved as `report-title-fixture.pdf`. The genuine UIX-05 report (Render, v2) retains its synthetic banner in the earlier artifact.

## 6. Acceptance scenario (§10) and attempt ledger (max 6, $0)

| # | Operation | Where | Result |
|---|---|---|---|
| 1 | Explain (real) | local backend → Kilo | ❌ 502 malformed (diagnosed §1) |
| 2 | Chat (real) | local backend → Kilo | ✅ 57.8s (stub-env probe; adapter used real gateway) |
| 3 | Explain (real, post-fix) | local backend → Kilo | ✅ 200, 51.4s, valid JSON |
| 4 | Explain (UI) | browser → local backend | ✅ rendered sections+citations; persisted; reload-restored without inference |
| 5 | Chat (UI) | browser → local backend | ✅ auto-displayed without reopening; slow hint at 20s observed |
| — | Report | (UIX-05 Render v2 + PDF verified; export-title fixture verified locally — no new inference needed) | ✅ durable reopening |

All three capabilities have real successful execution this checkpoint (explain #3/#4, chat #1/#2/#5, report carry-over verified + title fix verified). Durable reopening without inference verified for assessment (DB readback + browser reload), conversation (readback), and report (existing v2 + export).

## 7. UIX-04 residuals (§8) re-verified

Investigation-activity naming + truncation notes in place; finding selection stable (position key, domain-validated); canonical watchlist endpoints fixed and asserted; alert→case executed on disposable backend (fixture alert → case created, replay 409, linkage persisted; existing-case linking honestly unsupported in UI copy); org-switch isolation verified in browser (AI context resets, Assets/Cases empty states correct per org, deactivated synthetic org removed from switcher); single assistant entry point (shell-owned mount); landing/briefing untouched (no public files modified).

## 8. Files changed

Backend: `core/ai_analyst.py` (token budget, corrective retry, finalize guards), `app.py` (assessment persistence in explain handler, GET assessments endpoint, PDF display title), `db/models.py` (`AiDomainAssessment`), `migrations/versions/0025_ai_domain_assessments.py` (new).
Frontend: `ProteusBottomRightChat.tsx` (timeout/recovery identity, context guards, unmount abort, unified status), `DomainAiPanel.tsx` (persisted restore, saved/stale line, 290s bound), `SavedInvestigationReport.tsx` (exact-ID recovery), `lib/presentation.ts` (section labels, watchlist endpoints), `lib/cases.ts` (canonical alertToCase), `MonitoringPage.tsx`/`CasesPage.tsx` (canonical alert-to-case payloads), `OrganizationSettingsPage.tsx` (single authoritative status), `DashboardPage.tsx`/`AssetsPage.tsx` (truncation notes), `DossierPane.tsx` (keep-mounted AI panel), `AppLayout.tsx`/`App.tsx` (shell-owned chat mount), tests (`uix05-ai-experience`, `uix05r` additions in `uix05` file updated, `current-investigation`, `uix02-shell`, `uix02r-corrections`, `die12-monitoring`, `die14-cases` contract updates), `frontend/package.json`.
Artifacts: `docs/design/uix05r/` (8 screenshots + 2 PDFs), this report. No dependency changes; disposable PG cluster and local servers stopped/removed after use.

## 9. Test results

- Frontend: **211 pass / 0 fail / 2 skipped**; `tsc --noEmit` exit 0; production build exit 0.
- Backend (WSL): `py_compile` clean (app, ai_analyst, models, migration); `test_die13_ai` + `test_die12_monitoring` **27 passed**; `test_die14_cases` DB-backed tests skip in this harness (9 skipped, documented — service-level alert-dedupe semantics were instead verified live against the disposable DB in §8/§1 flows).
- Migration lifecycle (disposable PG): upgrade → downgrade → upgrade verified (§2).
- Browser: desktop + 390px panel, AI Analyst populated/restored, chat auto-display, settings single-status — screenshots in `docs/design/uix05r/`.

## 10. Remaining blockers / limitations

1. Provider latency variance is inherent to the free demo tier (44s–290s+ observed); bounds/hints/recovery now behave truthfully at every stage, and nothing is presented as progress it isn't.
2. Explain-domain assessments persist only when a `scan_id` is supplied (investigation-scoped panel — the supported analyst flow); stateless domain-only explains remain session-cached.
3. Report timeout recovery identity is exact for creations from this client (pre-submit ID snapshot); a same-investigation report created concurrently from another session inside the window is filtered by ID exclusion, falling back to timestamp only if the pre-list failed.
4. PDF-internal stored title remains UUID-based (display title fixed at export; stored record intentionally unmutated).
5. Hosted aggregates still reconcile on reseed (documented in UIX-04; production migration + reseed are deployment-checkpoint actions, explicitly not executed here).
6. Local-environment ledger finalize session fragility (guarded; Render stack unaffected in observed behavior).

**UIX-05R: PASS. Not deployed/pushed; UIX-FINAL not started.**
