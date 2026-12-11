# DEMO-04 — Final Release and Hosted Presentation Acceptance: Report

**Date:** 2026-12-11 · **Release candidate:** local commits on top of `e25295d7` (DEMO-03C) — see §9 for exact SHAs · **Status: STOPPED AT RELEASE-CANDIDATE GATE** — nothing pushed, deployed, or migrated on the hosted environment, per §8. Hosted acceptance (§9 of the brief) is therefore **pending owner approval**, not claimed.
**Expenditure: $0.** Live provider attempts this checkpoint: **3 of 6** (explain, chat, report — all succeeded; §4).

## Verdicts (separate, per brief)

| Dimension | Verdict |
|---|---|
| Engineering acceptance | **PASS** |
| Local presentation readiness | **PASS** |
| Hosted presentation readiness | **BLOCKED — pending owner approval of this release candidate** (hosted still runs DEMO-01 fix `ef0471c8`; DEMO-02…04 changes are local-only) |
| Live AI readiness | **PASS (demo configuration)** — real provider execution verified locally for all three capabilities |
| Live intelligence readiness | **NOT ESTABLISHED** — no intelligence provider activated or live-probed (unchanged) |
| Detection effectiveness | **NOT EVALUABLE** (unchanged; §6) |
| Commercial readiness | **NOT READY** — provider activation, budget/ranking investment, and a brand-mapped evaluation dataset remain owner decisions |

## 1. Targeted release corrections (§3)

**Investigation workspace**
- Duplicated counter (`5 5 finding records`) fixed: header now shows unique-domain count with a disambiguating label (`5` + "unique domains" when records == domains; "N finding records" otherwise). Coverage line verified: `5 generated · 5 evaluated · 5 finding records · 5 unique domains`.
- Counters verified against backend semantics (generated = backend candidate records; evaluated = generated − deferred; unresolved = authoritative NON_RESOLVING vs unavailable = UNKNOWN/timeout — split in DEMO-03B, re-verified).
- Synthetic findings no longer display "Active Site": server-recorded synthetic provenance (candidate provenance / fixture fact source) renders **"Fixture — not live verified"** in the findings rail and dossier status (verified in browser: all five fixture rows).

**AI Analyst / stub provenance**
- Backend now tags every explain/assistant response with `execution` (`provider` vs `stub` for localhost test endpoints; `fixture` for controlled-provider gateway executions). Stub responses are **never persisted** as saved assessments (persistence gate) and the panel replaces provider branding with "Deterministic stub — not a provider response".
- Found and fixed a related latent bug: the explain endpoint's `response_model` was silently stripping `assessment_persisted` (and would have stripped `execution`) — both fields added to `DomainAiExplanation`. Panel persistence wiring verified present (`scanId` prop through DossierPane; restore effect keyed on it); live assessment persisted and read back after backend restarts (§4).
- Org-AI-disabled and provider-unavailable states verified explicitly (403 `organization_ai_disabled` with no demo config; no provider call made).

**PDF reports**
- Malformed sentence root-caused: narrative repair substituted the safe-qualification **phrase inside** a sentence (`confirmed phishing` → full sentence), leaving fragments ("No The available evidence… indicators are present…"). Fixed at the root in `repair_analysis`/`repair_report_narrative`: sentence-level removal with a single appended qualification (`_replace_forbidden_sentences`), regression-tested with the exact malformed pattern.
- Appendix "unknown · unknown" root-caused: executive index looked up resolved E-labels in a raw-ID-keyed map. Fixed to resolve by label first — corrected PDF appendix shows `E18 — obs:… · synthetic · 2026-12-01 08:00 UTC` etc.
- Recommended actions no longer cite the same first-three refs: relevance-scored per action (token overlap with fact text), regression-tested.
- Missing vs excluded-by-context-limits now distinguished: builder truncation is carried package → snapshot → PDF limitations ("N record(s) excluded in section X … distinct from not collected").
- Corrected executive PDF exported through the normal UI and every page rendered/inspected (`live-report-executive.pdf`, `pdf-page-*.png`): synthetic banner, MIXED classification, advisory disclaimers, analyst-review status all present; no malformed sentences.

## 2. Demonstration scenario (§4)

Disposable demonstration (DEMO-02 org + DEMO-03C conflicting finding, all labelled synthetic): protected reference brand `acmecorp.example.test`; five distinct findings covering legitimate LOW, combosquatting WATCH, impersonation-pattern WATCH (external form + visual similarity), insufficient-evidence LOW (timeout), and conflicting-reputation WATCH (two fixture feeds disagree, both visible in dossier provenance); historical observations with timestamps in payloads (durable timeline honestly empty for fixture org); shared-ASN relationship with association-only semantics; monitoring alert (`SECURITY_DNS_CHANGE`, synthetic) linked to a persisted case; saved reports v1/v2 + live-generated report with downloadable PDF. All ingestion used application persistence interfaces (scan payloads, MonitoringStore, case/report APIs). No fabricated live evidence; reserved `.test` domains and documentation IP ranges (203.0.113.0/24) throughout.

## 3. Live AI acceptance (§5) — 3 of 6 attempts used, $0

Real Kilo free-tier demo configuration against the local disposable backend (no stub endpoint):

| # | Capability | Result | Time | Persistence |
|---|---|---|---|---|
| 1 | Domain AI Analyst (explain) | ✅ grounded answer, `execution: provider` | 31.1 s | Persisted; readback after restart returns provider/model/`execution: provider` |
| 2 | Assistant chat | ✅ evidence-cited answer (disclosed truncation honestly) | 55.7 s | Conversation turns persisted (2 turns read back) |
| 3 | Report generation | ✅ new draft, snapshot domain/brand correct, 25 evidence items, synthetic=true | 62.0 s | Snapshot persisted; PDF exported and inspected |

Usage ledger reconciled in `ai_provider_attempts`: real attempts recorded with token counts (6,159 / 6,255) and `cost_source=unavailable`, `estimated_cost_micros` empty — $0. (Chat finalize hit the known local SQLAlchemy session-state quirk in accounting logging; response and conversation persistence unaffected — carried limitation.) No billing encountered; quota untouched beyond free tier.

## 4. Provider readiness (§6)

DEMO-03C matrix preserved unchanged (credentials present ≠ integrated; WhoisJSON/IPinfo previously live-validated historically and production-eligible but default-off; others offline-only/blocked). Owner-decision table for the two production-eligible providers:

| Decision item | WhoisJSON | IPinfo Lite |
|---|---|---|
| Rights | Commercial SaaS/display permitted with attribution + GDPR duties; export/external-AI denied | CC BY-SA 4.0; attribution + share-alike |
| Quota (free) | 1,000 req/mo, 20 rpm | Lite unlimited |
| Prerequisites to activate | Enable flag, quota config, attribution rendering (exists), PII-field exclusion (exists), legal review of resale carve-outs | Enable flag, attribution rendering (exists), quota config |
| Risk if activated now | Export/AI pipelines must keep denying its records (enforced) | Share-alike obligations on derived datasets |

No activation performed. Live intelligence readiness remains **NOT ESTABLISHED**.

## 5. Evaluation limitations (§7) — preserved verbatim

Unlimited coverage 117/120; budget-8 coverage 2/120; budget-8 held-out coverage 0/40; elevated priority among negative-class scenarios 15/35; historical/prospective effectiveness **NOT EVALUABLE**. Candidate emission is not phishing detection accuracy. No detection changes or held-out tuning in this checkpoint; recorded as post-demo research workstream.

## 6. Release preparation (§8)

- Commit chain inspected: `830134a7` (UIX) … `ef017be8` (DEMO-01) → DEMO-02 → DEMO-03 → DEMO-03A (×2) → DEMO-03B (×2) → DEMO-03C → DEMO-04 corrections + RC. Working tree retains only pre-existing unrelated owner WIP (unstaged, untouched).
- Migrations: head `0025` unchanged since UIX-FINAL; **no migration files changed in the DEMO chain**. Lifecycle was fully validated at UIX-FINAL (clean install empty→0025, 69 tables; 0024→0025 upgrade with data intact; downgrade/re-upgrade). A fresh-DB re-run this checkpoint is blocked by local cluster role grants (migration 0022's SECURITY DEFINER function requires owner privileges absent in a newly-created DB) — documented, not a migration defect; hosted DB already at 0025.
- Env vars verified by name only (no values printed): `PROTEUS_DATABASE_URL`, `PROTEUS_MIGRATION_DATABASE_URL`, `PROTEUS_ALLOWED_ORIGINS`, `PROTEUS_RATE_LIMIT_SECRET`, `PROTEUS_AI_DEMO_MODE/ORGANIZATIONS/ANONYMOUS`, provider keys (all present except blank `URLHAUS_AUTH_KEY`), `KILO_API_KEY`, `GEMINI_API_KEY`.
- Bundle: canonical build (`vite build --base=/static/`) succeeds; `static/` synced from the same build; DEMO-01 static-serving regression suite green.
- Deployment plan upon approval: (1) push RC chain to `main`; (2) Render auto-deploys Dockerfile (committed `static/` served; no build step, no startup migration); (3) verify hosted asset table (status/type/size/SHA-256 vs release artifacts) + health; (4) fresh-profile browser acceptance per brief §9; (5) rollback = redeploy prior commit `ef0471c8` (app code) — DB needs no rollback (0025 already hosted; backup branch `uix-final-backup-pre-0025` retained).

## 7. Regression results (§§8–9 gates run locally)

- New `tests/test_demo04_corrections.py` (7 tests): sentence repair grammar, narrative repair integration, appendix metadata resolution, per-action recommendation relevance, truncation disclosure, snapshot truncation storage, execution-kind discrimination.
- Backend batches: demo04 + demo03c + demo03b + demo03a + demo02-flow + static-serving + cp91c2/cp91d + die13/die15 + evidence-contract + DIE-09 + relationships — **175 passed** (final run), plus earlier demo03c batch 303 passed.
- Frontend: **218 pass / 0 fail / 2 skipped**; `tsc --noEmit` clean (one DEMO-04 import error caught by tsc and fixed before commit); canonical build green.
- Browser (local): investigation counters/statuses, evidence dossier (conflicting obs), domain history (honest empty durable state), AI stub badge path, PDF UI download, mobile 390px (no overflow).

## 8. Files changed (DEMO-04)

`app.py` (execution provenance + persist gate + truncation plumbing + flush fix already in DEMO-03B chain), `core/ai_analyst.py` (execution kind), `core/ai_investigation.py` (sentence-level repair, package truncation field), `core/reporting/snapshots.py` (truncation in snapshot), `core/reporting/threat_report.py` (appendix lookup, recommendation relevance, truncation limitation), `core/schemas.py` (DomainAiExplanation execution/assessment_persisted), `frontend/src/lib/presentation.ts` (synthetic status helper), `frontend/src/components/ProteusWorkbench.tsx` (counter wording + status), `frontend/src/components/workbench/DossierPane.tsx` + `shared.tsx` (status label), `frontend/src/components/DomainAiPanel.tsx` (stub badge), `frontend/src/types/proteus-api.ts` (execution field), `tests/test_demo04_corrections.py` (new), `static/` rebuilt, this report + `docs/validation/demo-04/` (runbook, live PDF, page renders, screenshots).

## 9. Exact commits & gate

Local chain ahead of `origin/main`: DEMO-02 `7e2fa5e8`, DEMO-03 `fdbe06c1`, DEMO-03A `1061729d`+`1adee305`, DEMO-03B `ef017be8`+`6cf865b2`, DEMO-03C `e25295d7`, DEMO-04 corrections + this report (SHAs in git log at review time). **STOPPED AT RELEASE-CANDIDATE GATE**: no push, deploy, hosted migration, or hosted acceptance performed. Awaiting explicit owner approval to proceed to §9 hosted acceptance.

**Total expenditure: $0.** Inference attempts this checkpoint: 3/6, all successful, all $0.
