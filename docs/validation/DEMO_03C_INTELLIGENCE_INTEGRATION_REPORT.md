# DEMO-03C — Intelligence Integration and End-to-End Acceptance: Report

**Date:** 2026-12-11 · **Baseline:** DEMO-03B frozen rev `ef017be8` (verified; local HEAD chain DEMO-02 → DEMO-03 → DEMO-03A → DEMO-03B → this checkpoint) · **Expenditure: $0** · No push/deploy, no production DB writes, no provider activation, **no new AI inference** (explain via local stub; chat/report generation not invoked — see §4).

## Verdicts (separate, per §10)

| Dimension | Verdict |
|---|---|
| Engineering acceptance | **PASS** — corrected accounting, no detection-behaviour changes, full regressions green |
| Offline integration acceptance | **PASS** — end-to-end synthetic workflow validated on disposable stack with deterministic stubs |
| Live provider readiness | **NOT ESTABLISHED** for every provider (see matrix; PDEI-01 historical probes only) |
| Presentation readiness | **PASS (local)** — DEMO-02-based demonstration navigates cleanly; hosted presentation remains blocked on the pending DEMO-04 deploy decision |
| Historical/prospective effectiveness | **NOT EVALUABLE** (unchanged from DEMO-03A/03B) |

## 1. DEMO-03B reporting corrections (§2)

`evaluation/demo03b_metrics.py` corrected (frozen `docs/validation/demo-03b/results.json` preserved untouched as historical artifact; corrected values in `docs/validation/demo-03c/corrected-results.json`):

- **Abstention no longer credits unevaluated records.** Budget-8 abstention was reported 9/9 (dev) and 6/6 (heldout) "correct" while every such record was deferred. Corrected: evaluated abstentions only (budget-8: 0 evaluated → 0 credited, 15 deferred + 0 not-generated reported separately; unlimited: 15/15 correct).
- **Empty `all` aggregates fixed** — the DEMO-03B freeze script filtered `partition == "all"` yielding samples=0; corrected aggregates cover the full 120-record set per mode.
- **Totals reconcile** in every partition/mode: samples = evaluated + deferred + not_generated (asserted in the generator and in tests).
- **POSITIVE polarity clarified and metric renamed:** `evidence_supported_suspicious` → `emitted_with_positive_polarity`. POSITIVE means ≥1 positive observation exists (registered, resolving, active website, certificate observed, or non-stale abuse report) — it establishes observable infrastructure/registration state, **not** suspicious activity. Negative-class polarity distributions now included (e.g. legitimate emitted rows are also POSITIVE-polarity, as expected for resolving/registered domains).
- **Evaluated-only vs full-corpus denominators** both reported for emission rates.
- Regression tests: `tests/test_demo03c_metrics.py` (3 tests: abstention crediting rules, reconciliation + dual denominators, rename + negative polarity distribution).

Corrected headline numbers (unlimited, all): emission positives 67/67 evaluated (67/70 corpus), negatives 35/35 evaluated (35/35 corpus); elevated priority positives 51/67 emitted, negatives 15/35 emitted; abstention 15/15 evaluated-correct. Budget-8: evaluated 2/120.

## 2. Provider readiness matrix (§3)

Credential presence rechecked by name only (`.env.tmp`): all eight named intelligence keys present/non-blank except `URLHAUS_AUTH_KEY` (blank); `KILO_API_KEY`/`GEMINI_API_KEY` also present. Presence ≠ integration (see classifications).

| Provider | Adapter | Configured (key present) | Activation | Evidence types | Contract tests | Normalization → persistence | Frontend | Classification |
|---|---|---|---|---|---:|---|---|---|
| WhoisJSON | production `core/providers/whoisjson.py` | ✅ | ❌ default-off | RDAP/DNS/cert | ✅ production + client suites | ✅ full pipeline (PDEI-02) | ✅ dossier attribution | **Previously live validated** (PDEI-01, 2026-12-09) — not re-probed now |
| IPinfo Lite | production `core/providers/ipinfo.py` | ✅ | ❌ default-off | ASN/org/country | ✅ production + client suites | ✅ full pipeline | ✅ dossier labels | **Previously live validated** (PDEI-01) |
| WhoisFreaks | experimental clients | ✅ | ❌ | RDAP/historical DNS/reverse WHOIS | ✅ client suites (auth/credits/timeout/malformed/rate-limit/oversize) | ⚠️ offline normalization; denied at durable/customer sinks | ⚠️ experimental only | **Offline contract validated**; live validated historically (PDEI-01) but **blocked for production** (deferred terms) |
| DNSniffer | experimental client | ✅ (+ keyless public) | ❌ | domain index/DNS | ✅ client suites | ⚠️ offline only; denied sinks | ⚠️ experimental | **Offline contract validated**; customer rights unresolved |
| AbuseIPDB | HCD operation only | ✅ | ❌ | abuse score/reports | ✅ HCD transport suites | ⚠️ offline only | ❌ | **Offline contract validated** (no production adapter) |
| Pulsedive | HCD operations only | ✅ | ❌ | indicator risk | ✅ HCD suites | ⚠️ offline only | ❌ | **Offline contract validated** (no production adapter/policy) |
| AlienVault OTX | HCD operation only | ✅ | ❌ | pulses (unused) | ✅ HCD transport (auth) | ⚠️ offline only | ❌ | **Live functionality not established** (auth-only 200, 0 observations in PDEI-01) |
| abuse.ch / URLhaus | reputation path | ⚠️ `ABUSECH_AUTH_KEY` present, `URLHAUS_AUTH_KEY` blank | ❌ | malware URL host | ✅ fixture suites | ❌ blocked | ❌ | **Blocked by licensing** (commercial use unresolved) |

No provider is classified live-validated on current evidence; PDEI-01 probes are historical (≈2026-12-09) and were not repeated (no external collection this checkpoint).

## 3. Contract validation (§4)

Re-run this checkpoint: `tests/providers` (WhoisFreaks/WhoisJSON/IPinfo/DNSniffer clients) + production adapter suites + HCD transport/core/policy + provider durable/sinks + policy/enforcement — **303 passed** in the combined batch (initial run showed 5 `test_provider_sinks` failures traced to a missing `pytest-asyncio` plugin in the local venv — environment defect, not code; after installing the plugin locally all 24 sink tests pass). Coverage mapped: success parsing, empty results, auth failures (401/403), insufficient credits (402), rate limiting (429 + circuit/`Retry-After`), timeouts, malformed/oversized bodies, schema stripping of secrets, replay fixtures — per client suites. Conflicting/stale/duplicate handling is covered at the normalization/correlation layer (`test_die09_change_detection`, `test_evidence_contract`, DEMO-03B invariants). Unavailable results never fabricate evidence: lookup failures map to ERROR/INCONCLUSIVE states end-to-end (verified in DEMO-03B invariants).

## 4. End-to-end integration (§5, §6)

Disposable stack (PostgreSQL 55440 + backend 5510 + Vite 3001), DEMO-02 synthetic org plus one added conflicting-evidence finding (`acmec0rp-support.example.test`, position 5 — disposable DB only):
- Investigation workspace: counts reconcile (5 generated/evaluated/finding records/unique domains after the added finding); grouping intact.
- Evidence dossier: conflicting reputation observations render in the normalized-evidence/provenance section with sources; missing fields show NOT COLLECTED / unavailable freshness, never invented values.
- Domain history: durable- brand timeline honestly reports no durable observations for the fixture org (embedded history is not misrepresented as durable).
- Relationships: shared-ASN association renders with no-common-control safeguards (DEMO-02/03B verified; unchanged).
- AI Analyst: deterministic **stub** explain (local endpoint) renders in the DEMO-03B hierarchy; without demo configuration the panel correctly shows the org-AI-disabled unavailable state (403 `organization_ai_disabled` verified via API for chat/report — no inference consumed).
- Report: existing saved report opens; **PDF export via UI** verified (synthetic banner, MIXED classification; artifact `report-v1-executive-demo03c.pdf`). Report/chat **generation** was not invoked this checkpoint per §10 (context correctness was live-verified in DEMO-02/03B; snapshot merge + legacy-assessment flow re-verified by suites).
- Monitoring/Alerts/Cases: security alert presentation + alert→case linkage verified in DEMO-03B browser pass; alert investigation label now brand-linked (verified DEMO-03B).

Screenshots: `docs/validation/demo-03c/` (investigation, evidence dossier, conflicting evidence, domain history, AI stub, alert inbox).

## 5. Operational readiness (§7)

- **Env vars (names only):** `PROTEUS_DATABASE_URL`, `PROTEUS_MIGRATION_DATABASE_URL`, `PROTEUS_ALLOWED_ORIGINS`, `PROTEUS_RATE_LIMIT_SECRET`, `PROTEUS_AI_DEMO_MODE`, `PROTEUS_AI_DEMO_ORGANIZATIONS`, `PROTEUS_AI_DEMO_ANONYMOUS`; provider keys as in §2 (all default-off; no `PROTEUS_ENABLE_*` flags set).
- **Migrations:** head `0025_ai_domain_assessments`; Dockerfile never migrates on startup — explicit `alembic upgrade head` required pre-deploy. No schema change needed for DEMO-04.
- **Provider activation prerequisites:** WhoisJSON (attribution display, GDPR handling, quota config) and IPinfo (CC BY-SA attribution) are the only production-eligible integrations; both remain owner-decision gated.
- **AI demo prerequisites:** `PROTEUS_AI_DEMO_MODE=true` + org allowlist; anonymous free-tier transport; expect 30–90 s per call.
- **Artifact storage:** screenshots/intel artifacts live in DB-backed stores with retention policies; large third-party datasets are workspace-local only (not committed).
- **Hosted limitations:** free-tier cold starts; single-worker mandate (Dockerfile); demo org password rotated in DEMO-01 (owner-local copy).
- **Rollback:** redeploy previous commit + Neon backup branch `uix-final-backup-pre-0025` still available; alembic downgrade 0025 drops only the assessments table.

### DEMO-04 release checklist
1. Merge local commits DEMO-02 → DEMO-03C (6 commits ahead of origin) after owner review; re-run full local gates (frontend 218, backend batches, static-serving).
2. Rebuild canonical bundle (`npm run build` → sync `static/`), verify `/static/` asset hashes.
3. Push; confirm Render redeploy; verify hosted asset table (status/type/size/hash) per DEMO-01 procedure.
4. Fresh-profile hosted browser acceptance (landing/3D, sign-in, dashboard, investigation, AI saved outputs, report PDF, cases/monitoring, mobile).
5. Confirm CI status from an authorized vantage (remains unqueryable from this environment).
6. Rotate/confirm demo credentials via owner-local copy; scrub any new literals from docs.
7. Decide separately: provider activation (WhoisJSON/IPinfo), verification budget (DIE-GAP-111), evaluation dataset acquisition.

## 6. Regression results (§8)

- Backend combined batch (demo03c metrics, demo03b invariants, demo03a corpus, demo02 flow, static-serving, evidence contract, DIE-09 change detection, relationships, DIE-13 closure, DIE-15 reports, provider clients/production/sinks/policy/enforcement): **303 passed, 0 failed**.
- Earlier batches this checkpoint: evaluation suite 216 passed (incl. demo03a), scoring 53 passed.
- Frontend: **218 pass / 0 fail / 2 skipped**; `tsc --noEmit` clean; canonical build green.
- Skips are pre-existing DB/env-gated suites; the one environment failure encountered (missing pytest-asyncio in local venv) was resolved locally and is recorded in §3.

## 7. Files changed

`evaluation/demo03b_metrics.py` (corrected accounting), `tests/test_demo03c_metrics.py` (new), `docs/validation/demo-03c/corrected-results.json`, screenshots/PDF in `docs/validation/demo-03c/`, this report. No detection, scoring, scheduling, provider-activation, or schema changes. Disposable-DB-only fixture addition (conflicting finding) is not part of the committed codebase. Committed locally; **not pushed**.

## 8. Remaining blockers

1. Live provider readiness: no provider re-probed this checkpoint (by design); PDEI-01 evidence is historical.
2. Held-out/prospective effectiveness: NOT EVALUABLE (unchanged from DEMO-03A).
3. Hosted presentation: awaits DEMO-04 deploy decision (local commits ahead of origin).
4. CI status unobservable from this environment (private repo).
5. Known residuals carried: `ai_reports.snapshot` dual-write mirror (consistent, optional simplification), explain persistence requires `scan_id` from panel (API path verified), budget-8 scheduling limitation (owner decision).

**Total expenditure: $0.** Stopping for owner review; DEMO-04 not begun.
