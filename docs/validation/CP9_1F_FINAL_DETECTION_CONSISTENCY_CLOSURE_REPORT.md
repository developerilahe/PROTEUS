# CP9.1F Final Detection Consistency Closure Report

**Status:** engineering validation closed. No deployment, no shared Neon changes, no CP10–CP14 work.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, `main`, initial SHA `2faed18cab3d48f206bab9e3151f9471a587fffd` (local == remote, clean, 0/0 ahead/behind).
- Migration head remains `0010_user_preferences`; no migration created or applied.
- Prior CP9.1A–E reports and relevant backend/frontend code were inspected before editing.

## 2–6. Five defects investigated

### Defect 1 — Map/globe legacy threat metrics
**Root cause:** `build_geo_data()` counted `f.tier in ("CRITICAL","HIGH")` into `geo.threats`, and was called before final inspection tiers and CP9.1D classification. Map/globe severity therefore used legacy heuristics twice over.
**Remediation:** additive `evidence_tier_counts`, `evidence_aware_highest_severity`, `assessment_versions`, `threat_tier_basis` on `GeoPointSchema`; `build_geo_data()` accepts a primary-tier map and never rewrites `threats`; geo is built after classification in `app.py`. Frontend `geoThreatLevel()`/`geoThreatLabel()` used by WorldThreatMap and D3ThreatMap, with legacy fallback. Static `app.js` mirrors this with `geoThreatSeverityOf()`.

### Defect 2 — AI legacy prompt semantics
**Root cause:** `_ASSISTANT_SYSTEM` stated "Risk score (0-100) maps to CRITICAL / HIGH / WATCH / LOW", and `_EXPLAIN_SYSTEM` lacked primary-tier precedence. Structured context already carried the modern assessment but prompts did not privilege it.
**Remediation:** both prompts now state that `primary_threat_tier` / `threat_assessment.threat_risk_tier` are authoritative for modern findings, legacy score/tier are compatibility values, UNDETERMINED is not safe/LOW, and confidence is independent of risk. Explicit prohibitions cover similarity→phishing, registration→malicious, NXDOMAIN→unregistered, no-report→safe, historical CT→current activity, and low-confidence→low-risk. DomainAiPanel quick question now asks about the evidence-aware classification. No new AI provider or endpoint.

### Defect 3 — Discovery candidate totals lost after reload
**Root cause:** `app.py` carried the true uncapped total, but `persistence.load_results()` set `discovery_candidates_total = len(discovery_candidates)` (≤250 retained rows).
**Remediation:** the first persisted candidate row carries `discovery_candidates_total` inside its existing JSONB payload; `load_results()` restores it and sets new `discovery_candidates_total_is_exact=True`. Old scans without the marker keep the retained sample count with `is_exact=False`, displayed as `≥N` in the frontend. No migration; `PAYLOAD_VERSION` unchanged.

### Defect 4 — Remaining legacy/static frontend surfaces
**Root cause:** several components still read legacy `tier`/`score` for classification (DossierPane labels, OSINT selector, static app.js list/dossier/OSINT, map badges).
**Remediation:** reused `primaryTier()`, `formatPrimaryTier()`, `isLegacyAssessment()`. DossierPane now shows "Primary Classification" and labels numeric score as "Legacy Heuristic Score"; UNDETERMINED blocks live-threat escalation; static app.js gained `primaryTierOf()` for filter/row/badge/dossier and `geoThreatSeverityOf()` for map severity. Discovery candidates remain score-free; legacy fixtures still validate via fallback.

### Defect 5 — Freshness from adapter flags
**Root cause:** `stale` was driven by `error_class == "stale report"`; no unified timestamp/TTL policy; duplicate TTL tables existed.
**Remediation:** new `core/intelligence/freshness.py` with `FreshnessState` and deterministic `classify_freshness()` / `freshness_for_evidence()` using observed timestamps, source TTLs, explicit expiry, future tolerance and historical CT semantics; injected `now` for tests. Adapters alias the single TTL table, derive `freshness` on every observation, preserve original `checked_at` on cache hits, and use a 60s TTL for empty results. Assessment consumes derived freshness (flag retained only as corroboration) and reports future/missing timestamps as limitations. `EvidenceObservationSchema` and frontend DTO expose `freshness`.

## 7. Files changed (summary)

Backend: `core/intel.py`, `core/ai_analyst.py`, `core/schemas.py`, `core/intelligence/{evidence,adapters,assessment,freshness}.py`, `persistence/service.py`, `app.py`. Frontend: `types/proteus-api.ts`, `lib/presentation.ts`, `components/workbench/{WorldThreatMap,DossierPane,shared}.tsx`, `components/{D3ThreatMap,DomainAiPanel,ProteusWorkbench}.tsx`, tests. Static: `static/app.js`. Docs: architecture plan and this report.

## 8. API compatibility

All changes additive: `GeoPointSchema` modern fields, `ScanResults.discovery_candidates_total_is_exact`, `EvidenceObservationSchema.freshness`. Legacy `threats`, `score`, `tier`, confidence fields and statuses unchanged. Old persisted findings validate with defaults.

## 9. Persistence compatibility

No schema migration and no payload-version bump. Candidate total is carried in existing candidate JSONB; old scans without the marker are explicitly bounded (`is_exact=False`). Tenant RLS unchanged. Shared Neon untouched.

## 10. Map/globe consistency

Modern geo points use `evidence_aware_highest_severity` from primary tiers; UNDETERMINED never contributes a threat severity. Legacy `threats` counts remain for compatibility. Benchmark: 0 map/cluster tier mismatches.

## 11. AI context consistency

Prompts reference evidence-aware primary classification, prohibit unsupported claims, and keep context bounded via existing `AI_MAX_*` limits. `_safe_finding_snapshot` still includes `primary_threat_tier`, `assessment_basis` and bounded `threat_assessment`.

## 12. Candidate-count accuracy

True totals survive capped persistence/reload; exactness flag distinguishes old bounded counts. Candidate counts do not inflate findings, clusters or tier totals (DB test asserts `tiers == {}`).

## 13. Frontend consistency

Primary helpers used across React and static surfaces; modern findings display evidence-aware tiers, legacy findings are labelled, UNDETERMINED remains distinct, LOW is never described as safe, and discovery candidates remain score-free. 106 frontend tests pass.

## 14. Evidence freshness

Single timestamp policy; stale/expired/future/unknown handled explicitly; cache hits retain original observation time; CT is historical; confidence reflects freshness; threat scoring cannot invent fresh observations. 0 incorrect stale/current classifications in benchmark.

## 15. Benchmark before/after

Command: `python -m tests.cp91f.benchmark --out tests/cp91f/data/benchmark_results.json`

| Measure | Before | After |
|---|---|---|
| Map threat-tier mismatches | not represented (legacy `geo.threats`) | 0 |
| Freshness source | adapter flags | timestamps + TTL + explicit expiry |
| Candidate total after reload | lost (capped sample length) | preserved with exactness flag; old scans bounded |
| Frontend classification | partially modern | primary helpers across React/static |
| Incorrect stale/current classifications | not measured | 0 |
| Generated-only findings exposed | 0 | 0 |
| Unsupported positive threat claims | 0 | 0 |
| API/export parity | true | true |
| Cluster basis mismatches | 0 | 0 |

Consolidated local processing 4.0s including re-running the CP9.1E suite. Synthetic fixture counts only; no real-world accuracy claim.

## 16. Security validation

SSRF, DNS-rebinding, redirect restrictions, Playwright sandbox, authentication, CSRF, tenant RLS, rate limits, AI quotas, request-size limits, evidence provenance, fixture/live separation and verification budgets remain green. No new providers, paid calls, infrastructure or deployment.

## 17. Test results

- Full backend: **685 passed, 418 skipped, 8 subtests passed** (61.80 s). All CP9.1A–E suites pass.
- Full frontend: 106 passed; lint exit 0; production build exit 0 (pre-existing chunk-size warning).
- Database/RLS: CI-disposable PostgreSQL; green. No migration validation needed.
- AI context tests use mocked responses; no external model calls.

## 18. CI status

Recorded in the publication commit.

## 19. Remaining limitations

- Provisional risk weights remain uncalibrated; no approved labeled dataset.
- Cluster/impact cross-layer reuse of legacy signals remains documented technical debt (not a classification mismatch after CP9.1E alignment).
- Legacy static UI is consistent but still a separate implementation from React.
- Old scans cannot recover an exact candidate total; they are explicitly bounded.
- Freshness states depend on observation timestamps being present; missing timestamps remain UNKNOWN by design.

## 20. CP9.1 closure decision

**PASS, CP9.1 ENGINEERING VALIDATION CLOSED.** All five consistency issues are resolved, required regressions pass, and no critical detection-integrity defect remains. This does not mean statistically validated real-world accuracy or production readiness.

## 21. Recommendations for CP10 readiness

Gate CP10 on owner approval of: (a) an appropriately licensed labeled dataset and calibration procedure, (b) provider licensing decisions, (c) deployment/staging approval, and (d) a plan to converge the static UI with the React workbench. CP10–CP14 remain out of scope here.

**Implementation SHA:** `dc38d751841cbb5d6fad90e77ea74fa63f3be4f5`.
**Follow-up SHAs:** `cca6f203be7d000622f0a63e999212cf47747034` (additive schema fields omitted from the first staged set) and `41177e55f4e549b352a95c1e5a3c12acb2505c3f` (corrected expected tier count in a new persistence assertion). Both were test/packaging corrections; no detection behavior changed.

## GitHub CI (verified)

Final CI for `41177e55`:

- Backend Tests — `success`, check run `140026785029` (https://github.com/developerilahe/PROTEUS/actions/runs/45853807349/job/140026785029), 1101 passed, 2 skipped, 8 subtests passed.
- Frontend Tests, Lint and Build — `success`, check run `140026784912` (https://github.com/developerilahe/PROTEUS/actions/runs/45853807273/job/140026784912).
