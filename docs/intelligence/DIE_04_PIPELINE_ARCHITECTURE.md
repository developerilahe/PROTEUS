# DIE-04 — Pipeline Architecture (verified current execution flow)

**Status:** documentation only. No code, test, CI, Neon, network or live-scan action was performed by this document. Line numbers below are direct reads of the working tree at the original verification time (HEAD `8e4d1b0e` plus concurrent uncommitted work); the **PENDING integration** markers in the body are historical-at-authoring, not the current state. **Status reconciliation (DIE-05A closure):** at committed HEAD `e32f720c019bdd5eac931f70b4b96ea9b166913d` the helper implementations are committed and wired into `app.py` (`load_ownership_context` `:643`, `inspect_candidates` `:733`, `ownership_adjustment` `:781`); the "Final integration status (DIE-04)" section below is authoritative where it conflicts with the historical body.

## 1. Verified `before` flow of `_run_scan_job`

`app.py:533-944`:

| Step | Verified code | Behaviour |
|---|---|---|
| Claim | `:535-544` | Fresh session; `set_organization_context(claim_db, organization_id)` at `:536` **before** `persistence_service.claim_scan(...)` at `:537-543`; commit `:544`; non-claim returns `:545-546`. The organization id is the job argument, not request data. |
| Request / progress | `:548`, `:554-593` | `req = claimed.request` (`:548`). `progress()` opens a new session and applies org context every write (`:573-587`) with lease recheck; throttled by `progress_min_interval_seconds` (`:566-572`). |
| Resolver / cache | `:599-604` | `EnrichmentCache(source_ttl_overrides={"rdap": 86400, "crt.sh": 604800})`; `DynamicResolver(FIXTURE, online=req.online_enrich, cache=...)`. |
| Generation | `:607-611` | `generate(..., max_candidates=2000, rank_by_similarity=True)`. |
| Allowlist | `:612-613` | **Client-supplied only**: `{to_ascii(n) for n in req.allowlist} ∪ {to_ascii(req.brand)}`. No `OrganizationDomain` read in the scan (verified by grep of `app.py`). |
| Budgets | `:626`, `:632-636` | `DISCOVERY_CANDIDATE_CAP = 250`; `VerificationScheduler(max_requests=VERIFICATION_REQUEST_CAP if req.online_enrich else None)`; `plan`/`planned_domains`; `scan_started_at` `:637`. |
| Per-candidate loop | `:639-725` | (a) allowlist skip `:640-641`; (b) unselected → `budget_exhausted_assessment()` `:647-662`; (c) selected → `resolver.resolve` in a worker thread `:666-668`; (d) `_threat_intel_from_enrichment` `:669-671`; (e) `analyze_candidate(...)` **without** `enrichment=` `:672-674`; (f) `assess_verification(...)` **without** `inspection=` `:675-677`; (g) `VerificationSchema.from_assessment` `:678`; (h) `observations_from_enrichment(...)` `:682-686`; (i) `correlate_evidence` `:687`; (j) project first 20 observations by fingerprint `:690-693`, correlation `:694`, counters `:695-701`; (k) `should_emit_finding(finding is not None, assessment)` `:703-707` or retain as discovery candidate `:708-725`. |
| Post-loop | `:727-729` | Cache stats → `plan.counters`; `budget_snapshot`. |
| Cluster / inspect | `:731-756` | `sort_findings`, `build_campaign_clusters`, cluster counts `:733-743`; **only after** the emission gate, `inspect_findings(ordered, brand)` `:745-756` when `req.inspect_websites`, orchestrator present and `ordered` non-empty. |
| Final reassessment | `:758-811` | `assess_domain(... inspection=insp.model_dump() ...)` `:767-778`; re-sort `:780-796`; rebuild final findings with final tiers `:801-811`. |
| Serialization | `:813-935` | Per-finding confidence/impact `:813-846`; `FindingSchema` list with verification, observations, correlation, budget `:848-891`; `ThreatAssessmentSchema` + classification `:893-903`; geo `:905-913`; final clusters `:915-917`; `ScanResults` `:919-935`. |
| Persist / failure | `:937-944`, `:947-975` | `persist_results(app.state.db, scan_id, organization_id, worker_id, results)`. Wrapper `run_scan_job` maps `PersistenceError` → `persistence_error`, anything else → `engine_error`, and calls `mark_failed`. Scheduling at `:978-983`; startup recovery at `:199-203`. |

**Call graph (verified):** `_schedule_scan` → `run_scan_job` → `_run_scan_job` → `claim_scan`; `resolver.resolve` (`core/resolver.py:199-208`) → `lookup_enrichment` (`:210-360`) → `lookup_dns`/`lookup_rdap`/`lookup_reputation`/`lookup_certificates`/`lookup_ip` → `lookup_network_registration`/`lookup_ptr` (`core/enrichment/infrastructure.py:13-25`); `analyze_candidate`; `assess_verification`; `observations_from_enrichment` (`core/intelligence/adapters.py:135-294`) → `correlate_evidence`; `inspection_orchestrator.inspect_findings` (`core/inspection/orchestrator.py:59-119`) → `BrowserService.inspect`; `assess_domain`; `build_campaign_clusters`; `calculate_aggregate_impact`; `build_geo_data`; `_evidence_assessment_for`; `apply_primary_classification`; `persist_results`.

## 2. Ownership context loading — current vs intended

**Verified:** only scan claim/progress sessions carry RLS org context (`app.py:536,574`). There is no `OrganizationDomain` query in `_run_scan_job`; the only production allowlist is `app.py:612-613`. A helper (untracked at authoring, committed at `e32f720c`) `domain_ownership/integration.py` implements the intended read-only snapshot (`load_ownership_context`) and narrow adjustment (`ownership_adjustment`), with offline tests in `tests/test_ownership_integration.py`. At authoring it was **not imported by `app.py`** → **PENDING integration**; at `e32f720c` it is imported and called (`app.py:36,643,781`). Required wiring (now present): load inside the claimed session using the job's `organization_id`, apply `effective_status()`/`conflict_exists()` (`domain_ownership/service.py:138-149,152-158`), then extend the canonical protected set before the eligibility skip; count ownership skips as a distinct funnel reason.

## 3. Inspection scheduling before final eligibility — current vs intended

**Verified defect:** `assess_verification` at `app.py:675-677` has no `inspection`, so `_website_state()` (`core/verification.py:112-120`) returns `NOT_CHECKED`; `should_emit_finding` at `:703` cannot credit a live page. Inspection occurs later at `:745-756` and only rescores `:758-811`. `assess_verification` already accepts `inspection` (`core/verification.py:204-211`) and `_website_state` maps `final_url`/`title` → `ACTIVE`, `inactive`/`http_status >= 400` → `INACTIVE`, errors → `UNKNOWN` (`:112-120`). The intended two-phase loop (select/enrich → inspect → assess/emit) was **PENDING integration** at authoring and is wired at `e32f720c` (`app.py:720-750`). **Helper implemented and wired at `e32f720c`:** `core/inspection/orchestrator.py` exposes `inspect_candidates()` with an `InspectionCandidate` (candidate + facts + context), typed `InspectionOutcome` distinguishing timeout/connection/policy/browser failure, and keeps `inspect_findings()` as a compatibility wrapper; eligibility rejects generated-only/unsupported-navigation context. Constraints unchanged: cap 20 (`app.py:193-196`), failures stay `UNKNOWN`, no new provider request in the 8-request budget.

## 4. Final finding decision and evidence projection

- Gate: `should_emit_finding` = heuristic finding **and** `assessment.eligible` (`core/verification.py:342-344`); `eligible = current or historical` (`:242`), with `current` including `ACTIVE`/`INACTIVE` website states (`:224-229`), `INCONCLUSIVE` on failure (`:237-238`) and `GENERATED_ONLY` otherwise (`:240`). `budget_exhausted_assessment()` is `INCONCLUSIVE`, `eligible=False` (`:321-339`). Polarity is kept separate from outcome (`:247-266`).
- Evidence: `observations_from_enrichment` emits DNS/RDAP/CT/threat-repo observations and `IP_INFRASTRUCTURE` (`adapters.py:192-206`) and `WEBSITE_INSPECTION` (`:256-273`, only on `final_url`/`title`); no new I/O in that layer. `EvidenceObservationSchema` (`core/schemas.py:129-175`) has additive optional DIE-03/04 fields at `:151-169` (committed at `e32f720c`; `from_observation` filters unknown keys at `:171-175`). Serialization capped at 20 observations/domain (`app.py:690-693`); correlation at `:687,694`; 1 MiB JSONB guard at `persistence/service.py:42,86-91,220-222`; discovery candidates use a discriminator row (`persistence/service.py:44-47`).

## 5. Verified resource limits and timeouts

| Limit | Value | Evidence |
|---|---|---|
| Generated candidates | 2,000 | `app.py:607-611` |
| Retained discovery candidates | 250 | `app.py:626` |
| Live verification requests | 8 | `DynamicResolver.LIVE_CAP` `core/resolver.py:183`; scheduler `app.py:632-634`; `evaluation/adapters/baseline.py:76-79` |
| Inspections per scan | 20 | `core/inspection/orchestrator.py:34`, `app.py:193-196` |
| Observations per domain | 20 | `app.py:690-693` |
| IP lookups per domain | 4 | `core/resolver.py:184,286-294` |
| Whole scan / per-domain enrichment budget | 12 s / 3 s | `core/resolver.py:34-35,223-231` |
| Per-provider HTTP/socket timeout | 2 s | `core/resolver.py:236-239,291` |
| Navigation / extraction / screenshot timeout | 15 / 10 / 10 s | `core/inspection/models.py:61-67` |
| Max concurrent inspections / redirects | 3 / 5 | `core/inspection/models.py:70,73` |
| Ownership DNS TXT lookup | 3 s | `domain_ownership/service.py:299-301` |
| Ownership helper row bound | 1,000 rows / 2,000 domains | `domain_ownership/integration.py:38-39,202-223` |

## 6. Remaining constraints

1. DIE-GAP-001 (IP infrastructure into `DnsFacts`) — helper implemented (`core/enrichment/infrastructure.py:262-319`, `core/resolver.py:438-459`, `core/intelligence/adapters.py:192-199`); historical **PENDING integration/validation** was resolved at `e32f720c` (`app.py:756-758` passes `enrichment=`); see `DIE_04_INFRASTRUCTURE_EVIDENCE_INTEGRITY.md`.
2. DIE-GAP-002 (inspect-before-eligibility) — orchestrator helper implemented; historical **PENDING integration/validation** resolved at `e32f720c` (`app.py:733-750` inspects before the final `assess_domain`/emission decision).
3. DIE-GAP-005 (ownership in funnel) — helper is wired at `e32f720c`; B7 re-run is recorded as **PASS 6/6 original and 13/13 expanded** in `docs/intelligence/benchmarks/artifacts/die04_benchmark_results.json` (pure helper, no DB). Owner-signed inventory and safety review remain **PENDING**.
4. DIE-GAP-003 screenshot service split: the factory can share the lifespan-owned global browser (`core/inspection/orchestrator.py`); historical **PENDING wiring** resolved at `e32f720c` (`app.py` uses the shared browser for scan and screenshot paths).
5. `cached_from` lineage remains a contract target (`DIE_03_UNIFIED_EVIDENCE_CONTRACT.md:56,102`); no implementation was verified.
6. B8 stays `production_equivalent=False` with its difference list (`evaluation/runners/pipeline.py:23-39,151-155`); update the list after each wiring change.
7. Do not change generation/ranking/scoring caps — B1 historical reproduction depends on them (`DIE_02_BASELINE_RESULTS.md:29`).


## Final integration status (DIE-04)

`app.py::_run_scan_job` now loads a single tenant-scoped ownership snapshot, collects evidence for all scheduled candidates, calls `InspectionOrchestrator.inspect_candidates` BEFORE the final finding-emission decision, and computes one authoritative `assess_domain` result from completed evidence. The lifespan-owned `BrowserService` is shared with the orchestrator so screenshot references resolve. Caps remain 2,000 / 8 / 250 / 20. Controlled production-path E2E: 14 findings, 3 fixture-mapped inspections, screenshot 200 PNG, foreign-tenant results 404. This final status is the reconciled state at committed HEAD `e32f720c019bdd5eac931f70b4b96ea9b166913d`; the earlier PENDING markers describe the authoring-time tree only.
