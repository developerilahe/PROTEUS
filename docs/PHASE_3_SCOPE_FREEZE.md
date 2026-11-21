# PROTEUS — Phase 3 Scope Freeze

**Date:** 2026-11-20  
**Branch:** `main`  
**Latest commit:** `37d85b0`  
**Status:** FROZEN

## A. Delivered Capabilities

The following capabilities are now present in `main` as part of Phase 3:

### Async Scan API with Progress Polling
- `POST /api/scan` — async scan submission returning a `scan_id`
- `GET /api/scan/{id}/status` — progress polling with progress_pct, current_step, findings_so_far
- `GET /api/scan/{id}/results` — completed scan results with findings

### Background Job Processing
- `BackgroundTasks`-based job queue for async scan processing
- In-memory job store (`scan_jobs` dict)
- UUID-based scan IDs
- Job state tracking (PENDING, RUNNING, COMPLETE, FAILED)

### Background Job Processing (BackgroundTasks)
- UUID-based scan IDs
- Job state tracking (PENDING, RUNNING, COMPLETE, FAILED)

### Async Scan Schemas (core/schemas.py)
- `ScanRequest`, `ScanResponse`, `ScanProgress`, `ScanResults`
- `FindingSchema`, `CandidateSchema`, `DnsFactsSchema`, `SignalSchema`
- `InspectionResultSchema`, `FindingSchema`, `Finding`
- `Tier`, `Status`, `ScanStatus`, `TakedownChannel`

### Website Inspection Infrastructure (core/inspection/)
- `BrowserService` — managed Playwright Chromium lifecycle, sandboxed, headless
- `InspectionOrchestrator` — eligible candidate selection, max inspections cap, failure isolation
- `generate_misp_event` — MISP event generation from finding evidence
- In-memory job queue via FastAPI BackgroundTasks

### Progress Polling UI (static/app.js)
- Async scan flow with scan_id tracking
- Progress polling UI
- Export integration (CSV, JSON, MISP)

### API Tests (tests/test_api.py)
- 23 tests covering schemas, endpoints, full scan workflow, exports

### Engine Tests (tests/test_engine.py)
- 16 tests covering permutation techniques, scoring, provenance, normalization

### Evidence-aware Reassessment (Phase 3 completion)
- `FindingSchema` includes `initial_score`, `initial_tier`, `initial_signals`, `confidence_score`
- `inspection` field on `FindingSchema` holds `InspectionResultSchema`
- `run_scan_job()` calls `assess_domain()` after inspection using actual `InspectionResultSchema`
- Final findings re-sorted by final scores
- Aggregate impact recalculated from final findings
- MISP export uses final assessment data
- Export CSV/JSON includes inspection data

## B. Architecture and Integration Points

### Inspection Orchestrator (`core/inspection/orchestrator.py`)
- `InspectionOrchestrator` class — dedicated service for website inspection
- Selects eligible candidates (live DNS: A/AAAA records, not MX-only)
- Respects `max_inspections` cap (default 20)
- Wraps each inspection in error handling so one failure cannot terminate the scan
- Returns `dict[str, InspectionResultSchema]` keyed by domain

### Browser Service Lifecycle (`core/inspection/browser.py`)
- `BrowserService` — launched Chromium once, reused across inspections
- Fresh browser context per inspection (no shared cookies/storage/sessions)
- Chromium sandboxing enabled (never `--no-sandbox`)
- Navigation timeout enforcement (default 15s)
- Download blocking at context level
- Concurrency semaphore (default 3)
- Contexts closed in `finally` block even on failure
- `generate_misp_event()` — MISP event from finding evidence
- `navigation_result_to_schema()` — converts internal result to API contract

### Evidence Models and Schemas (`core/schemas.py`)
- `InspectionResultSchema` — API contract for scan results
- `CandidateSchema`, `DnsFactsSchema`, `SignalSchema`, `FindingSchema`
- `FindingSchema` includes `inspection`, `initial_score`, `initial_tier`, `initial_signals`, `confidence_score`
- `FormEvidenceSchema`, `RedirectHopSchema`, `ScreenshotRefSchema`, `ImageSchema`

### Scan Pipeline Integration (`app.py`)
- `run_scan_job()` — background job orchestrating: generate → permute → resolve → score → inspect → assess → results
- `inspect_websites` flag on `ScanRequest`
- `InspectionOrchestrator` instance managed via FastAPI lifespan
- `GET /api/scan/{id}/status` — progress polling
- `GET /api/scan/{id}/results` — completed results
- `GET /api/export/csv`, `GET /api/export/json`, `GET /api/export/misp/{domain}`
- `POST /api/takedown/{domain}`

### Risk/Confidence/Business-Impact Reassessment (`core/analysis/__init__.py`, `risk.py`, `confidence.py`, `impact.py`)
- `assess_domain()` — unified assessment called after inspection
- `calculate_risk()` — accepts `inspection` parameter, uses `extract_branding_signals()`, `extract_form_evidence_signals()`, `extract_redirect_signals()`
- `calculate_confidence()` — accepts `inspection` parameter
- `assess_business_impact()` — accepts `inspection` parameter
- Fixture-generated DNA (`get_brand_dna()`) excluded from branding signals; only live inspection observations contribute

### Screenshot Storage and Retrieval (`app.py`, `core/inspection/browser.py`)
- Screenshots stored under `data/screenshots/` (outside static/)
- SHA-256 hash for each screenshot
- Reference ID includes domain hash + timestamp + kind
- No filesystem paths exposed in API responses
- `GET /api/screenshot/{scan_id}/{reference_id}` — allowlisted retrieval (reference_id must belong to a finding in the scan)

## C. Known Limitations

| Limitation | Impact |
|------------|--------|
| Screenshot reference mappings in-memory | Lost on process restart; authorized `reference_id`s return 404 after restart |
| BrowserService single-event-loop | Not multi-worker safe; designed for FastAPI's asyncio loop |
| SSRF via DNS rebinding | Pre-flight validation + post-navigation re-validation; network-level egress controls required for production |
| Fixture-generated DNA in `FindingSchema.dna` | Present but excluded from risk scoring; display-only |
| In-memory scan job store | State lost on restart; not multi-worker safe |
| MISP export | Basic event generation; no real MISP server integration |
| Takedown report | Template-based; not actually submitted to registrars |
| Dashboard UI | Basic polling UI; no real-time WebSocket updates |
| Rate limiting | Not implemented on API endpoints |
| Authentication | Not implemented on API |

## D. Frozen Scope

Phase 3 is **FROZEN**. No new capabilities, refactoring projects, architectural changes, or enhancements should be added to Phase 3.

Only the following changes are permitted:
- Critical security fixes
- Reproducible bug fixes
- API contract corrections
- Regression tests required for those fixes

Every permitted change must be documented.

## E. Completion Criteria

Phase 3 is considered complete when:

- [x] Its implementation is merged into `main` (commit `37d85b0`, plus fix commit `37d85b0`)
- [x] The full test suite passes on `main` (182 tests)
- [x] API and export contracts verified
- [x] Known limitations documented
- [x] Scope-freeze document committed
