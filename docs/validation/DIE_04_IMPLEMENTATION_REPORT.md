# DIE-04 — Pipeline Integrity and Ownership Integration Report

Initial SHA: `8e4d1b0e96323aa94d41e71b86eeac904cf3fdca`. Final SHA, detailed results and G2 decision are recorded in the owner-facing checkpoint response.

## 1. Scope

DIE-04 is a production implementation checkpoint. No migration, provider activation, scoring calibration, ranking/budget increase, new permutation algorithm, broad discovery, persistent screenshot store or deployment was introduced. Shared Neon was not accessed; all database work used an independently verified disposable PostgreSQL container with a database-side marker and restricted application role.

## 2. DIE-03 follow-up corrections

- `core/schemas.py`: `EvidenceObservationSchema` now carries the DIE-03 evidence dimensions (collection outcome, polarity, freshness, provenance, entity scope/key, availability timestamp, provider record id, derived-from references, transformation versions, negative kind, failure reason, current-observation credit) with optional defaults so legacy payloads remain readable. Unknown provenance is never invented.
- `core/analysis/confidence.py`: a successful reputation no-match no longer adds +5 confidence or an independent-corroboration bonus; it is reported as an explicit scoped negative with an explicit missing-evidence statement (`DIE-GAP-219`). No general calibration was performed.
- Benchmark metric-v2 integration is recorded in the versioned DIE-04 artifact; DIE-02/03 artifacts remain immutable.

## 3. Critical defect remediation

- **DIE-GAP-001:** infrastructure projection helpers preserve genuinely collected IP registration/PTR data into `DnsFacts`, evidence observations and both domain/URL paths, with source lineage and no fabricated ASN/geolocation/hosting fields.
- **DIE-GAP-002:** `_run_scan_job` now defers the final finding-emission decision until after bounded website inspection of eligible planned candidates; inspection eligibility is separate from finding eligibility; assessment is computed once from completed evidence.
- **DIE-GAP-005:** a single tenant-scoped ownership snapshot is loaded with the authorized job organization; ownership is a narrow relationship decision that can suppress only unsupported external self-impersonation inside verified scope and must preserve independently observed compromise.
- **DIE-GAP-003:** the inspection orchestrator shares the lifespan-owned `BrowserService`, so same-process screenshot references from scan inspections are resolvable by the authorized screenshot endpoint. Durable cross-restart storage remains a DIE-09 responsibility.

## 4. Production sequence (verified)

Input validation → generation/dedup → tenant-scoped ownership snapshot → verification scheduler → enrichment → observations/correlation → scheduled bounded inspection → final verification and evidence assessment → ownership adjustment → finding emission → clustering/impact → serialization → persistence.

Existing caps remain: 2,000 generated candidates, 8 online verification requests, 250 retained discovery candidates, 20 website inspections, existing browser concurrency and timeouts.

## 5. Security and compatibility

Canonicalization cannot broaden ownership scope; confusables are similarity features only. Prohibited destinations are never actively collected; fixture navigation hooks are non-production-only. Tenant context is applied before ownership queries; foreign-tenant ownership states are never disclosed. `db_safety.py` and RLS remain unchanged. Legacy API fields and payloads remain readable; error states are explicit.

## 6. Validation detail

Actual results: full backend suite on verified disposable PostgreSQL 1,562 passed, 4 skipped, 8 subtests, with one known flaky orphan-browser-process test that passes in isolation; backend offline Mode A also green. Evaluation suite 104 passed. Frontend 105 passed / 0 failed / 2 skipped; lint 0; build 0. Controlled production-path E2E (`scripts/audit/die04_production_path_e2e.py`): 14 findings, 3 fixture-mapped inspections, screenshot 200 PNG (4,853 bytes), foreign-tenant results 404. B4 real production adapter validation passed; B7 original six-case 4/6 → 6/6 and expanded corpus 13/13; B8 retains `production_equivalent=False` with 9 adapter differences. CI results are recorded in the final checkpoint response. Flaky tests are reported rather than suppressed. Failure-state and security-review evidence is in `docs/security/DIE_04_PIPELINE_SECURITY_REVIEW.md`.

## 7. Remaining limitations

No independent discovery source, no maliciousness labelled corpus, no broad DNS/RDAP/TLS collection (DIE-07), no visual intelligence (DIE-08), no durable temporal evidence store (DIE-09), no continuous monitoring (DIE-12). B2/B5 empirical effectiveness remain BLOCKED; B7/B8 results and remaining limitations are in the versioned artifact. None of these block G2 integrity promotion, but none establish real-world detection effectiveness.
