# CP9.1C-2 Multi-Source Domain Intelligence — Implementation Report

**Status:** implemented and validated. No new live provider enabled, no migration, no shared Neon access, no deployment. CP9.1D not started.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, branch `main`, initial SHA `dc72bcb83bad905a74382c862ab660d4883aed8c` (local == remote, clean, 0/0 ahead/behind).
- Source of truth: actual modules at that SHA plus CP9.1 architecture/research and CP9.1A/B/C-1 reports. Several design-document assumptions were corrected by the code audit: dedicated evidence tables do not exist, `core/enrichment/collectors.py` does not exist, and the module-level `ENRICHMENT_CACHE` was not previously passed to `DynamicResolver`.

## 2. Existing provider inventory

| Source | Data | Status | Network / auth | Limits & failures | Cache / freshness | Contribution before CP9.1C-2 |
|---|---|---|---|---|---|---|
| Offline fixture resolver (`core/resolver.py:107-143`) | Synthetic DNS/TLS facts | Real code, synthetic data | None | No timeout | No cache; `source=OFFLINE FIXTURE` | Verification provenance `fixture`; reduced confidence |
| System DNS (`core/enrichment/dns.py:18-111`) | A/AAAA/MX/NS/TXT, SPF/DMARC | Real integration, opt-in | System resolver, no auth | 2s timeout; NXDOMAIN→NO_RECORDS; exceptions→LOOKUP_FAILED | Per-record cache; `checked_at` | DNS state, risk infra signals |
| RDAP (`core/enrichment/rdap.py:50-159`) | Registration / IP registration | Real integration, opt-in | HTTPS rdap.org, no auth | 5s; bootstrap 404→SOURCE_UNAVAILABLE; registry 404→NO_RECORDS | Cache key `(rdap.org, domain, …)` | Registration state, age signals; IP results collected but unused |
| crt.sh enrichment (`core/enrichment/certificates.py:23-67`) | Certificate names/dates | Real integration, opt-in | HTTPS crt.sh, no auth | 5s; 2 MiB cap; malformed→LOOKUP_FAILED | Cache; `checked_at`, `logged_at` | `certificate_observed`, historical state |
| VirusTotal / URLhaus (`core/enrichment/reputation.py:52-121`) | Abuse reputation | Real, credential-gated | API keys required | 5s; 404/no_results→NO_RECORDS; auth/429→SOURCE_UNAVAILABLE | Cache; `checked_at` (original `last_analysis_at` parsed but unused) | Threat-intel state and scoring signals |
| IP infrastructure (`core/enrichment/infrastructure.py`) | RDAP + PTR per address | Real, opt-in | Covered above | 2s; private IPs skipped | Cache per sub-lookup | **Collected but discarded** before this checkpoint |
| Browser inspection (`core/inspection/orchestrator.py`) | Page/forms/redirects | Real, opt-in | Local Playwright, SSRF-guarded | max 20; failures logged | `inspection.timestamp` | Website state and reassessment |
| IANA-bootstrap RDAP / CT discovery / secure HTTP (`core/discovery/*`) | Registration, CT discovery, verification | Implemented, **not reachable** from `/api/scan` | HTTPS, injectable fetchers | 5–20s; SSRF-hardened | Per-pipeline caches | Only used by `core/discovery/pipeline.py` |
| `tests/cp91a/providers.py` | All above | Test-only stubs | None | Fixed timestamps | N/A | Regression fixtures |

No mocked provider is represented as a production integration in this report.

## 3. Provider approval matrix

- **APPROVED (unchanged, existing permitted usage):** offline fixture resolver, system DNS, RDAP via public standard, local Playwright inspection. These remain the only live sources in the scan path.
- **CONDITIONAL (already present, credential/terms-gated; not newly enabled):** crt.sh community CT (no formal SLA), VirusTotal and URLhaus reputation (server-side keys; provider evaluation flags commercial licensing concerns). They remain opt-in exactly as before; no new network destination was added.
- **DEFERRED / REJECT:** Google Safe Browsing public API, OpenPhish community terms, VirusTotal public API in a commercial product, Shodan, Censys paid plans, SecurityTrails, AbuseIPDB, PhishTank, Cert Spotter, Google Web Risk pending owner licensing. No adapter or live call was added for any of them.

## 4. Normalized evidence model

New package `core/intelligence/` with `EvidenceObservation`: deterministic `observation_id`, canonical domain, `evidence_type`, `dimension`, `provider_id`, `upstream_source`, `request_id`, `observed_at`, `collected_at`, `expires_at`, `polarity`, bounded `value` (≤256 chars), `status`, `error_class`, deterministic `fingerprint`, `independence`, and a short opaque `raw_ref` (never a raw payload). `make_observation()` computes identity from domain/type/upstream/value/observation identity — collection time is excluded from the fingerprint.

## 5. Source attribution

`core/intelligence/adapters.py` translates existing `LookupResult`, `DnsFacts`, `DomainEnrichment`, threat-intel dicts and inspection results into observations without any provider call. Each observation carries the original provider source string and original `checked_at`/`last_analysis_at`. Threat reports now prefer the provider's original `last_analysis_at` (previously parsed but unused). Fixture-origin facts are tagged with `OFFLINE FIXTURE` and `LEGACY` polarity.

## 6. Duplicate correlation

`correlate()` sorts deterministically, collapses observations with identical fingerprints, records `duplicates_collapsed`, and keeps one canonical observation with all provider attributions implicit in the input set. Fingerprints never use collection time alone. Two stubs named differently but sharing an upstream report fingerprint collapse to one item (benchmark: 2 collapsed).

## 7. Source independence

Conservative rules: more than one provider on the same fingerprint → `SHARED_UPSTREAM`; same upstream label shared across types → `SHARED_UPSTREAM`; corroboration requires a different verification dimension from a different upstream → `INDEPENDENT`; otherwise `UNKNOWN`. Two provider names never automatically mean independent confirmation (benchmark: 6 independent, 2 shared-upstream cases represented in fixtures).

## 8. Contradiction handling

Same-dimension, same-type observations with conflicting values/polarity and timestamps within 24 hours are `CONTRADICTORY`; observations farther apart are `TEMPORAL_EVOLUTION` and are not treated as simultaneous contradictions. Both are preserved with observation IDs, dimension and reason; nothing is averaged or selected by "highest risk". Benchmark: 1 contradiction across 15 synthetic cases.

## 9. Freshness and caching

`EnrichmentCache` gained additive per-source TTL overrides and observability counters (`hits`, `misses`, `expiries`, `entries`) without changing default behavior. `app.py` now actually passes a cache instance to `DynamicResolver` (previously the module-level cache was unused), with RDAP 86,400s and crt.sh 604,800s overrides while DNS keeps 300/60s. Evidence-level TTL metadata (`EVIDENCE_TTL_SECONDS`) records type-specific freshness: DNS 300s, RDAP 1 day, CT 7 days, reputation 1 hour, website/IP 300/3600s. Cached `LookupResult` objects retain original `checked_at`; the adapter marks an observation `CACHE_HIT` when its observed time predates the scan start, so cache hits are not reported as fresh network lookups.

## 10. DNS/RDAP improvements

No provider behavior was changed (no new retries or network destinations). Improvements are in normalization, explicit status mapping (`NO_RECORD`, `TIMEOUT`, `RATE_LIMITED`, `ERROR`, `CACHE_HIT`, `BUDGET_EXHAUSTED`), freshness metadata, and budget accounting. NXDOMAIN remains a negative DNS observation and never implies non-registration; RDAP not-found is recorded within registry response semantics; timeouts remain `INCONCLUSIVE`.

## 11. CT integration status

`core/enrichment/certificates.py` was already reachable when `online_enrich=True`; it was not newly enabled. This checkpoint normalizes its `FOUND`/empty/failed results and preserves `logged_at`/`not_before` distinct from collection time. Brand-wildcard CT discovery (`core/discovery/certificate_transparency.py`) remains offline-only and disabled in `/api/scan`. No unapproved high-volume CT querying was added.

## 12. Threat-intelligence integration status

Existing VirusTotal/URLhaus adapters remain credential-gated and opt-in. Normalization now distinguishes positive reports, no-known-report, stale reports (`last_analysis_at`), provider errors and rate limits; a missing match is never a safety claim, and shared fingerprints are collapsed rather than counted twice. No commercial integration was enabled.

## 13. Verification scheduling

`core/intelligence/orchestrator.py::VerificationScheduler` deterministically plans candidates in existing discovery-priority order. Stages: 1 = reuse fresh evidence (no request), 2 = low-cost existence verification, 3 = candidates queued for website inspection, 4 = `unverified_budget` when the request budget is exhausted. It deduplicates by domain and never uses maliciousness risk as priority. CP9.1B eligibility is unchanged; `budget_exhausted_assessment()` returns `INCONCLUSIVE`/ineligible, never `GENERATED_ONLY`, so unverified candidates are not mislabeled.

## 14. Request-budget accounting

`BudgetCounters` records candidates considered, duplicates collapsed, requests, cache hits, failures, successful observations, budget-exhausted candidates and retries. One request equals one `DynamicResolver.resolve()` call, preserving the existing `LIVE_CAP = 8` semantics. Retries are explicitly 0 — no retry loop was added. Failed requests still count as requests and are recorded as inconclusive; cache hits are counted separately. Benchmark: 8 requests, 301 candidates skipped by budget, 3 duplicate candidates collapsed, 0 retries.

## 15. API changes

Additive fields on `FindingSchema`: `evidence_observations`, `evidence_correlation`, `verification_budget`. New additive schemas `EvidenceObservationSchema`, `EvidencePairSchema`, `EvidenceCorrelationSchema`. All pre-existing fields, statuses, tiers, fixture/live provenance and discovery-candidate separation are unchanged. No secrets or raw provider payloads are exposed.

## 16. Persistence decisions

No migration and no new tables. All new fields are optional with defaults and live inside the existing `scan_findings.payload` JSONB column; `PAYLOAD_VERSION` remains 1 so historical scans still load. Observation arrays are capped at 20 per finding (sorted by fingerprint) to stay well below the 1 MiB payload limit. Dedicated tenant-owned evidence tables remain a future design option, not a CP9.1C-2 requirement.

## 17. Frontend changes

Minimal: optional DTOs for evidence observations/correlation/budget; `normalizeFinding` passes them through unchanged; DossierPane Overview shows normalized observation count, shared-upstream count and a retained-contradiction warning. Raw provider responses are never rendered. No redesign.

## 18. Benchmark results

Command: `python -m tests.cp91c2.benchmark --out tests/cp91c2/data/benchmark_results.json`

| Metric | Previous checkpoints | CP9.1C-2 |
|---|---|---|
| Normalized observations exposed | 0 | 16 successful (13 positive, 3 negative, 4 inconclusive) |
| Duplicated upstream observations collapsed | not represented | 2 |
| Independent observations | not represented | 6 |
| Contradictions retained | not represented | 1 |
| Provider failures | implicit | 4 |
| Cache hits | not observable | 1 (separate from requests) |
| Verification requests | implicit cap 8 | 8 explicit, 301 candidates skipped, 3 duplicates collapsed |
| Evidence-backed findings (21 fixtures) | 15 | 15 (unchanged) |
| Generated-only hypotheses | 2 | 2 (unchanged) |
| Verification cost per eligible finding | unavailable | 0.533 requests |
| Processing latency | not measured | local synthetic measurement only |

15 deterministic scenarios cover two independent positives, shared upstream, duplicate DNS, conflicting RDAP, stale positive, newer negative, CT-only, threat-only, outage, rate limit, partial enrichment, cache hit/expiry, mixed polarity and unverified-after-failures. Real-world precision/recall remain explicitly unmeasured.

## 19. Security validation

No new network destinations, credentials, paid services or infrastructure. Provider endpoints remain those already approved/conditional in the existing code; SSRF, DNS-rebinding, URL normalization, browser sandbox, tenant RLS, CSRF, session auth, rate-limit and provenance regression suites remain green. Observation values and references are bounded; no raw payloads or secrets are stored.

## 20. Test results

- New: `tests/test_cp91c2_intelligence.py` (normalization, fingerprints, bounds, dedup, independence, contradiction/time evolution, adapters, freshness, cache hits, scheduler budgets, API/export compatibility) and `tests/cp91c2/test_cp91c2_benchmark.py`.
- Full backend suite: **637 passed, 417 skipped, 8 subtests passed** (44.51 s). All CP9.1A/B/C-1 tests remain passing.
- Frontend: 98 passed; lint exit 0; production build exit 0 (pre-existing chunk-size warning).
- Database/RLS tests are CI-gated with disposable PostgreSQL; no schema change was made, so migration validation was not applicable. Shared Neon untouched.

## 21. Known limitations

- IP-infrastructure observations are now normalized but still do not affect risk scoring (kept out of scope).
- Stage 1 cache reuse is inferred from preserved `checked_at`; the cache itself does not expose per-result hit flags.
- Staging is a scheduling model over the existing resolver, which still fans out DNS/RDAP/CT/reputation in one call; true per-provider staged invocation would require a resolver refactor.
- Observation arrays are capped at 20 per finding; very rich investigations may need a dedicated evidence endpoint later.
- No approved labeled real-world dataset exists; benchmark coverage is synthetic only.
- Conditional providers (crt.sh, reputation APIs) remain dependent on owner licensing decisions.

## 22. CP9.1D scoring handoff

Prerequisites: owner decisions on provider licensing, benchmark dataset source/license, and live CT/registration policy. Recommended scope: calibrate evidence-quality and confidence separately from risk; use correlation results (independent vs shared-upstream) to weight confidence, not maliciousness; calibrate thresholds on labeled malicious/benign lookalikes; keep negative-only and inconclusive observations out of positive risk claims; preserve `LEGACY` semantics for historical findings. Existing fixtures and stubs are reusable. No CP9.1D code was written here.

## 23. Final decision

**CP9.1C-2 — PASS WITH LIMITATIONS.** Provider inventory and approval matrix are documented; normalized evidence observations with provenance, timestamps, polarity and freshness are implemented; duplicate upstream observations are collapsed; source independence is conservative; contradictions and time evolution are preserved; provider failures remain inconclusive; verification scheduling and request budgets are explicit; caching preserves original observation times; API, exports and frontend remain compatible; full regression suites and the offline benchmark are green. No unapproved provider was enabled, no database or shared Neon change occurred, and no deployment was performed. Limitations are documented above.

**Implementation SHA:** `7f651093800201b8b9a219b4fcc8c416fd7bef8f`.
**CI-fix SHA:** `79ee209574bc6dea88d5abbcd04989567f6344a7` (one-line test-compatibility fix: the verification budget now uses the module-level `VERIFICATION_REQUEST_CAP = 8` instead of `DynamicResolver.LIVE_CAP`, because DB-backed tests monkeypatch that class and the attribute lookup failed the scan).

## GitHub CI (verified)

Final CI result for `79ee2095`:

- Backend Tests — `success`, check run `139955146744` (https://github.com/developerilahe/PROTEUS/actions/runs/45833220190/job/139955146744), 1052 passed, 2 skipped, 8 subtests passed.
- Frontend Tests, Lint and Build — `success`, check run `139955146827` (https://github.com/developerilahe/PROTEUS/actions/runs/45833220244/job/139955146827).
