# CP9.1A Detection Baseline and Regression Harness Report

**Mode:** implement → test → validate → report. Planning only for CP9.1B–E; no production detection behavior changed.

## 1. Repository baseline

- Repository: `developerilahe/PROTEUS`, branch `main`.
- Initial synchronized SHA: `573720af568af3a6cc4f3705b26c64fc626745a6` (local HEAD, `origin/main`, 0/1 ahead/behind before edits, tracked tree clean).
- Worktree: `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`.
- Protected checkout `C:\Users\hm\PROTEUS` was not modified.
- Approved design baseline: `docs/architecture/CP9_1_DOMAIN_INTELLIGENCE_IMPROVEMENT_PLAN.md` and supporting CP9.1 research/validation documents. No conflict between the plan and current implementation was found that required silent redesign; discrepancies are recorded in section 10.

## 2. Files inspected

Production: `app.py` (scan pipeline 499–531, status mapping 345–353), `core/scoring.py`, `core/analysis/risk.py`, `core/permutations.py`, `core/discovery/deduplication.py`, `core/models.py`, `core/schemas.py`, `core/resolver.py`, `core/enrichment/models.py`, `core/enrichment/reputation.py`, `core/exporters.py`, `frontend/src/lib/presentation.ts`, `frontend/package.json`, `tests/conftest.py`.

Existing tests: `tests/test_engine.py`, `tests/test_analysis.py`, `tests/test_permutation_integration.py`, `tests/validation/*`, `frontend/tests/contract.test.mjs`.

## 3. New test files

**Backend (all under `tests/cp91a/`):**

| File | Purpose |
|---|---|
| `providers.py` | 13 reusable offline provider stubs (DNS success/NXDOMAIN/timeout, RDAP observed/not-found/unavailable/rate-limited, CT historical, reputation match/no-result/error, threat match/stale, duplicate and conflicting report helpers). Fixed UTC timestamps, `stub:` source labels, no credentials. |
| `fixtures.py` | 21 deterministic `FixtureCase` records and in-memory `CaseEvidence` builder. All domains use reserved `.example` suffix. |
| `test_baseline_detection.py` | 16 characterization tests reproducing current generated-only findings, data-source behavior, allowlisting, fixture/offline scans, and nonblocking future-spec validation. |
| `test_permutations.py` | 17 parameterized technique tests plus determinism, dedup, bounds, Unicode/IDN, public suffix, allowlist, metadata, length-gap and immutability coverage. |
| `test_contract.py` | API schema/export/scan-request characterization and proposed-field documentation. |
| `test_provider_stubs.py` | Stub status invariants, determinism, credential-free source labels. |
| `test_benchmark.py` | Benchmark determinism and expected counts. |
| `benchmark.py` | Offline benchmark runner. |
| `specs/future_behavior.json` | 8 machine-readable CP9.1B expectations, explicitly nonblocking. |
| `specs/future_api_fields.json` | Proposed future API fields, explicitly not in the current contract. |
| `data/baseline_results.json` | Generated baseline benchmark output. |

**Frontend:** `frontend/tests/cp91a-presentation-baseline.test.mjs` (10 characterization tests). `frontend/package.json` test script extended by one file; no production frontend code changed.

## 4. Current pipeline characterization (verified against HEAD)

`app.py:500` generates up to 2,000 candidates; `app.py:508-527` resolves and calls `analyze_candidate` for each non-allowlisted candidate. `core/scoring.py:183` returns a `Finding` whenever `calculate_risk` produces at least one signal. Technique and lexical signals are unconditional, so `facts=None` still yields a scored finding. `app.py:345-353` maps non-fixture, non-live results to `UNRESOLVED`. `frontend/src/lib/presentation.ts:81` then renders "No active hosting is currently observed for this candidate."

Verified with executable tests:

- `generated_only`: no RDAP/DNS/CT/HTTP/threat evidence → **WATCH, score 47**, signals `technique_baseline` (heuristic) + `brand_in_registrable` (lexical). No existence signal.
- `dns_resolves`: adds `a_record` with provenance `observed`; score 52.
- `rdap_registered`, `rdap_not_found`, `rdap_unavailable`: identical score 47 — enrichment RDAP state is not consumed by `calculate_risk`.
- `ct_historical_only`: no certificate-derived signal; score unchanged at 47.
- Provider failures (rate limit/outage/timeout) still emit findings and add no safety signal.
- Conflicting observations remain side by side; no conflict signal is produced.
- Stale threat intel is dropped by `extract_threat_intel_signals` rather than shown as stale.
- Exact brand match and allowlisted registrable domains return `None`.
- Offline `FixtureResolver` and `DynamicResolver(online=False)` perform no live calls; unknown candidates still become findings.

## 5. Permutation technique coverage

`core/permutations.py:11-29` declares **17** techniques; `generate("acmecorp.com", max_candidates=5000)` emitted all 17. Each technique has a parameterized test asserting metadata (`family`, `importance`, contributing-technique weight), provenance, a `technique_baseline` risk signal, and a positive finding score. Additional tests cover determinism, deduplication by ASCII form, bounds (1/10/500/2000), empty/negative inputs, Unicode and Punycode normalization, public-suffix registrable handling, allowlisting, and immutability. No permutation production code was changed or expanded.

## 6. Domain verification fixture matrix

21 cases: `generated_only`, `rdap_registered`, `rdap_not_found`, `rdap_unavailable`, `dns_resolves`, `dns_nxdomain`, `dns_timeout`, `registered_no_dns`, `ct_historical_only`, `http_active`, `http_timeout`, `threat_match`, `threat_no_result`, `conflicting_sources`, `stale_evidence`, `idn_domain`, `legitimate_brand`, `benign_lookalike`, `duplicate_upstream_report`, `provider_rate_limit`, `provider_outage`.

Each case records independent registration, DNS, CT, HTTP, threat, and freshness conditions. Negative DNS results are not treated as non-registration; unknown/outage states are distinct; duplicate upstream reports share one fingerprint with two provider labels. All cases are synthetic `.example` records with fixed timestamps and no network path.

## 7. API contract baseline

`FindingSchema` has 26 fields (full set asserted in `test_contract.py`); `ScanResults` has 12 fields. Status values: `LIVE INFRA`, `FIXTURE`, `DRIFT DETECTED`, `UNRESOLVED`. Tiers: `CRITICAL`, `HIGH`, `WATCH`, `LOW`. `ScanRequest` defaults are `online_enrich=False`, `inspect_websites=False`, `allowlist=[]`. Signal provenance survives into the contract (e.g. `threat_intel`, `heuristic`). JSON export shape is `{brand, count, findings}`; CSV header is the existing `CSV_COLUMNS`. No verification fields exist in the current contract; proposed fields are documented in `specs/future_api_fields.json` and asserted absent.

## 8. Frontend presentation baseline

10 tests characterize: UNRESOLVED wording, generated-only high-score wording, live DNS takeaway, registered-without-DNS, historical CT freshness label, missing-evidence messages, provider outage via `confidence_missing`, fixture provenance, score thresholds, and non-activation of the future spec. The current wording is misleading because it states a fact about hosting ("No active hosting is currently observed") when verification was not performed or was inconclusive; an `UNRESOLVED` finding with score 84 still renders it. No production UI text was changed.

## 9. Benchmark metrics and actual results

Command (from repository root):

```
python -m tests.cp91a.benchmark --out tests/cp91a/data/baseline_results.json
```

Actual output (offline fixtures only):

| Metric | Value |
|---|---|
| Total candidates | 21 |
| Generated-only candidates | 2 |
| Candidates with existence evidence | 13 |
| Candidates with current activity evidence | 9 |
| Candidates with historical-only evidence | 1 |
| Unresolved candidates | 2 |
| **Risk-scored generated-only candidates** | **2** |
| Findings emitted | 20 |
| Tier counts | CRITICAL 2, HIGH 4, WATCH 14 |
| Score range | 47–84 |
| RDAP observed / negative / unknown-failed | 3 / 1 / 3 |
| DNS resolved / negative / unknown-failed | 9 / 2 / 2 |
| CT observed | 1 |
| Reputation positive | 4 |
| Duplicate observations | 1 |
| Provider failure cases | 4 |
| Fixture processing time | 5.386 ms (measurement only) |

Real-world precision, recall and production latency are explicitly marked "not measured". Re-running the benchmark produced identical counts apart from the timing field.

## 10. Confirmed defects

1. **Root cause reproduced:** generated-only candidates with no existence evidence receive risk tiers and enter the findings path (`app.py:500-527`, `core/scoring.py:183`).
2. Registration evidence (RDAP) is carried in enrichment but has no effect on finding fields or score.
3. Historical certificate evidence has no effect on scoring or presentation; it is indistinguishable from no evidence in the findings view.
4. Stale threat intelligence is silently suppressed instead of being represented as stale.
5. Deduplication (`core/discovery/deduplication.py:30-40`) merges provenance and takes the maximum weight while retaining the first technique label, so a candidate's weight can come from a different technique than the one it reports.
6. `generate()` does not enforce the DNS 63-character label limit; a 70-character brand produced 83-character labels.
7. `core/analysis/risk.py` contains `extract_registration_signals` and `extract_dns_infra_signals`, which raise `KeyError` (`registration`, `dns_infra`) because those keys are absent from `CATEGORY_CAPS`. They are not called by `calculate_risk`, so there is no current production impact; this is latent dead code for CP9.1B review.
8. Frontend inactive-hosting wording is presented as fact for unverified `UNRESOLVED` findings.

Items 1–4 and 7–8 are recorded for CP9.1B; none were fixed in CP9.1A.

## 11. Known limitations

- Legacy scan/API/RLS/database tests skipped (416 skipped) because no disposable PostgreSQL test URLs were configured; shared Neon was not touched. Two live tests skipped because `PROTEUS_LIVE_DNS` / `PROTEUS_LIVE_ENRICHMENT` were not set.
- Benchmark timings are local measurements on fixtures, not production performance data.
- Fixture labels are synthetic; they do not establish real-world precision or recall.
- Frontend tests are function-level characterization of `presentation.ts`, not browser rendering tests. Windows Playwright cleanup limitations remain as previously documented.
- Future behavior is stored as machine-readable specifications, not executable red tests against production.

## 12. CP9.1B activation requirements

Activate `tests/cp91a/specs/future_behavior.json` expectations (8 items) and `future_api_fields.json` after verification-first implementation. CP9.1B must: keep generated-only candidates out of main findings; keep registration and DNS states distinct; represent unknown without treating it as unregistered; treat provider failure as reduced completeness; separate historical from current evidence; preserve provenance; preserve fixture/live labels; and keep allowlisting. Replace the frontend inactive-hosting wording for unverified cases and fix latent defects 5–7 only under CP9.1B scope. Activate only after owner approval.

## 13. Test results

- New backend harness: **60 passed** (`pytest -q tests/cp91a`).
- Full backend suite: **586 passed, 416 skipped, 8 subtests passed** in 33.05 s.
- Frontend: **96 passed, 0 failed** (86 existing + 10 new).
- Frontend lint (`tsc --noEmit`): exit 0.
- Frontend production build (`vite build`): exit 0 (pre-existing chunk-size warning only).
- Benchmark: exit 0, deterministic counts.

## 14. Security and isolation confirmation

No network calls, provider credentials, paid APIs, cloud resources, or third-party scans were used. All fixture domains are reserved `.example` names; all observations come from in-memory stubs labelled `stub:`. No database was accessed or modified; shared Neon and the recovery branch were untouched. Tenant-isolation, SSRF, provenance and rate-limit tests remain in the suite and passed. No secrets were introduced. `frontend/dist/` and `__pycache__` are ignored build artifacts and were not staged.

## 15. Final readiness decision

**CP9.1A — PASS WITH LIMITATIONS.** The generated-only finding behavior is reproduced with passing characterization tests; 17 permutation techniques have regression coverage; 21 deterministic verification fixtures and 13 reusable provider stubs exist; API and frontend behavior are characterized; the offline benchmark runs and reports actual metrics; current and desired future behavior are explicitly separated. Limitations are the skipped database-backed suites and the non-executable nature of the future specifications. No production detection, scoring, API, frontend, migration or database change was made.

**Implementation SHA:** `0314520a1258d484372fbaa2ed03d3653913403b` (published to `main`).

## GitHub CI (verified for implementation SHA)

- Frontend Tests, Lint and Build — `success`, check run `139815606476` (https://github.com/developerilahe/PROTEUS/actions/runs/45792745064/job/139815606476)
- Backend Tests — `success`, check run `139815606553` (https://github.com/developerilahe/PROTEUS/actions/runs/45792745069/job/139815606553)

Both required checks passed. No deployment artifacts or infrastructure changes were produced.
