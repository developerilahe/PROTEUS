# PROTEUS — Real World Intelligence Reliability

## Validation Report

**Project:** PROTEUS — Enterprise Brand Abuse & Lookalike Domain Intelligence Engine
**Team:** entropy.
**Developer:** Vasila Mikayilova
**Branch:** `fix/live-enrichment`
**Validation Date:** November 24, 2026
**Component:** DynamicResolver and Live Enrichment

## 1. Executive Summary

This validation focused on improving the reliability, transparency, and bounded execution of real-world intelligence collection in PROTEUS.

The existing DynamicResolver implementation was inspected and tested using mocked provider responses and a controlled live enrichment test.

Four reliability issues were addressed through targeted modifications to the existing resolver. The changes improve the distinction between lookup failures, timeouts, and lookups that were not performed.

All 12 dedicated reliability regression tests and all 16 existing engine tests passed. A controlled live smoke test against `example.com` also passed.

Live DNS, domain RDAP, Certificate Transparency, and IPv4 infrastructure collection were successfully demonstrated. Reputation collection was unavailable because API credentials were not configured, while IPv6 infrastructure collection exceeded the available lookup budget.

## 2. Scope and Objectives

The validation covered:

- DNS record collection and error classification.
- Domain RDAP registration information.
- Certificate Transparency intelligence.
- IP infrastructure registration and reverse DNS.
- Provider failure isolation.
- Evidence source attribution and UTC observation timestamps.
- Lookup budgets and caching behavior.
- Offline fixture determinism and isolation.
- Live verification coverage.
- Controlled live smoke testing.

The existing resolver architecture was preserved.

## 3. Files Changed

| File | Purpose |
|---|---|
| `core/resolver.py` | Targeted reliability fixes |
| `tests/test_enrichment_reliability.py` | Dedicated regression tests |
| `tests/test_live_enrichment.py` | Optional controlled live smoke test |
| `docs/live_enrichment_validation.md` | Validation documentation |

No changes were made to application orchestration, shared schemas, frontend filters, scoring modules, or candidate generation.

## 4. Confirmed Issues and Implemented Fixes

### REL-FIX-01 — Incorrect DNS Exception Reporting

**Previous behavior:** Unexpected DNS collector exceptions were reported as lookup timeouts.

**Improvement:** Unexpected exceptions now produce `LOOKUP_FAILED` evidence containing the exception type, source information, and UTC observation timestamp.

### REL-FIX-02 — Incorrect DNS Timeout Classification

**Previous behavior:** The DNS status classifier recognized the word `timeout` but did not recognize the phrase `timed out`.

**Improvement:** Both timeout representations are now recognized and classified consistently.

### REL-FIX-03 — IP Infrastructure Exception Misclassification

**Previous behavior:** Unexpected IP infrastructure collector exceptions could be reported as `NOT_COLLECTED`.

**Improvement:** Collector exceptions now produce `LOOKUP_FAILED` evidence with the exception type, source, and observation timestamp.

### REL-FIX-04 — IP Infrastructure Timeout Misclassification

**Previous behavior:** IP infrastructure lookups that exceeded the available execution budget could be incorrectly reported as lookups that were not performed.

**Improvement:** Submitted, non-cancelled IP lookups that exceed the available budget are now reported as `LOOKUP_FAILED`, with a timeout detail.

Lookups that were not submitted or were successfully cancelled remain classified as `NOT_COLLECTED`.

## 5. Evidence Status Semantics

| Status | Meaning |
|---|---|
| `FOUND` | Evidence was successfully obtained |
| `NO_RECORDS` | No matching records were observed |
| `LOOKUP_FAILED` | An attempted lookup failed |
| `SOURCE_UNAVAILABLE` | The intelligence source was unavailable |
| `NOT_COLLECTED` | Evidence collection was not performed |

Offline fixture evidence remains explicitly identified through the `OFFLINE FIXTURE` source label.

Live enrichment does not fall back to synthetic fixture generation.

## 6. Automated Test Results

### 6.1. Initial Baseline

Before production changes:

- 31 tests passed.
- 1 opt-in live test was skipped.
- 8 subtests passed.

### 6.2. Dedicated Reliability Regression Tests

| ID | Validation | Result |
|---|---|---|
| REL-01 | DNS exception reporting | PASS |
| REL-02 | DNS timeout classification | PASS |
| REL-03 | IP exception and timeout reporting | PASS |
| REL-04 | Provider failure isolation | PASS |
| REL-05 | Eight-domain enrichment cap | PASS |
| REL-06 | Four-IP infrastructure cap | PASS |
| REL-07 | Scan budget enforcement | PASS |
| REL-08 | Slow provider and domain budget | PASS |
| REL-09 | No offline fixture fallback in live mode | PASS |
| REL-10 | Fixture determinism and offline isolation | PASS |

**Result:** 12 passed in 1.16 seconds.

### 6.3. Existing Engine Regression Tests

**Result:** 16 passed in 0.14 seconds.

Existing fixture resolution, deterministic exports, allowlist behavior, candidate generation, and scoring tests continued to pass.

### 6.4. Final Combined Regression Suite

The final combined regression result must be recorded after the complete selected test suite is executed.

**Status:** Pending final output confirmation.

## 7. Controlled Live Smoke Test

**Target:** `example.com`
**Observation Date:** November 24, 2026 (UTC)
**Enrichment Duration:** 3.00 seconds
**Pytest Result:** 1 passed in 3.03 seconds

The test used public intelligence sources and was explicitly enabled through environment variables.

### 7.1. Provider Results

| Evidence | Source | Result |
|---|---|---|
| DNS A | DNS resolver 8.8.8.8 | FOUND |
| DNS AAAA | DNS resolver 8.8.8.8 | FOUND |
| DNS MX | DNS resolver 8.8.8.8 | FOUND |
| DNS NS | DNS resolver 8.8.8.8 | FOUND |
| DNS TXT | DNS resolver 8.8.8.8 | FOUND |
| SPF | DNS resolver 8.8.8.8 | FOUND |
| DMARC | DNS resolver 8.8.8.8 | FOUND |
| Domain RDAP | rdap.verisign.com | FOUND |
| Certificates | crt.sh | FOUND |
| Reputation | VirusTotal / URLhaus | SOURCE_UNAVAILABLE |
| IPv4 registration | rdap.arin.net | FOUND |
| IPv4 PTR | System DNS | NO_RECORDS |
| IPv6 registration | IP infrastructure | LOOKUP_FAILED |
| IPv6 PTR | IP infrastructure | LOOKUP_FAILED |

### 7.2. Observed DNS Evidence

IPv4 addresses:

- 104.20.23.154
- 172.66.147.243

IPv6 addresses:

- 2606:4700:10::6814:179a
- 2606:4700:10::ac42:93f3

Additional observations:

- MX: `0 .` (Null MX).
- SPF: `v=spf1 -all`.
- DMARC: `v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s`.

Null MX indicates that the domain does not accept email and should not be interpreted as evidence of an operational mail server.

### 7.3. Domain Registration Evidence

- Registration date: August 14, 1995.
- Expiration date: August 13, 2027.
- Registrar: RESERVED-Internet Assigned Numbers Authority.
- Source: rdap.verisign.com.

### 7.4. Certificate Evidence

Certificate Transparency records were successfully retrieved from crt.sh, including certificate names, issuers, and validity periods.

The returned records included historical and expired certificates.

Certificate Transparency evidence does not establish which certificate is currently served by the target. Certificate log timestamps were not populated in the observed results.

### 7.5. Infrastructure Evidence

Both IPv4 addresses returned network registration information identifying CLOUDFLARENET.

Both IPv4 reverse DNS lookups returned NXDOMAIN and were correctly represented as `NO_RECORDS`.

Both IPv6 infrastructure tasks exceeded the available lookup budget. Their registration and PTR results were represented as `LOOKUP_FAILED` rather than `NOT_COLLECTED`.

The exact cause of the IPv6 delays was not isolated.

### 7.6. Evidence Outcome Summary

| Status | Count | Percentage |
|---|---:|---:|
| FOUND | 11 | 61.1% |
| NO_RECORDS | 2 | 11.1% |
| LOOKUP_FAILED | 4 | 22.2% |
| SOURCE_UNAVAILABLE | 1 | 5.6% |
| NOT_COLLECTED | 0 | 0% |
| Total | 18 | 100% |

These counts represent returned evidence fields, not individual external network requests.

The smoke test passed its evidence consistency assertions. This does not imply that every provider completed successfully.

## 8. Lookup Budget and Cache Assessment

The existing limits were preserved.

| Control | Existing Value |
|---|---:|
| Live enrichment domain cap | 8 |
| IP infrastructure cap per domain | 4 |
| Scan lookup budget | 12 seconds |
| Domain lookup budget | 3 seconds |
| Maximum initial provider workers per domain | 4 |

The existing cache test baseline covered positive and negative caching, expiration, eviction, concurrent single-flight behavior, and provider rate-limit handling.

Regression tests confirmed that the resolver prevents new domain enrichment attempts after the configured scan budget or domain cap is reached.

The controlled live test returned within approximately three seconds.

However, the current time budget limits the resolver's waiting behavior. Already-running background tasks may continue after the resolver returns. Strict cancellation of all external network activity was not demonstrated.

The existing minimum domain-budget floor may also permit a small overrun near the scan deadline.

## 9. Verification Coverage Analysis

The current resolver attempts live enrichment for a maximum of eight eligible candidates per scan.

The theoretical maximum attempt coverage is calculated as:

Coverage (%) = min(8, eligible candidates) / eligible candidates × 100

| Eligible Candidates | Maximum Attempts | Maximum Coverage |
|---:|---:|---:|
| 10 | 8 | 80% |
| 50 | 8 | 16% |
| 100 | 8 | 8% |
| 500 | 8 | 1.6% |
| 1000 | 8 | 0.8% |
| 2000 | 8 | 0.4% |

A mocked regression test confirmed that only eight of ten submitted candidates received live enrichment attempts.

The remaining coverage values are theoretical calculations, not measured production scan results.

Actual successful verification coverage may be lower because of provider failures, time budgets, and repeated registrable domains.

Application inspection also showed that enrichment occurs before final risk sorting. Candidates are processed in generator-provided order after allowlist filtering.

The resolver checks its domain cap before invoking cache-backed collectors, potentially preventing access to cached evidence after the cap has been reached.

## 10. Recommendations

The existing eight-domain cap should remain unchanged until a bounded expansion strategy has been evaluated.

Recommended future improvements include:

1. Deduplicate registrable domains while preserving hostname-specific evidence requirements.
2. Prioritize candidates using preliminary risk indicators.
3. Evaluate cache-first evidence retrieval without initiating additional external requests.
4. Separate lightweight DNS verification from deep enrichment.
5. Preserve provider-specific rate limits and bounded concurrency.
6. Introduce explicit external request budgets.
7. Improve deadline propagation and partial-result preservation.
8. Measure attempted coverage and successful verification coverage separately.

A possible pilot configuration is a maximum of 32 DNS verification candidates and eight deep enrichment candidates, while retaining the four-IP cap.

This configuration is a proposal only and requires performance testing and coordination with the developers responsible for scan orchestration and candidate classification.

## 11. Known Limitations and Untested Areas

- Live reputation collection was not validated with configured API credentials.
- Successful IPv6 infrastructure collection was not demonstrated during the live smoke test.
- The exact cause of IPv6 infrastructure delays remains unconfirmed.
- Live TLS handshake validation was not performed.
- Certificate Transparency log timestamps were absent in the observed results.
- DNS collection may lose partial results when the overall collector exceeds its deadline.
- Running background requests are not guaranteed to terminate immediately when the resolver returns.
- Fixture-generated certificate and historical IP dates depend on the current time. Determinism was validated under fixed-time conditions.
- Live behavior across multiple domains and repeated production scans was not measured.
- The complete project-wide test suite was not confirmed as executed.

## 12. Acceptance Criteria Assessment

| Acceptance Criterion | Assessment |
|---|---|
| Existing fixture mode remains deterministic | PASS under fixed-time conditions |
| Live lookup results are correctly parsed | PASS for observed DNS, RDAP, CT and IPv4 evidence |
| Failures are reported honestly | PASS for tested scenarios |
| No synthetic evidence appears in live results | PASS for tested fixture-isolation scenarios |
| External lookup budgets remain bounded | PARTIAL — attempt caps and waiting budgets validated; strict cancellation unverified |
| Automated tests do not require Internet access | PASS for dedicated mocked tests |
| Controlled live test can run separately | PASS |

## 13. Test Reproduction

### Offline Regression Tests

```powershell
$env:PROTEUS_LIVE_ENRICHMENT = "0"
$env:PROTEUS_LIVE_DNS = "0"

python -m pytest tests/test_enrichment_collectors.py tests/test_enrichment_sources.py tests/test_enrichment_cache.py tests/test_enrichment_models.py tests/test_enrichment_reliability.py tests/test_engine.py tests/test_live_dns.py tests/test_live_enrichment.py -q
```

### Controlled Live Smoke Test

Run only against a domain authorized for examination.

```powershell
$env:PROTEUS_LIVE_ENRICHMENT = "1"
$env:PROTEUS_LIVE_DOMAIN = "example.com"

python -m pytest tests/test_live_enrichment.py -v -s
```

Disable live testing after execution:

```powershell
$env:PROTEUS_LIVE_ENRICHMENT = "0"
Remove-Item Env:PROTEUS_LIVE_DOMAIN -ErrorAction SilentlyContinue
```

## 14. Conclusion

The Real World Intelligence Reliability validation improved the accuracy and transparency of PROTEUS enrichment failure reporting without rebuilding the resolver or modifying shared evidence interfaces.

The dedicated reliability tests, existing engine tests, and controlled live smoke test passed.

The observed live results demonstrated successful public intelligence collection alongside explicit reporting of unavailable sources and lookup timeouts.

Remaining limitations have been documented rather than represented as successful verification.

The implemented changes are ready for final regression confirmation and team code review.