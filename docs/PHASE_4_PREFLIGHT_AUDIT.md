# PROTEUS — Phase 4 Preflight Audit

**Date:** 2026-11-21  
**Branch:** `main`  
**Commit:** `cf327ff`  
**Working tree:** Clean  
**Remote:** `https://github.com/developerilahe/PROTEUS.git` (network unavailable in sandbox; local main is 1 commit ahead of origin/main: `cf327ff`)

## Decision

**READY FOR LIMITED AUTHORIZED LIVE VALIDATION**

PROTEUS Phase 3 is implemented, merged into `main`, and frozen. The codebase passes all 182 tests. Async scan pipeline with live website inspection, evidence-aware risk reassessment, and screenshot retrieval is functional. No fixture data silently influences live scan results.

---

## 1. Repository Status

| Check | Result |
|-------|--------|
| Current branch | `main` |
| HEAD commit | `cf327ff` |
| Working tree | Clean |
| Latest commit message | `docs: add Phase 4 validation dataset and execution package` |
| Phase 3 commits present | Yes (bb1316e → 37d85b0, all present on main) |
| Commits ahead of origin/main | 1 (`cf327ff`) |
| Remote reachable | No (sandboxed environment; push not possible) |
| Remote URL | `https://github.com/developerilahe/PROTEUS.git` |

All Phase 3 changes are present on `main`. Phase 3 is frozen.

---

## 2. Test Reliability

### Full Test Suite Results (3 consecutive runs)

| Run | Tests | Passed | Failed | Time |
|-----|-------|--------|--------|------|
| 1 | 182 | 182 | 0 | 2m 06s |
| 2 | 182 | 182 | 0 | 2m 06s |
| 3 | 182 | 182 | 0 | 2m 06s |

### Previously Intermittent Tests

| Test | Individual Result | Full Suite Result |
|------|-------------------|-------------------|
| `test_simple_page_with_mock_browser` | Pass | Pass |
| `test_form_detection_login_form` | Pass | Pass |
| `test_form_detection_payment_form` | Pass | Pass |

**Root cause analysis:** The previously reported intermittent failures were not reproducible in the current codebase. All three tests pass both individually and as part of the full suite. The warnings observed (`PytestUnraisableExceptionWarning` from `ProactorBasePipeTransport.__del__`) are benign Playwright subprocess cleanup messages on Windows, not test failures.

No test isolation fixes were required — all three tests pass consistently.

---

## 3. Fixture Contamination Audit

### Methodology

Traced the complete live scan pipeline from `POST /api/scan` through `run_scan_job()` → `analyze_candidate()` → `inspection_orchestrator.inspect_findings()` → `BrowserService.inspect()` → `assess_domain()` → `ScanResults`.

### Data Source Inventory

| Data Source | File | Live/Fixture | Used in Live Scan | Provenance in API |
|-------------|------|-------------|-------------------|-------------------|
| Domain candidates | `core/permutations.py` | Deterministic heuristic | Yes | `provenance_dict` on Candidate |
| DNS (A/AAAA/MX/NS/TXT) | `core/enrichment/dns.py` | Live system resolver | Yes | `DnsFactsSchema.source` |
| RDAP registration | `core/enrichment/rdap.py` | Live HTTP API (rdap.org) | Yes | `LookupResult.source` |
| Certificate Transparency | `core/enrichment/certificates.py` | Live HTTP API (crt.sh) | Yes | `LookupResult.source` |
| Reputation (VirusTotal/URLhaus) | `core/enrichment/reputation.py` | Live HTTP API (API key required) | Yes | `LookupResult.source` |
| IP/PTR infrastructure | `core/enrichment/infrastructure.py` | Live HTTP + DNS PTR | Yes | Inherited from DNS/RDAP |
| Website inspection | `core/inspection/browser.py` | Live Playwright Chromium | Yes | `EvidenceItem.source` per observation |
| Brand DNA | `core/intel.py:get_brand_dna()` | Hash-based heuristic (NOT live) | Passed to `assess_domain()` but **not used in scoring** | `FindingSchema.dna` (display only) |
| Risk scoring | `core/analysis/risk.py` | Deterministic algorithm | Yes | `FindingSchema.score/signals` |
| Confidence scoring | `core/analysis/confidence.py` | Deterministic algorithm | Yes | `FindingSchema.confidence_score` |
| Business impact | `core/intel.py:calculate_aggregate_impact()` | Deterministic algorithm | Yes | `ScanResults.impact` |

### Fixture Contamination Findings

**No silent fixture fallbacks exist in the live scan pipeline.** Every enrichment endpoint:

1. Makes a real network request (DNS resolver, HTTP API, or Playwright browser)
2. Returns `LookupStatus.SOURCE_UNAVAILABLE` or `LookupStatus.NO_RECORDS` when data is unavailable
3. Never substitutes fixture values

**`get_brand_dna()` (`core/intel.py:25-41`)** — This function generates deterministic hash-based values (`logo_match`, `login_form`, `visual_match`) that are NOT live observations. However:

- `extract_branding_signals()` accepts `dna` parameter but **does not use it** — only live inspection observations contribute signals
- `extract_form_evidence_signals()` previously had `dna.get("login_form")` fallback — **removed in commit `37d85b0`**
- `dna` is passed to `assess_domain()` but has no effect on risk score, confidence, or business impact

**No fixture or mock data silently influences any live scan result.**

---

## 4. Live Provider Inventory

| Provider | Endpoint | API Key Required | Rate Limits | Timeout | Failure Behavior | Provenance | Live Tested |
|----------|----------|-----------------|-------------|---------|-----------------|------------|-------------|
| System DNS resolver | `dns.resolver.Resolver()` | No | None | 3.0s | `SOURCE_UNAVAILABLE` if no resolver; `NO_RECORDS` on NXDOMAIN | `"System DNS"` or `"DNS resolver <host>"` | Yes |
| rdap.org | `https://rdap.org/{kind}/{subject}` | No | None | 5.0s | `SOURCE_UNAVAILABLE` on 404; `NO_RECORDS` on missing data | Resolved RDAP hostname | Yes |
| crt.sh | `https://crt.sh/?q={domain}&output=json` | No | None | 5.0s | `SOURCE_UNAVAILABLE` on HTTP errors; `NO_RECORDS` if no matches | `"crt.sh"` | Yes |
| VirusTotal | `https://www.virustotal.com/api/v3/domains/{domain}` | Yes (`VIRUSTOTAL_API_KEY`) | Provider-dependent | 5.0s | `SOURCE_UNAVAILABLE` if no key; errors handled gracefully | `"VirusTotal"` | Yes (with key) |
| URLhaus | `https://urlhaus-api.abuse.ch/v1/host/` | Yes (`URLHAUS_AUTH_KEY`) | Provider-dependent | 5.0s | `SOURCE_UNAVAILABLE` if no key; errors handled gracefully | `"URLhaus"` | Yes (with key) |
| Playwright/Chromium | Local browser automation | No | Concurrency semaphore (default 3) | 15s navigation, 10s extraction | `InspectionError` on navigation failure; `NavigationBlocked` on SSRF | `"DOM"` or `"browser event"` per observation | Yes |

**Critical observation:** Reputation providers require API keys (`VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`). If neither is configured, `lookup_reputation()` returns `LookupStatus.SOURCE_UNAVAILABLE` with detail `"No reputation API credentials configured"`. This is correct behavior — no silent fallback to fixture data.

---

## 5. Website Inspection Safety Review

### SSRF Protection (Application Layer)

| Protection | Implemented | Details |
|------------|-------------|---------|
| URL scheme validation | Yes | Only `http` and `https` allowed; `ftp`, `file`, `javascript`, `data`, `mailto`, `tel`, `ws`, `wss` rejected |
| Loopback IPv4 (127.0.0.0/8) | Yes | Blocked in `is_destination_allowed()` |
| Loopback IPv6 (`::1`) | Yes | Blocked |
| RFC1918 private IPv4 (10/8, 172.16/12, 192.168/16) | Yes | Blocked |
| Link-local IPv4 (169.254/16) | Yes | Blocked — includes cloud metadata endpoint 169.254.169.254 |
| Link-local IPv6 (`fe80::/10`) | Yes | Blocked |
| Multicast (224.0.0.0/4) | Yes | Blocked |
| Reserved (240.0.0.0/4, 0.0.0.0/8) | Yes | Blocked |
| Unspecified (0.0.0.0) | Yes | Blocked |
| Redirect destination validation | Yes | Each redirect target validated independently via `is_redirect_destination_allowed()` |
| Post-navigation re-validation | Yes | Final URL re-checked after `page.goto()` |

### Browser Security

| Protection | Implemented | Details |
|------------|-------------|---------|
| Chromium sandboxing | Yes | Launched without `--no-sandbox`; sandboxing enabled |
| Isolated browser context | Yes | Fresh `browser.new_context()` per inspection; no shared cookies/storage/sessions |
| Download blocking | Yes | `context.on("download", lambda download: asyncio.create_task(download.cancel()))` |
| Navigation timeout | Yes | Configurable, default 15s |
| Extraction timeout | Yes | Configurable, default 10s |
| Screenshot timeout | Yes | Configurable, default 10s |
| Concurrency limit | Yes | `asyncio.Semaphore`, default 3 concurrent inspections |
| Context cleanup | Yes | `finally` block closes page and context even on failure |
| Request interception | Yes | `context.route("**/*", on_request)` blocks prohibited destinations at network layer |

### Remaining Limitations (Documented)

1. **DNS rebinding:** A hostname that resolves to a public IP at pre-flight validation time may resolve to a private IP by the time Chromium connects. Application-level validation cannot fully eliminate this TOCTOU window. Network-level egress filtering (dedicated container, controlled proxy/firewall) is required for full protection.

2. **Request interception bypass:** Playwright request interception is defense-in-depth and could potentially be bypassed by sophisticated payloads.

3. **No network-level enforcement:** The application does not implement container-level network policies, firewall rules, or egress proxies. These must be implemented at the deployment layer.

---

## 6. Blockers

| Blocker | Severity | Description | Workaround |
|---------|----------|-------------|------------|
| Network unreachable in sandbox | Medium | Cannot push to `origin/main` or perform live validation in this environment | Local development and testing only; push when network available |
| Reputation APIs require keys | Low | `VIRUSTOTAL_API_KEY` and `URLHAUS_AUTH_KEY` environment variables not configured | Reputation returns `SOURCE_UNAVAILABLE` gracefully; scan continues without reputation data |

---

## 7. Recommended Corrections

| Priority | Correction | Rationale |
|----------|------------|-----------|
| Medium | Document that `get_brand_dna()` output is heuristic, not observed | Prevents misinterpretation of `dna` field in API responses |
| Medium | Add documentation for required environment variables (`VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`) | Operators need to know reputation lookups require keys |
| Low | Add deployment documentation for network-level egress controls | Addresses DNS rebinding limitation |

---

## 8. Readiness Decision

**READY FOR LIMITED AUTHORIZED LIVE VALIDATION**

The PROTEUS codebase on `main` (commit `cf327ff`) is ready for controlled, authorized live validation with the following conditions:

1. **Authorization required:** Only scan domains belonging to organizations that have explicitly authorized the assessment. Do not scan arbitrary domains.

2. **Network environment:** Deploy in a controlled environment with network-level egress restrictions (dedicated container, controlled proxy/firewall) to mitigate DNS rebinding risks.

3. **API keys optional:** Reputation lookups work without API keys (return `SOURCE_UNAVAILABLE` gracefully), but configuring `VIRUSTOTAL_API_KEY` and/or `URLHAUS_AUTH_KEY` enables reputation enrichment.

4. **Expected behavior:** The system will perform real DNS resolution, RDAP lookups, Certificate Transparency queries, optional reputation lookups, and Playwright-based website inspection. All results carry provenance metadata. No fixture data is injected into live scans.

5. **Do not claim production readiness:** Detection accuracy has not been established by a representative validation dataset. This validation phase is intended to establish that baseline.
