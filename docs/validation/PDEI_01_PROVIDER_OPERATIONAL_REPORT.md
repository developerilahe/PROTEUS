# PDEI-01 — Intelligence Provider Operational Validation Report

**Branch:** `main` · **Commit:** `c8f0c6658cb585e147c11369835b9a80fadfe50c`
**Constraint status:** no deployment, no production database access, no enable flags set, $0.00 expenditure
**Preflight artifact:** `docs/validation/pdei01/preflight.json`

**Status semantics (corrected):** HTTP 200 proves request/response reachability for a bounded operation, not production-readiness. Authentication validation and intelligence-response validation are reported separately below. No provider was promoted to production display or persistence by this checkpoint.

## 1. Files created or modified

| File | Change |
|---|---|
| `scripts/audit/pdei01_controlled_validation.py` | New — bounded, read-only validation reusing the existing HCD authenticated client and ledger |
| `scripts/audit/pdei01_followup_validation.py` | New — bounded WhoisJSON normalization re-check and WhoisFreaks credit-gated lookup |
| `deploy/_pdei_preflight.py` | New — repository/credential-presence preflight (names only) |
| `tests/test_enrichment_reliability.py` | Modified - stale 12-second budget assertion corrected to an independent expected value with an explicit constant check |
| `scripts/check_providers.py` | Modified — IPinfo token moved from URL to `Authorization` header; exception text no longer printed |
| `docs/validation/pdei01/preflight.json` | New — branch/commit/status, DDI artifact checksums, credential presence booleans |
| `docs/validation/pdei01/controlled_validation.json` | New — 7-operation controlled validation result |
| `docs/validation/pdei01/controlled_validation_followup.json` | New — WhoisJSON normalization, WhoisFreaks credit-gated lookup, DNSniffer authenticated result |

No DDI artifacts were altered. Their checksums are recorded in `preflight.json`; the historical runner, converter, adapter and manifest remain byte-identical. No credential value appears in any artifact or script (verified by scanning all created files against the exact values loaded from `.env.tmp`; zero matches).

**Credential presence:** all eight named keys are present/nonblank in the local `.env.tmp`; `URLHAUS_AUTH_KEY` is present but blank. No `PROTEUS_ENABLE_*` flag is set.

## 2. Provider operational matrix — before and after

The owner's list names eight credentialed integrations; the repository's nine-provider qualification (`experiments/hcd/qualification.py:36-40`) additionally includes the keyless WhoisDS provider. All nine are reported. ABUSECH and URLhaus are treated as one integration.

| Integration | Adapter implementation | Credential / flags | Evidence types | Auth and terms | Before (repository evidence) | After (this checkpoint) |
|---|---|---|---|---|---|---|
| **WhoisFreaks** | `experiments/providers/whoisfreaks/client.py`, `experiments/discovery/adapters/whoisfreaks.py` | `WHOISFREAKS_API_KEY`; `PROTEUS_ENABLE_WHOISFREAKS` (unset) | Registration, historical DNS, reverse WHOIS | `apiKey` query param; 500 one-time free credits, then paid; 20 rpm live | Experimental only; HCD2 `403`; documented "BLOCKED/DEFERRED, 0 credits" | **Account/authentication-validated**: usage `200` (numeric credit counts only). **Intelligence-response-validated**: one free-credit documented WHOIS `200`. Policy still denies production persistence/display |
| **WhoisJSON** | `core/providers/whoisjson.py` (production), experimental client | `WHOISJSON_API_KEY`; `PROTEUS_ENABLE_WHOISJSON[_WHOIS]` (unset) | RDAP registration, DNS, certificate | `Authorization: TOKEN=…`; free 1,000 req/month, 20 rpm | Production adapter exists; prior bounded evaluation 37 requests; HCD2 DNS failure | **Live-response + normalization-validated**: WHOIS `200`, `validate_response` `VALUE`, 8 fields, observation timestamp present; `Remaining-Requests: 843` |
| **IPinfo** | `core/providers/ipinfo.py`, `experiments/providers/ipinfo/client.py` | `IPINFO_TOKEN`; `PROTEUS_ENABLE_IPINFO[_LITE]` (unset) | Country, ASN, org, network context | Bearer token; Lite free tier unlimited | Prior real evaluation completed; HCD2 `200` | **Live-response-validated**: documented `8.8.8.8/json` `200`; no rate headers; 0 credits |
| **AbuseIPDB** | HCD operation only (`experiments/hcd/authenticated.py`); no production adapter | `ABUSEIPDB_API_KEY`; `PROTEUS_ENABLE_ABUSEIPDB` (unset) | Abuse score, report count, last-reported, ISP | `Key` header; Standard free 1,000 check/day | HCD2 `200`, "qualified but not integrated" | **Live-response-validated**: check `200`; `X-RateLimit-Limit: 1000`, `Remaining: 999`; policy still denies persist/display |
| **abuse.ch / URLhaus** | `core/enrichment/reputation.py` (`_lookup_urlhaus`), HCD ops | `ABUSECH_AUTH_KEY` (plus blank `URLHAUS_AUTH_KEY`); `PROTEUS_ENABLE_URLHAUS` (unset) | Malware URL host observations, threat report | `Auth-Key`; Auth-Key free but official terms limit free use to not-for-profit and say commercial use may require a paid Spamhaus subscription | HCD2 `200/no_results`; production NOT VALIDATED; policy `RESTRICTED` | **Blocked — no request sent.** Commercial eligibility unresolved; correct status is fixture-validated only |
| **Pulsedive** | HCD operations only; no production adapter or policy entry | `PULSEDIVE_API_KEY`; no enable flag | Indicator risk, threat summary | `key` query param; free 50/day, 500/month | HCD2 `429`; HCD3 4/15 recovered with zero matched identities | **Live-response + normalization-validated**: explore `200`, 1 parsed observation; `X-Requests-Remaining-Day: 49`, `Month: 495`, `Second: 0` |
| **DNSniffer** | `experiments/providers/dnsniffer/client.py`, HCD keyless collector | `DNSNIFFER_API_KEY`; `PROTEUS_ENABLE_DNSNIFFER` (unset) | Domain index, subdomains, DNS observations | Bearer key; public `/api/v1` keyless and unmetered per docs | Public 27/27; authenticated HCD2 `403` | **Live-response-validated**: public keyword `200` and authenticated domains `200`; policy still blocks customer-facing sinks |
| **AlienVault OTX** | HCD operations only; no production API client | `OTX_API_KEY`; `PROTEUS_ENABLE_OTX` (unset) | Pulse indicators, TLP, tags | `X-OTX-API-KEY`; free key | HCD2 `200`, "not integrated"; license terms unverified | **Authentication-validated only**: `users/subscribed` `200`, 0 parsed observations. No OTX intelligence response was validated; no persist/display |
| **WhoisDS** (keyless) | HCD replay + `nrd_sample`/`zone_observation` parsers | none | Domain-only newly registered observations | Public snapshot; research-only | Replay-only, 70,000 historical lines; HCD2 snapshot expired | **Not live-validated** — no new collection authorized; durable sink blocks it |

**Request accounting, timeouts and rate limits (repository-verified):** client ledgers cap requests (WhoisFreaks 50, WhoisJSON 60/1000 monthly, IPinfo 20/scan, DNSniffer 30, HCD 60/50 credits/150 MB) and reserve before transport; timeouts are 3/5/10 s in experimental clients, 5 s for URLhaus reputation and 12 s in HCD; 401/403/429 open a circuit with `Retry-After`, with no automatic retry. All controlled requests used the existing ledger; no enable flag was set and no production collection path was activated.

**Normalization/persistence/frontend:** production normalizers are `core.providers.whoisjson.validate_response`, `core.providers.ipinfo.validate_lite_payload`, `experiments.hcd.indicators.parse_indicators`; durable policy gates live in `core/providers/policy.py` and `persistence/service.py` (WhoisFreaks/DNSniffer/WhoisDS blocked at customer-facing sinks). Existing presentation is `DossierPane.tsx` (durable history), `presentation.ts` (attribution) and `ExperimentalDiscoveryPage.tsx` (experimental sources). No frontend was redesigned.

## 3. Provider contract test results

Approved synthetic responses, recorded fixtures and documented provider examples were exercised through the existing suites:

| Scenario | Existing tests | Result |
|---|---|---|
| Successful responses | `tests/providers/test_*_client.py`, `test_whoisjson_production.py`, `test_ipinfo_production.py` | passed |
| Empty responses | provider client tests (`_classify_status` / empty payload cases), `test_hcd3_transport.py` | passed |
| Authentication failures | `test_hcd3_transport.py` (401/403) | passed |
| Rate limiting | `test_hcd3_transport.py` (429 + circuit), `test_provider_accounting_db.py` | passed |
| Provider unavailability / timeout | `test_enrichment_reliability.py`, `test_*_client.py` timeout cases | passed |
| Malformed / missing fields / partial evidence | `test_*_client.py` schema tests, `test_whoisjson_production.py`, `test_enrichment_sources.py` | passed |
| Duplicate observations | `test_*_client.py` cache/dedup tests, `test_hcd3_indicators.py::test_cross_source_dedup_preserves_evidence` | passed |
| Historical timestamps | `test_hcd3_indicators.py::test_url_identity_category_and_timestamp_preserved`, `test_die09_integration.py` | passed |
| Offline-only / secret hygiene | all client credential-isolation and secret-scrubbing tests | passed |

No adapter defect was demonstrated by these tests. The live WhoisJSON normalization failure in the first validation run was caused by the validation script passing the wrong endpoint label (`whoisjson:whois` instead of `whois`); with the correct label the production validator succeeded.

## 4. Controlled live validation results

All live calls were single, documented, read-only requests through the existing HCD client; no discovery, enumeration, submission, scanning or production enable flag was used.

| Provider | Operation | HTTP | Credits | Result |
|---|---|---:|---:|---|
| IPinfo | `ipinfo.details` (`8.8.8.8/json`) | 200 | 0 | successful shape |
| AbuseIPDB | `abuseipdb.check` (`8.8.8.8`) | 200 | 1 | successful shape, rate headers captured |
| OTX | `otx.subscribed` (`limit=1`) | 200 | 0 | 0 parsed observations (expected) |
| WhoisJSON | `whoisjson.whois` (`whoisjson.com`) | 200 | 1 | normalized successfully |
| WhoisFreaks | `whoisfreaks.usage` | 200 | 0 | numeric credit counts verified |
| WhoisFreaks | `whoisfreaks.whois` (`whoisfreaks.com`) | 200 | 1 | successful shape, rate headers captured |
| Pulsedive | `pulsedive.explore` (`example.com`, `limit=1`) | 200 | 1 | 1 parsed observation |
| DNSniffer | `dnsniffer.public` (`q=example.com`) | 200 | 0 | successful shape |
| DNSniffer | `dnsniffer.domains` (`q=example.com`) | 200 | 0 | successful shape |
| abuse.ch / URLhaus | `abusech.urlhaus` | — | 0 | **skipped**, commercial-use eligibility unresolved |
| WhoisDS | `whoisds.snapshot` | — | 0 | **skipped**, replay-only; no new collection authorized |

**Seven distinct providers** returned HTTP 200: IPinfo, AbuseIPDB, OTX, WhoisJSON, WhoisFreaks, Pulsedive and DNSniffer. Of these, six returned an intelligence response; OTX returned only an authentication/account response with zero observations. WhoisFreaks had two distinct validations: a zero-credit account/usage `200` and a separate intelligence-bearing WHOIS `200`. The keyless DNSniffer public call authenticates nothing. abuse.ch/URLhaus and WhoisDS had no live request. One ledger-side `ProviderBlocked` event occurred before any HTTP request (WhoisFreaks provider limit reached during a follow-up run); it is not counted as a provider request.

## 5. Provider request counts and expenditure

| Metric | Value |
|---|---:|
| Actual HTTP requests to providers | 17 |
| Requests blocked before I/O | 1 |
| Free-tier credits consumed | 8 (WhoisJSON 5, WhoisFreaks 1, AbuseIPDB 1, Pulsedive 1) |
| Bytes transferred (last recorded runs) | 46,241 + 47,852 |
| Paid services activated | 0 |
| Enable flags set | 0 |
| **Expenditure** | **$0.00** |

All credits consumed were free-tier credits confirmed by official documentation and, where applicable, by response headers or the zero-credit usage endpoint. No subscription, purchase or credit top-up was made.

## 6. Demonstrated defects and implemented fixes

1. **Stale regression assertion** — `tests/test_enrichment_reliability.py::test_scan_budget_prevents_new_lookups` expected a 12-second live budget, while production commit `7db210a7` intentionally raised `LIVE_SCAN_BUDGET` to 40 seconds. The test was failing before any PDEI change. Fixed by defining an independent literal `EXPECTED_SCAN_BUDGET = 40.0`, asserting `LIVE_SCAN_BUDGET == EXPECTED_SCAN_BUDGET` and `resolver._live_deadline == 100.0 + EXPECTED_SCAN_BUDGET`, and advancing the mocked clock past `100.0 + EXPECTED_SCAN_BUDGET + 1.0` to preserve the independent behavioral check that elapsed budget blocks new lookups. No assertion was removed or weakened.
2. **Credential-hygiene risk in probe script** — `scripts/check_providers.py` embedded the IPinfo token in a query URL and printed exception text. Changed to a Bearer header and to printing only the exception type.
3. **Validation harness errors, not adapter defects** — wrong WhoisJSON endpoint label and a premature WhoisFreaks lookup blocked by the ledger were corrected in the validation scripts. No production adapter behavior was changed.

No changes were made to detection algorithms, scoring, confidence, verification behavior or evaluation eligibility.

## 7. Evidence normalization results

- WhoisJSON live response → `core.providers.whoisjson.validate_response`: `ok`, `result_kind=VALUE`, entity matched the query, 8 normalized fields (`created`, `changed`, `expires`, `dnssec`, `nameserver`, `registrar`, `status`, `whoisserver`), observation timestamp present, 5 discarded fields.
- Pulsedive live response → `experiments.hcd.indicators.parse_indicators`: 1 domain observation.
- OTX live response → same normalizer: 0 observations (expected for an authentication-only call).
- IPinfo, AbuseIPDB, WhoisFreaks and DNSniffer live responses were shape-validated only; their dedicated normalizers are production/experimental paths that were exercised by the fixture suites, not by writing live provider data into the product.

## 8. Evidence persistence results

No live provider evidence was persisted: all provider enable flags remain unset, and policy denies persistence/display for the experimental-only providers. The supported path was verified on the disposable local PostgreSQL instance with controlled responses:

- `tests/test_die07c_whoisjson_path.py` — real durable accountant + controlled WHOIS transport through the app; 30 passed, including tenant isolation, attribution preservation and persisted registration evidence.
- `tests/test_die09_integration.py`, `test_die09_change_detection.py`, `test_die09_migration_rls.py`, `test_evidence_contract.py` — temporal axes, provenance, investigation authorization, tenant-scoped history and restricted-provider denial at durable sinks.
- `tests/test_provider_accounting_db.py` — 9 DB-backed accounting tests passed after supplying the synchronous URL for the same disposable instance; previously skips were due to a missing sync URL, not a defect.

Verified properties: provider provenance and collection timestamps retained; missing evidence stays unavailable; negatives are not fabricated; duplicates are deduplicated with provenance preserved; historical evidence remains distinct from current observation; organization boundaries preserved; investigation-scoped readback works.

## 9. Regression test results

```powershell
python -m pytest tests\providers tests\test_provider_policy.py tests\test_provider_enforcement.py tests\test_provider_accounting.py tests\test_provider_accounting_db.py tests\test_provider_durable.py tests\test_provider_sinks.py tests\test_enrichment_models.py tests\test_enrichment_cache.py tests\test_enrichment_sources.py tests\test_enrichment_reliability.py tests\test_enrichment_collectors.py tests\test_hcd_core.py tests\test_hcd3_transport.py tests\test_hcd3_product.py tests\test_hcd4_policy.py tests\test_whoisjson_production.py tests\test_ipinfo_production.py tests\test_die07c_whoisjson_path.py tests\test_cp91c2_intelligence.py tests\test_public_domain_intelligence.py tests\test_die09_integration.py tests\test_die09_change_detection.py tests\test_die09_migration_rls.py tests\test_evidence_contract.py -q
```
→ **451 passed, 0 failed, 8 subtests passed** (with the disposable instance's synchronous URL supplied)

```powershell
python -m pytest tests\evaluation tests\test_phreshphish_conversion.py tests\test_phreshphish_adapter.py tests\test_phreshphish_manifest.py tests\test_historical_runner.py -q
```
→ **243 passed, 0 failed**

No tests were removed or weakened. One environment `StarletteDeprecationWarning` remains and is unrelated.

## 10. Remaining blockers

- **abuse.ch / URLhaus** — official terms reserve free access for not-for-profit use and state that commercial use may require a paid Spamhaus subscription. Without written commercial eligibility, only fixture validation is legitimate; no live request was made.
- **WhoisDS** — replay-only; the historical snapshot is expired and no new collection was authorized.
- **Pulsedive, OTX, AbuseIPDB, DNSniffer, WhoisFreaks** — no production adapter and/or policy denies persistence and customer display; live responses were validated but are not eligible for production evidence display.
- **WhoisJSON / IPinfo** — production adapters exist but all enable flags remain unset by owner decision; live responses were validated only through the bounded research client.
- **No broad quota/throughput validation** — only one request per eligible operation was performed; sustained rate-limit and paid-tier behavior remain unverified.
- **No deployment** — the Render service was not touched in this checkpoint.
