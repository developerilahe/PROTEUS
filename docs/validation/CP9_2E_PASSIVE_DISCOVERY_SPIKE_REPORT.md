# CP9.2E — Passive Discovery Adapter Spike Report

**Checkpoint:** CP9.2E — Passive Discovery Adapter Spike and Hybrid Discovery Validation
**Decision:** **PASS WITH LIMITATIONS** — an approved provider was queried successfully and the offline hybrid pipeline works, but real incremental discovery coverage is not measurable and label-only brand association proved unsafe for reserved domains.

## 1. Repository baseline

Initial SHA `702cc2f3502f0f035b2fa8a9355fbc336e4c7bbf`; clean working tree, remote synchronized 0/0. No production file changed: `core/`, `app.py`, `frontend/src/` and `migrations/` have no diff from the baseline. All code is isolated under `tests/cp92e/`.

## 2. Provider approval

SSLMate Certificate Search API: **APPROVED FOR CONTROLLED EVALUATION** from explicit publisher terms permitting limited unauthenticated evaluation queries, zero cost, fixed endpoint and published rate limits. ICANN CZDS and crt.sh: CONDITIONAL; DomainTools RESTRICTED; WhoisXMLAPI CONDITIONAL. No account, subscription, purchase or credential was created. See `docs/research/CP9_2E_PASSIVE_DISCOVERY_PROVIDER_EVALUATION.md`.

## 3. Adapter implementation

`tests/cp92e/models.py` defines a bounded `CandidateObservation` with domain, protected domain, source, method, provider/upstream IDs, observed/collected timestamps, source record ID, provenance fingerprint, association strength, source confidence, independence, freshness, verification status, safe metadata reference and discovery reason. `source.py` provides a `DiscoverySource` protocol, a deterministic fixture source, and an `SSLMateCTSource` that constructs only the approved endpoint URL, enforces timeout, a 1,000,000-byte cap, a 250-observation cap, JSON validation, IDNA/domain validation, owned-registrable exclusion, deterministic deduplication and freshness classification. The default fetcher raises; live network access is only possible through the explicitly separate `live_probe.py`.

## 4. Normalized observation schema and brand association

All provider-controlled fields are length-bounded and validated; unknown timestamps remain `UNKNOWN`; timestamps must be timezone-aware. The association layer (`brand.py`) returns STRONG/MODERATE/WEAK/NONE from registrable-label token boundaries, Unicode normalization and similarity. Association is lexical context only, never maliciousness probability.

Live evaluation returned six observations for `example.com`. A label-only association pass classified all six as STRONG because their registrable label is `example`; these are reserved sibling TLDs (`example.edu/.net/.org` and their `www` subdomains), not owned lookalikes. This is a concrete, measured ambiguity that blocks using association strength as an investigation trigger without a verified ownership/allowlist policy.

## 5. Hybrid deduplication

`hybrid.merge()` deduplicates by normalized domain, preserves permutation and passive provenance when both exist, and reports passive-only, dual-source and independent observed-source counts. A shared upstream identifier is not counted as independent evidence. Controlled tests cover duplicate records, invalid names, empty results and provenance preservation: PASS.

## 6. Verification scheduler

Using the unchanged production `VerificationScheduler(max_requests=8)`, four offline prioritizations were compared: A permutation-only, B passive-first, C balanced hybrid, D source-quality/freshness-aware. Across the CP9.2A strict cohort (12 brands) all strategies issued exactly 8 requests per brand (96 total), with no duplicate selection. Passive-first and balanced selected 5 synthetic passive-only candidates; quality-aware selected 3, leaving more permutation candidates in the budget. Deduplication prevented repeat selection; no live verification of generated or discovered domains was performed.

## 7. Incremental discovery coverage

| Strategy | CP9.2A strict Recall@250 | CP9.2C strict/broader Recall@250 | Passive-only positives |
|---|---:|---:|---:|
| A permutation-only | 2.27% | 0.00% | 0 |
| B passive-first | 2.27% | 0.00% | 0 |
| C balanced | 2.27% | 0.00% | 0 |
| D quality-aware | 2.27% | 0.00% | 0 |

**Real incremental passive coverage: NOT MEASURABLE.** Synthetic passive fixtures are fixed generic names, never derived from malicious labels, and none matched a known positive. The approved historical datasets contain no independent CT/passive-DNS observations for their positive domains, so reconstructing a passive-hit benchmark would require label leakage. The live CT query also cannot search arbitrary misspellings; it only returns names for the queried domain and its subdomains.

## 8. Provider reliability

Injected-failure tests PASS: timeout, HTTP 429, HTTP 401/403, HTTP 5xx, HTTP 400, malformed JSON, empty array, duplicate records, invalid domains, missing timestamps and oversized responses. Provider failures raise classified `ProviderError` subclasses, never negative existence evidence, never risk points, and never terminate the whole pipeline. Redirects are disabled and endpoint allowlisted.

## 9. Runtime and memory

Offline prioritization plus scheduling across all brands (5 repeats): A median 27.55 ms / P95 44.10 ms, B 28.03 / 44.51 ms, C 28.00 / 44.74 ms, D 28.30 / 45.00 ms; peak traced memory 698.9 KiB. One live CT request was issued; live latency was not separately instrumented. No new infrastructure introduced.

## 10–11. Licensing and security

Evaluated cost USD 0; one unauthenticated query; no account or paid tier. Raw provider response not committed. No malicious URL visited, no discovered third-party domain resolved or navigated, no SSRF/DNS-rebinding/sandbox change, no new production provider, no Neon write, no migration, no deployment. All benchmark runs blocked sockets and a test asserts the guard works.

## 12–14. Tests and CI

- CP9.2E framework tests: **16 passed** (typed contract, normalization, IDNA validity, brand association, provenance, shared-upstream dedup, timestamps, freshness classes, timeout/rate-limit/auth/server/invalid/empty/oversized failures, endpoint allowlist, cache behaviour, hybrid dedup, 8-request budget, fairness, label leakage, offline guard, determinism, no production changes).
- Targeted CP9.1/9.2A/B/C/D/E: **107 passed**.
- Full backend suite after changes: **763 passed, 418 skipped, 8 subtests passed** (baseline 747; +16 CP9.2E).
- No prior test was weakened; no frontend contract changed. CI status on the final SHA is recorded in the final response.

## 15–17. Recommendation, limitations and next checkpoint

**Production integration recommendation:** do not integrate yet. The adapter is a validated experimental source, but (1) incremental real coverage is unmeasured, (2) label-only brand association is unsafe for reserved/generic domains, (3) CT cannot discover unknown misspellings without candidate queries, and (4) production use requires an account and owner-approved retention/allowlist policy.

**Next checkpoint:** CP9.2F — Owner-approved provider-integration decision, covering account creation, CZDS per-TLD agreements, verified ownership allowlisting, and a larger independent dataset before any production promotion. This checkpoint does not start CP10–CP14.

**Final decision:** **PASS WITH LIMITATIONS.** The engineering spike is complete and live provider validation succeeded for the bounded query, but coverage claims remain unmeasured and brand association needs an ownership gate.
