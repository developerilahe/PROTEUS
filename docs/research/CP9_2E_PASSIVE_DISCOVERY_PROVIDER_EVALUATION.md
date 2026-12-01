# CP9.2E — Passive Discovery Provider Evaluation

**Date:** 2026-11-27
**Scope:** publisher documentation only plus one approved, unauthenticated, bounded evaluation query. No account, subscription, purchase, credential, or contractual acceptance was made. No restricted data was downloaded.

## 1. Decisions

| Provider | Decision | Basis |
|---|---|---|
| SSLMate Certificate Search API | **APPROVED FOR CONTROLLED EVALUATION** | API docs explicitly permit a limited number of unauthenticated "List Issuances for a Domain" queries per hour "for personal or evaluation purposes"; free tier USD 0; 100 single-hostname / 10 full-domain queries per hour, 75/min, 5/s, 15 s timeout; fixed endpoint `api.certspotter.com`; no account required |
| ICANN CZDS | CONDITIONAL — OWNER APPROVAL REQUIRED | Account and per-TLD agreement, one download per 24 h, gTLD only; full terms login-gated |
| crt.sh (existing integration) | CONDITIONAL | No published license or terms; maintainer states 60 requests/minute/IP throttle; existing code already uses a bounded allowlisted fetcher |
| DomainTools | RESTRICTED | Terms prohibit product integration and ML use; own-brand use only |
| WhoisXMLAPI | CONDITIONAL | MSA required for commercial product use; no AI training without written authorization |
| Repository intelligence adapters | No new provider | Existing DNS/RDAP/TLS/reputation adapters are reused; no new production provider enabled |

Evidence URLs and exact quotations are in `tests/cp92e/provider_approval.py` and `docs/research/CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md`.

## 2. Selected provider

SSLMate Certificate Search API v1 was selected because it is the only candidate with explicit published permission for the exact evaluation query type, no credential requirement, no cost, and documented rate limits. ICANN CZDS was not used because it requires an account and registry agreements. crt.sh was not used for live queries because no license is published; the existing production adapter remains unchanged.

## 3. Controlled live test

- Query: `GET https://api.certspotter.com/v1/issuances?domain=example.com&expand=dns_names&include_subdomains=true`
- Authentication: none. Redirects: disabled. Timeout: 15 s. Response cap: 1,000,000 bytes. Request count: 1.
- Result: HTTP 200, 6 normalized observations, no error class, `partial=false`.
- Observed names: `example.edu`, `example.net`, `example.org`, `www.example.edu`, `www.example.net`, `www.example.org`; all share one CT issuance identifier, freshness `HISTORICAL`, observed_at `2025-12-02T00:00:00Z`, collected_at `2026-11-27T06:39Z`.
- The raw response was not committed. Only normalized domains, timestamps and an issuance identifier were written to a temporary file outside the repository.

**Important finding:** a label-only brand-association pass classified all six as `STRONG` because their registrable label equals `example`. These are reserved sibling TLDs, not owned lookalikes. Brand association therefore cannot be used alone to justify investigation or risk; verified ownership/allowlist and source independence are required. Association strength is not maliciousness probability.

## 4. Capability and limitation

The API searches by exact registered/subordinate domain and its SAN/CN names. It does **not** provide arbitrary keyword search for misspellings such as `examp1e.com`. Therefore CT can verify certificate evidence for known candidates but cannot, by itself, discover unknown lexical variants without first knowing which domains to query. This is a structural limitation for incremental discovery.

Coverage is limited to publicly logged, unexpired certificates; no certificate means invisible. CT issuance is not proof of phishing, registration or current resolution.

## 5. Costs and retention

Evaluated cost: USD 0 (one unauthenticated query, no account). Paid tiers exist ($50/month, $500/month; firehose $1,000/month) but were not used. Rate limits: 10 full-domain queries/hour on the free tier; 75/minute and 5/second globally; limits may be reduced under load. Retention in this checkpoint: normalized metadata only, outside the repository; no raw responses, no certificates, no credentials.

## 6. Operational and licensing limitations

- Free tier may be changed or restricted by SSLMate at any time.
- Production use requires sign-up and an account (free tier available), with the provider's ToS applying.
- No redistribution rights for raw provider data were established; the spike stores only derived, bounded metadata.
- No owner approval for production integration has been requested or granted.

## 7. Recommendation

Retain the SSLMate adapter as an **experimental** source. Before any production integration, obtain owner approval for: account creation, expected query volume, retention policy, and an allowlist/ownership policy that prevents reserved or legitimate regional domains from being treated as strong brand associations. Do not enable crt.sh live queries or CZDS ingestion without separate approval.
