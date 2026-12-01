# CP9.1 Enrichment Provider Evaluation

Evaluated 2026-11-26. Pricing/licensing statements are based on official documentation where linked; where only third-party or unclear evidence was found, the field is marked **unknown / confirm with provider**. No account, key, purchase or API call was created or made for this evaluation.

## 1. Existing integrations in PROTEUS

| Provider / protocol | Used in primary scan? | Repository evidence | Data | Auth | Failure behavior / notes |
|---|---|---|---|---|---|
| Offline DNS/RDAP/TLS fixture resolver | Yes, default | `core/resolver.py:FixtureResolver` | Synthetic but source-attributed facts for fixture domains | None | Deterministic, tagged `OFFLINE FIXTURE`; not evidence of real registration |
| Live DNS via `DynamicResolver` | Yes, opt-in (`online_enrich`) | `core/resolver.py:146-330` | A/AAAA/MX/NS/TLS facts, DNS status | None | Capped live attempts (`LIVE_CAP=8`), timeouts and source-unavailable states |
| RDAP via IANA bootstrap | Implemented but unused in primary scan | `core/discovery/registration.py:18-160` | Authoritative registration record / 404 | None | HTTPS-only, IP literals rejected, inconclusive states explicit |
| crt.sh CT search | Implemented but unused in primary scan | `core/discovery/certificate_transparency.py:21-120` | Certificate names matching brand | None | 20s default timeout; JSON interface not formally versioned |
| VirusTotal domain report | Implemented in enrichment, opt-in | `core/enrichment/reputation.py:52-68` | Reputation analysis stats | `VIRUSTOTAL_API_KEY` | Cached, typed `NO_RECORDS` / `SOURCE_UNAVAILABLE` |
| URLhaus host lookup | Implemented in enrichment, opt-in | `core/enrichment/reputation.py:71-97` | Malware URL host reports | `URLHAUS_AUTH_KEY` | `no_results` explicitly distinguished from auth failure |
| Local Playwright inspection | Yes, opt-in (`inspect_websites`) | `core/inspection/*` | Redirects, HTML evidence, login forms, screenshots | None | SSRF-guarded, sandbox-enabled, bounded cleanup |
| In-memory enrichment cache | Yes | `core/enrichment/cache.py` | FOUND 300s, empty 60s, 429 retry delay | None | Process-local; no cross-replica sharing (single-process MVP) |

## 2. External provider comparison

| Provider | Unique evidence | Access / pricing evidence | Commercial use | Redistribution | Rate limits | Priority |
|---|---|---|---|---|---|---|
| RDAP / IANA bootstrap ([RFC 9224](https://datatracker.ietf.org/doc/rfc9224)) | Authoritative registration state, registrar, dates | Open standard, no per-query fee | Allowed | Registration data subject to registry/privacy policy | Registry-dependent | **P0** |
| Authoritative DNS + NXDOMAIN/NODATA | Current resolving state, name servers, mail records | Existing resolver, no external fee | Allowed | N/A | Local caps | **P0** |
| crt.sh ([official](https://crt.sh), community resource) | Certificate issuance evidence for lookalike names | Public JSON interface; no formal SLA | Community resource; excessive use discouraged | Public CT data | No published official rate limit; third-party gateways impose limits | **P1** |
| Cert Spotter ([overview](https://ctiacademy.io/blog/certificate-transparency)) | CT monitoring/alerting | Free OSS; hosted plans reported from $15/mo (third-party source, confirm) | Hosted commercial plans exist | CT data public; provider terms apply | Plan-dependent | P2 |
| Google Safe Browsing ([Appropriate Usage](https://developers.google.com/safe-browsing/reference/Appropriate.Usage)) | Malware/phishing URL reputation | Free, non-commercial only | **Not permitted** for PROTEUS commercial product | Attribution/notice required | Default quota, expandable | REJECT for product; use Web Risk |
| Google Web Risk ([pricing](https://cloud.google.com/web-risk/pricing)) | Commercial Safe Browsing Lookups | Lookup free up to 100k calls/month, then $0.50/1k; Update API $50/1k hashes | Explicitly commercial | Google terms apply | Quotas apply | **P1** |
| VirusTotal ([Public vs Premium](https://docs.virustotal.com/reference/public-vs-premium-api)) | Multi-engine domain/URL reputation | Public API 4 requests/min, 500/day | Public API **must not** be used in commercial products; Premium contact sales | Sharing/contribution expectations | 4/min, 500/day | P2 until Premium approved |
| URLhaus ([API](https://urlhaus.abuse.ch/api)) | Malware-distribution URLs/hosts | Free community API under fair use; commercial API via Spamhaus/abuse.ch | Community not licensed for commercial product use | Provider terms | Daily/community limits | **P0 for internal test only**; P1 commercial pending license |
| OpenPhish ([API docs](https://www.openphish.eu/api-docs), [Terms](https://openphish.com/terms.html)) | Verified phishing URLs and target brand | API free to use (docs); annual subscriptions for feeds; pricing not public | Terms restrict to personal/academic/non-business use | Commercial use prohibited without license | 100/1k/10k per hour by tier | REJECT until commercial license confirmed |
| PhishTank | Community phishing URL reports | API described as open; current terms not fully verified | Unclear / confirm with Cisco Talos | Terms require review | Unknown | P2, legal review required |
| Shodan ([billing](https://account.shodan.io/billing)) | Exposed services, host metadata | Membership $49 one-time; Freelancer $69/mo; Small Business $359/mo; Corporate $1099/mo (official page, 2026) | Commercial use on paid tiers | Enterprise license for redistribution | Query/scan credits by plan | P2 |
| Censys ([docs](https://docs.censys.com/reference/get-started), [pricing](https://censys.com/resources/pricing)) | Hosts, certificates, web properties | Free lookup endpoints; paid plans contact sales | Free lookup for basic use; product terms apply | Plan-dependent | Free concurrency 1; paid higher | P1/P2 pending plan |
| SecurityTrails | Historical DNS, passive DNS | Pricing/licensing not verified in this review | Unknown | Unknown | Unknown | P2 pending provider confirmation |
| AbuseIPDB | IP abuse confidence reports | Pricing not verified in this review | Unknown | Unknown | Unknown | P2 pending provider confirmation |
| Local Playwright inspection | Page content, redirects, login forms, screenshots | Already implemented | Allowed | N/A | Existing caps | **P0** |

## 3. Provider status semantics

The normalized adapter should distinguish:

- `SUCCESS` — evidence returned and validated.
- `NO_RESULT` — provider answered authoritatively that no record exists.
- `TIMEOUT` — exceeded budget; not equivalent to NO_RESULT.
- `RATE_LIMITED` — provider refused due to quota; must back off.
- `ERROR` — malformed/unexpected response; preserve sanitized diagnostic only.
- `NOT_CONFIGURED` — no key/endpoint; do not call provider.
- `UNKNOWN` — deliberately unresolved state after conflicting or incomplete evidence.

## 4. Minimum viable provider set

**P0 (credible existence/observation):** authoritative DNS, RDAP, local Playwright inspection, existing fixture resolver for deterministic tests. No new paid accounts.

**P1 (approved after owner decision):** crt.sh (community, polite rate), Google Web Risk Lookup, URLhaus commercial license or internal-only community use, Censys free lookup → paid plan.

**P2 (after benchmark/customer validation):** Cert Spotter, Shodan, SecurityTrails, AbuseIPDB, PhishTank, VirusTotal Premium, historical DNS providers.

**Reject for commercial MVP:** Google Safe Browsing public API, OpenPhish community terms, VirusTotal public API in a paid product, any provider whose license is unverified.

## 5. Fallback strategy

1. Try P0 provider; if inconclusive, mark UNKNOWN rather than safe.
2. If P1 provider is `RATE_LIMITED`, use cached evidence with original `retrieved_at` and expire by TTL.
3. If provider is `NOT_CONFIGURED`, continue with available sources and record coverage gap.
4. Conflicting results are never resolved by majority vote alone; see correlation design in the main plan.
5. Provider failures must degrade evidence completeness, not create positive findings.
