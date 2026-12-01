# DIE-05A — Discovery Source Feasibility (authoritative documentation research)

**Status:** documentation only. No account was created, no agreement accepted, no dataset or feed downloaded, no paid subscription started, no live API call or scan issued, and no Neon access. All web evidence was obtained with `webfetch`/`websearch` of public publisher documentation on **access date 2026-11-29** (earlier repository research cited where noted). All prices are publisher-stated at that date unless marked *quote-required/unknown*. Reliability claims are publisher statements, not independent audits.

**Scope:** determine which candidate-discovery sources are technically plausible and legally usable for a DIE-05 experiment; do not activate any source. Governing boundary: DIE-05 is **E only** under Gate G3 (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`; `DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:3,36-40`).

## 0. Interpretation rules (read before the tables)

1. **Discovery vs enrichment.** Discovery = a domain enters the funnel *without first being generated* by the permutation generator (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:28`). Enrichment = extra evidence about an already-known entity. A CT re-observation of a known domain is enrichment, not discovery.
2. **Query shape decides capability.**
   - **Exact-domain lookup** — input must be a registered domain/subdomain (SSLMate CT Search `domain=`, CIRCL pDNS FQDN/IP, RDAP, PhishTank URL check). These cannot find an unknown misspelling.
   - **Brand pattern** — input is a brand token/string matched locally or server-side (crt.sh `%brand%`, SecurityTrails DSL keyword, WhoisXMLAPI Brand Alert `withTypos`). These are discovery-capable but licence/rate terms dominate.
   - **Broad ingestion** — acquire a population then filter locally (CZDS zone files, NRD/NOD feeds, SSLMate Firehose, Common Crawl index). Discovery-capable, highest storage/processing cost.
3. **Public access ≠ commercial rights.** A source being reachable without a key says nothing about product integration, redistribution, or ML/AI use. Where terms are silent the status is **UNRESOLVED**, never approved.
4. **Licence status legend.** `VERIFIED PERMITTED FOR SPECIFIED USE` — publisher text explicitly allows the named use (evaluation, research, free sample). `REQUIRES AGREEMENT` — account, per-TLD agreement, MSA, subscription or written consent needed. `RESTRICTED` — terms prohibit product/commercial/ML use or access is partner-limited. `UNRESOLVED` — no published terms or unresolved ambiguity. `NOT SUITABLE` — cannot perform the required function regardless of licence.
5. **No maliciousness claim.** CT proves issuance; zone presence proves a name in a zone; pDNS proves observation; NRD proves registration. None proves phishing (`CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md:70`). `experiments/discovery/contracts.py:181-183` hard-codes `DiscoveryCandidate.is_malicious == False`.

## 1. Certificate Transparency and certificate search

| Source / method | Query shape | Discovery? | Licence status | Price (access 2026-11-29) | URL / access date |
|---|---|---|---|---|---|
| Public CT logs (RFC 6962 append-only logs) | Broad ingestion of raw log entries | Technically yes, operationally heavy | **UNRESOLVED** for product use — raw mirroring/retention rights not evaluated | quote-required/unknown (self-host cost) | Summarised from publisher docs below; no direct raw-log terms reviewed |
| SSLMate CT Search API v1 `GET /v1/issuances?domain=...` | **Exact-domain lookup** (registered domain or subordinate; SAN + CN searched; `include_subdomains`, `match_wildcards`, pagination via `after`) | **NO** — no brand-string/misspelling parameter | **VERIFIED PERMITTED FOR SPECIFIED USE** — “You can make a limited number of unauthenticated ‘List Issuances for a Domain’ queries per hour, for personal or evaluation purposes.” Production requires account/auth | Small **$0/mo** (100 single-hostname/h, 10 full-domain/h, 75/min, 5/s, 15 s timeout); Medium $50/mo; Large $500/mo; provisioned indexes from $100/mo/domain | <https://sslmate.com/help/reference/ct_search_api_v1>, <https://sslmate.com/pricing/ct_search_api>, <https://sslmate.com/ct_search_api> — 2026-11-29 |
| SSLMate Issuance Firehose `GET /v1/issuances/firehose` | **Broad ingestion** of all issuances; brand filter local | **DOCUMENTED, NOT TESTED** | **REQUIRES AGREEMENT** (Firehose subscription) | **$1,000/mo** (outside all evaluated budget tiers) | <https://sslmate.com/help/reference/ct_search_api_v1> — 2026-11-29; `CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:13` |
| crt.sh `%BRAND%` wildcard JSON search | **Brand pattern** (third-party observed behaviour; no documented wildcard parameter contract) | **DOCUMENTED THIRD-PARTY BEHAVIOUR, NOT TESTED** | **UNRESOLVED** — Sectigo site Terms of Use name `crt.sh` among covered sites, but no published data/redistribution licence; **PoC only** | $0, no SLA | <https://crt.sh/>, <https://www.sectigo.com/terms-of-use> — 2026-11-29; throttle statement below |
| crt.sh throttling | n/a | n/a | Operational constraint, not a licence | n/a | Maintainer on official group: “the current per-IP address rate limit is **5 requests per minute**” for crt.sh:443, 5 concurrent connections on :5432, 502s common; earlier 60/min figure is obsolete — <https://groups.google.com/g/crtsh/c/QXQFoy331pE> — 2026-11-29 |
| SSLMate Cert Spotter monitoring | Watchlist of known domains | **NO** — enrichment/monitoring only | REQUIRES AGREEMENT | from $15/mo | <https://sslmate.com/products> and pricing page — 2026-11-29 |
| Other certificate search APIs (e.g. Censys, ctlogs.dev-style alternatives) | Exact-domain and keyword variants | varies | **UNRESOLVED** — not evaluated in this pass | quote-required/unknown | <https://ctlogs.dev/crt-sh-alternative> — 2026-11-29 (independent service, not Sectigo-endorsed) |
| Historical CT datasets / snapshots | Stored issuance history | Only as a frozen snapshot (replay) | **UNRESOLVED** for redistribution; SSLMate API documents **unexpired** issuances only | quote-required/unknown | <https://sslmate.com/help/reference/ct_search_api_v1> — 2026-11-29 |

**Caveats.** (a) SSLMate free tier functionality may be “discontinued, altered, or restricted at any time without notice” (API reference, 2026-11-29). (b) `not_before` is explicitly not a reliable issuance time (CAs may pre/post-date 1–24 h), so treat CT timestamps as provider-observed metadata, not ground-truth event time. (c) The existing production CT collector queries `https://crt.sh/?q={domain}&output=json` with exact-hostname match (`DIE_01_INFORMATION_GATHERING_MATRIX.md:51-55`); that is enrichment, not discovery. (d) Raw feed payloads must never be committed (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:40`).

## 2. ICANN CZDS / registry zone files

| Item | Finding | Licence status | Price |
|---|---|---|---|
| Access mechanism | ICANN CZDS portal: account + electronic agreement; “Approved users can access zone data for at least three months, and download the zone data once per 24-hour period.” Registry operators must provide gTLD bulk zone access at least daily. | **REQUIRES AGREEMENT** | No fee stated; storage/processing cost unknown |
| Scope | gTLDs only. “This contractual obligation does not apply to any ccTLD.” | same | — |
| Retention / processing | Access is time-limited (at least 3 months; approval lateness documented); no historical zone archive is provided by CZDS; reapplication/reapproval cycles are normal. | same | — |
| Redistribution | Per-TLD agreement (Registry Agreement Appendix 3 / Specification 4 §2) governs approved uses; redistribution rights beyond the signed agreement are **UNRESOLVED**. | **UNRESOLVED** for derived data | — |
| Operational note | Zone files are updated once per 24 h; community reporting suggests approval can take weeks; >90% of requested zones eventually approved (third-party tool documentation, not ICANN policy). | n/a | — |

Sources: <https://www.icann.org/resources/pages/zfa-2013-06-28-en>, <https://czds.icann.org/>, <https://www.icann.org/en/contracted-parties/registry-operators/services/centralized-zone-data-service>, <https://newgtlds.icann.org/en/program-status/czds> — all 2026-11-29.

**Assessment:** strongest *plausible* broad brand-lookalike discovery path (full registered-name enumeration, local brand filter), but it is **not** an MVP path: per-TLD approval latency, gTLD-only scope, one-download-per-24h, and unresolved derived-data redistribution. Zone presence is not registration recency (`experiments/discovery/source_registry.py:25-29`).

## 3. NRDO / NOD / NOH feeds and affordable alternatives

Terminology (needed to avoid conflating feeds): **NRD** = newly registered domain (registry creation date); **NOD** = newly observed domain (first seen by passive-DNS sensors, regardless of age); **NOH** = newly observed hostname / FQDN. NOD/NOH catch dormant domains activated later; NRD catches fresh registrations. Source: <https://www.doppel.com/doppel-pedia/what-newly-registered-domain-nrd>, <https://blackhat.com/docs/eu-15/materials/eu-15-Vixie-New-And-Newly-Changed-Fully-Qualified-Domain-Names-A-View-Of-Worldwide-Changes-To-The-Internets-DNS.pdf>, <https://www.infoblox.com/blog/security/newly-observed-domains> — 2026-11-29.

| Source | Feed / shape | Licence status | Price (2026-11-29) | URL |
|---|---|---|---|---|
| DomainTools / Farsight NOD feed | Real-time newly observed domains, API key, session polling; ~2.4 records/s in a documented 60-second sample | **REQUIRES AGREEMENT**; DomainTools ToS restrict product integration/ML absent enterprise terms (`CP9_2D:40`) | quote-required/unknown | <https://docs.domaintools.com/api/threat-feeds/newly-observed-domains> — 2026-11-29 |
| Farsight SIE NOD / NOH channels | Newly Observed Domains and Newly Observed Hostnames channels | **RESTRICTED** — partner/shared facility | quote-required/unknown | Vixie paper above — 2026-11-29 |
| WhoisXMLAPI NRD feed | ~450k new domains/day from 2.5M+ daily events; gTLD/ccTLD tiers | **REQUIRES AGREEMENT** — MSA required for commercial product; AI/ML prohibited without written consent (`CP9_2F:19-20`) | quote-required/unknown | <https://newly-registered-domains.whoisxmlapi.com> — 2026-11-29 |
| WhoisFreaks NRD full feed | 7,851+ TLDs/SLDs, twice daily, REST/CSV; WHOIS and DNS tiers | **REQUIRES AGREEMENT** — published price but product/redistribution terms not fully reviewed | **$200/mo** domains-only; $400/mo with WHOIS; $600/mo cleaned WHOIS or DNS enrichment | <https://whoisfreaks.com/products/newly-registered-domains> — 2026-11-29 |
| WhoisFreaks **free daily sample** | 10,000 gTLD domains registered yesterday; no account, no API key | **VERIFIED PERMITTED FOR SPECIFIED USE** (explicit free sample); full-product rights still REQUIRES AGREEMENT | **$0** | same URL — 2026-11-29 |
| WhoisDS NRD lists | Daily domain lists; expired/deleted variants | **REQUIRES AGREEMENT** (subscription); redistribution UNRESOLVED | **$60/mo** NRD domains-only ($650/yr); expired/deleted **$40/mo**; enriched $99–$149/mo | <https://www.whoisds.com/newly-registered-domains> — 2026-11-29 |

**Cheapest lawful broad-ingest path:** WhoisFreaks free 10k daily list, or WhoisDS $60/mo domains-only, filtered locally against frozen brand patterns. Caveat: these are registration feeds (NRD), not NOD/NOH; they miss dormant-then-activated domains. NOD/NOH remain commercial/partner-gated.

## 4. Passive DNS

| Source | Query shape | Licence status | Price | URL / access date |
|---|---|---|---|---|
| CIRCL Passive DNS v2.0 | **Exact FQDN/IP lookup** (REST; no CIDR; pagination/maxset) | **RESTRICTED** — “Access … is restricted to trusted partners”; TLP:CLEAR is a handling label, not an access grant | no published price | <https://www.circl.lu/services/passive-dns/> — 2026-11-29 |
| Farsight DNSDB (DomainTools) | Exact lookup, reverse pivots, Flex regex/glob | **RESTRICTED** — ToS bar product integration and ML/AI absent Service Order | quote-required/unknown (third-party estimates $5k–$50k+/yr are **not** publisher quotes) | <https://docs.domaintools.com/api/dnsdb/userguide>, <https://www.darkreading.com/cybersecurity-analytics/farsight-security-to-introduce-dnsdb-community-edition-at-the-rsa-conference> — 2026-11-29; `CP9_2D:26` |
| DNSDB Community Edition | Free subset of historical pDNS | **UNRESOLVED** — free tier existed historically; current availability/terms not verified | $0 historically; current quote-required/unknown | Dark Reading above — 2026-11-29 |
| SecurityTrails / Recorded Future | DNS API + DSL keyword search (`POST /v1/search/list`); ~630M domains | **REQUIRES AGREEMENT** for product; free tier limited to “internal, non-commercial security purposes”, no redistribution or ML training | **$500/mo** (20k), $1,500/mo (65k) | <https://www.recordedfuture.com/legal/terms-of-use/7-0>, `CP9_2F:17`, startupstash comparison — 2026-11-29 |
| Validin Community / Silent Push Community | pDNS + host crawl pivots, small monthly allowance | **UNRESOLVED** — community tiers exist (50 and 250 req/mo reported), terms not publisher-verified | $0 community; Professional ~$399–400/mo | <https://startupstash.com/alternatives/domain-tools> — 2026-11-29 (third-party comparison) |
| PassiveTotal / other | investigative pDNS | **UNRESOLVED / RESTRICTED** | quote-required/unknown | `CP9_2D:29` |

**Assessment:** passive DNS is strongest for *pivoting from a known IOC* (enrichment), not for arbitrary brand-string discovery except via paid regex/keyword products. No public/research pDNS feed with documented brand-pattern discovery and clear product rights was found.

## 5. Abuse feeds and web-observation datasets

| Source | Shape | Licence status | Price | URL / access date |
|---|---|---|---|---|
| PhishTank | Reported phish URLs; API key, rate limits, descriptive User-Agent required | **VERIFIED PERMITTED FOR SPECIFIED USE** — “Data … are available for commercial use without charge”; Content remains personal/non-commercial and no accuracy warranty. New-account availability is **UNRESOLVED** (third-party reports registration closed since 2020) | **$0** (API key free registration) | <https://phishtank.net/terms.php>, <https://www.phishtank.net/faq.php> — 2026-11-29 |
| OpenPhish (`.com`) | Community/paid phishing URL feed | **RESTRICTED** — personal/academic research only; commercial detection, enrichment, product development or automation prohibited without written consent; no redistribution; academic access 60 days | Community $0; Intelligence Pack quote-required/unknown | <https://openphish.com/terms.html>, <https://openphish.com/academic_use.html>, <https://openphish.com/phishing_feeds.html> — 2026-11-29 |
| urlscan.io | Search API / result API / submissions; brand/keyword search over scans | **RESTRICTED for product use** — “limited licence … solely for your personal, non-commercial use”; “Commercial use of any part of our service requires express written permission.” Free users also face recent-history search limits (change dated 2026-10-01) | Free $0 (50 private / 1,000 unlisted / 5,000 public scans/day; 1,000 search/day; 10,000 result/day); Automate $5,000/yr; Professional $1,250/mo; Enterprise $2,500/mo; Ultimate $5,000/mo | <https://urlscan.io/terms>, <https://urlscan.io/pricing>, <https://docs.urlscan.io/changelog>, <https://docs.urlscan.io/pages/api-rate-limits> — 2026-11-29 |
| Common Crawl | Free monthly web crawl; CDXJ URL index, WARC/WET/WAT on S3 and HF | **VERIFIED PERMITTED FOR SPECIFIED USE** for research/open access under a limited, non-transferable licence; **RESTRICTED/UNRESOLVED for product use and AI/ML** — ToU §9 indemnifies CC against third-party claims including AI-system training/deployment; §3 says obtain legal advice before commercial use and respect third-party content rights | Corpus $0; AWS in-region processing $0 acquisition, compute/egress workload-dependent (quote-required/unknown) | <https://commoncrawl.org/terms-of-use>, <https://commoncrawl.org/overview>, <https://registry.opendata.aws/commoncrawl> — 2026-11-29 |
| PhreshPhish v1.0.1 | 666k URL/label pairs, publisher brand labels | **VERIFIED PERMITTED FOR SPECIFIED USE** — CC BY 4.0, dataset card: “should only be used for anti-phishing research”; not an audited ownership claim | $0 | <https://huggingface.co/datasets/phreshphish/phreshphish>; `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:10,20,30` — repository research, accessed earlier |
| APWG eCrime eXchange | Membership feed with brand/confidence tags | **REQUIRES AGREEMENT** — membership + Data Sharing Agreement | $1,500–$15,000/yr (publisher-adjacent; `CP9_2D:52`) | `CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md:52` |

**Assessment:** PhishTank data is the only clearly commercially usable abuse feed at $0, but it is a *known-bad* feed (discovery of already-reported URLs), not an independent lookalike-discovery source. urlscan and OpenPhish cannot be used in a commercial product without written consent. Common Crawl is viable for offline URL-index research, not for raw content redistribution or ML training without legal review.

## 6. Master licence decision matrix

Legend: **D** = discovery-capable, **E** = enrichment only, **B** = broad ingestion, **P** = brand pattern, **X** = exact lookup.

| Source | Shape | Function | Licence status | Price | Decision for DIE-05 |
|---|---|---|---|---|---|
| SSLMate CT Search free tier | X | E | VERIFIED PERMITTED FOR SPECIFIED USE | $0 | Primary *enrichment* spike; cannot discover unknown domains |
| SSLMate Firehose | B | D | REQUIRES AGREEMENT | $1,000/mo | Defer; owner decision, outside budget tiers |
| crt.sh `%brand%` | P | D | UNRESOLVED | $0 | PoC only; 5 req/min throttle; no redistribution rights |
| ICANN CZDS zone files | B | D | REQUIRES AGREEMENT (+ redistribution UNRESOLVED) | no fee | Secondary; per-TLD approvals + retention policy |
| WhoisFreaks free 10k NRD | B | D | VERIFIED PERMITTED FOR SPECIFIED USE | $0 | Low-cost fallback |
| WhoisDS NRD domains-only | B | D | REQUIRES AGREEMENT | $60/mo | Low-cost paid fallback |
| WhoisFreaks NRD full | B | D | REQUIRES AGREEMENT | $200/mo+ | Secondary paid path |
| DomainTools/Farsight NOD/NOH | B | D | RESTRICTED / REQUIRES AGREEMENT | quote-required/unknown | Defer |
| Farsight DNSDB | X | E/D | RESTRICTED | quote-required/unknown | Not suitable without agreement |
| CIRCL pDNS | X | E | RESTRICTED | no published price | Not suitable |
| SecurityTrails DSL | P | D | REQUIRES AGREEMENT | $500/mo | Conditional paid candidate |
| WhoisXMLAPI Brand Alert / NRD | P/B | D | RESTRICTED pending MSA (AI/ML prohibited) | $129/mo+ / quote | Not suitable without MSA |
| PhishTank data | B | D (known-bad only) | VERIFIED PERMITTED FOR SPECIFIED USE | $0 | Low-cost labelled feed; not independent discovery |
| OpenPhish | B | D (known-bad only) | RESTRICTED | $0 / quote | Not suitable for product |
| urlscan.io | P/B | D | RESTRICTED | $0 / $1,250/mo+ | Research only; written consent required |
| Common Crawl | B | D | VERIFIED PERMITTED FOR SPECIFIED USE (research); AI/product UNRESOLVED | $0 + compute/egress | Offline research only |
| PhreshPhish | B | ground truth | VERIFIED PERMITTED FOR SPECIFIED USE (research only) | $0 | Labels only; not a live source |

## 7. Indicative monthly budget envelopes

Planning figures only, at 2026-11-29 prices. Assumed experiment: 12–30 brands, 30-day observation window, **normalized metadata only** (no raw payload committed), local/offline processing, one named analyst. Analyst time is reported in hours and deliberately **not monetized** (owner supplies the rate). Any row marked *quote-required/unknown* must not be treated as a budgetable quote.

| Tier | Acquisition | Storage | Processing | Egress | Retention | Analyst time | What the tier can actually buy |
|---:|---|---|---|---|---|---|---|
| **$0** | $0 — SSLMate unauthenticated evaluation, crt.sh (5 req/min), WhoisFreaks 10k sample, PhishTank data, Common Crawl index | ~$0–$2 local/temp | $0 local CPU | ~$0–$1 (in-region index queries) | 30-day rolling, manual cleanup | ~2–4 h/brand-week | Enrichment + tiny offline PoC only; no brand-pattern API, no SLA |
| **$25** | $0 feeds (same as $0) | ~$5 | $0 | ~$5 | 30–60 days local | ~2–4 h/brand-week | Slightly larger local snapshot; **no licensed broad feed exists at this tier** |
| **$50** | SSLMate Medium **$50/mo** (1,000 single-hostname/h, 100 full-domain/h) — licence consumes entire tier | ~$5–$10 (extra) | $0 | ~$5 (extra) | 30–60 days | ~2 h/brand-week | Higher-rate exact-domain enrichment; still **no unknown-domain discovery** |
| **$100** | WhoisDS NRD domains-only **$60/mo** (~$40 left) | ~$10–$20 | ~$0–$10 | ~$5 | 60 days | ~2 h/brand-week | First genuinely broad registration ingestion, local brand filter, no WHOIS |
| **$250** | WhoisFreaks NRD domains-only **$200/mo** or WhoisDS $60 + WhoisXMLAPI 500-credit pool $129 | ~$20–$30 | ~$10 | ~$10 | 60–90 days | ~1–2 h/brand-week | Broad NRD ingestion with some headroom; brand patterns applied locally |
| **$500** | SecurityTrails DSL **$500/mo** (20k) or WhoisFreaks with-WHOIS **$400/mo** (redistribution terms unresolved) | ~$20–$50 (may exceed tier) | ~$20 | ~$10 | 90 days | ~1 h/brand-week | Brand-pattern server-side search; **no headroom** for storage/analyst if licence spends full tier |

Out-of-tier: SSLMate Firehose **$1,000/mo** and urlscan Professional **$1,250/mo** require separate owner approval; Farsight/DomainTools NOD/NOH are **quote-required/unknown**; Common Crawl WARC-scale storage/egress is **quote-required/unknown** (one 2026 crawl is ~345 TiB uncompressed — <https://commoncrawl.org/blog/march-2026-crawl-archive-now-available>, 2026-11-29).

## 8. Recommendation

- **Primary (source strategy): SSLMate CT Search free tier as *enrichment only*, replayed offline; no activation beyond the already-approved single evaluation query.** Reason: only source with explicit current evaluation permission, $0 cost, bounded endpoint, documented rate limits and no unknown-domain claim. Caveat: cannot close the coverage gap; free functionality can change without notice; production needs an account and owner-approved retention/allowlist policy. (`CP9_2F:35`.)
- **Secondary (discovery candidate): ICANN CZDS gTLD zone files, filtered locally by frozen brand patterns.** Reason: broad, free-at-acquisition, full registered-name enumeration with lawful-use basis. Caveats: account + per-TLD agreement, ≥3-month access, one download/24h, gTLD-only, no historical archive, derived-data redistribution UNRESOLVED. Requires owner approval of per-TLD agreements and retention before any request.
- **Low-cost fallback: WhoisFreaks free 10,000/day NRD sample (no account, no key) and/or WhoisDS $60/mo domains-only NRD, plus PhishTank data for known-bad overlap accounting.** Reason: sub-$100 broad registration feed with a published free sample; local brand filter keeps acquisition and storage bounded. Caveats: NRD ≠ NOD/NOH; sample is a deterministic 10k subset (biased); full-feed product/redistribution terms REQUIRES AGREEMENT; PhishTank does not provide independent brand ground truth and account availability is unresolved.
- **PoC-only:** crt.sh `%BRAND%` (UNRESOLVED licence, 5 req/min throttle, no SLA, no redistribution rights). **Deferred:** SSLMate Firehose, SecurityTrails DSL, Farsight/DomainTools NOD/NOH, WhoisXMLAPI (MSA + AI prohibition), urlscan (written consent), Common Crawl content/ML use. **Not suitable as discovery:** CIRCL pDNS, SSLMate exact-domain search used alone, PhreshPhish (labels only).

**No source may be activated by this document.** Gate G3 requires a licensed source *and* measured incremental coverage before any discovery claim (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`).

## 9. Source URL register (all accessed 2026-11-29)

- CT / certificate search: <https://sslmate.com/help/reference/ct_search_api_v1>, <https://sslmate.com/pricing/ct_search_api>, <https://sslmate.com/ct_search_api>, <https://sslmate.com/products>, <https://crt.sh/>, <https://www.sectigo.com/terms-of-use>, <https://groups.google.com/g/crtsh/c/QXQFoy331pE>, <https://ctlogs.dev/crt-sh-alternative>
- Zone files: <https://www.icann.org/resources/pages/zfa-2013-06-28-en>, <https://czds.icann.org/>, <https://www.icann.org/en/contracted-parties/registry-operators/services/centralized-zone-data-service>, <https://newgtlds.icann.org/en/program-status/czds>
- NRD/NOD/NOH: <https://docs.domaintools.com/api/threat-feeds/newly-observed-domains>, <https://whoisfreaks.com/products/newly-registered-domains>, <https://www.whoisds.com/newly-registered-domains>, <https://newly-registered-domains.whoisxmlapi.com>, <https://www.doppel.com/doppel-pedia/what-newly-registered-domain-nrd>, <https://www.infoblox.com/blog/security/newly-observed-domains>
- Passive DNS: <https://www.circl.lu/services/passive-dns/>, <https://docs.domaintools.com/api/dnsdb/userguide>, <https://www.recordedfuture.com/legal/terms-of-use/7-0>, <https://www.darkreading.com/cybersecurity-analytics/farsight-security-to-introduce-dnsdb-community-edition-at-the-rsa-conference>
- Abuse / web observation: <https://phishtank.net/terms.php>, <https://www.phishtank.net/faq.php>, <https://openphish.com/terms.html>, <https://openphish.com/academic_use.html>, <https://openphish.com/phishing_feeds.html>, <https://urlscan.io/terms>, <https://urlscan.io/pricing>, <https://docs.urlscan.io/changelog>, <https://docs.urlscan.io/pages/api-rate-limits>, <https://commoncrawl.org/terms-of-use>, <https://commoncrawl.org/overview>, <https://registry.opendata.aws/commoncrawl>, <https://commoncrawl.org/blog/march-2026-crawl-archive-now-available>

Repository evidence cited with earlier access dates: `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md`, `CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md`, `CP9_2E_PASSIVE_DISCOVERY_PROVIDER_EVALUATION.md`, `CP9_2F_DISCOVERY_PROVIDER_SELECTION.md`, `DIE_01_INFORMATION_GATHERING_MATRIX.md`, `DIE_02_BENCHMARK_SPECIFICATION.md`, `DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`.
