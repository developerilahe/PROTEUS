# DIE-05C — Independent Discovery Source Qualification (official documentation research)

**Status:** documentation/qualification research only. No account was created, no agreement accepted, no dataset or feed downloaded, no API key or credential obtained, no live request/scan issued, and no purchase made. All web evidence was read with `webfetch`/`websearch` of publisher/official sources on **access date 2026-11-29**. Prices, quotas and coverage are publisher statements at that date, not independent audits. Repository `HEAD` baseline per `DIE_05C_PROVIDER_SELECTION_HANDOFF.md` is `6526d1fb373019d99c71358bf6b5f86021573a35`.

**Scope:** qualify *independent* discovery sources for DIE-05C (G3-C comparative independent discovery) in PROTEUS. This document does not select a provider, does not pass G3-B/C/G4, and does not authorize any activation. It preserves all prior decisions in `DIE_05C_RESUMPTION_HANDOFF.md §2`, `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md` and `DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md`.

## 0. Interpretation rules and status vocabulary

1. **Public access ≠ commercial licence.** A reachable endpoint, an open dataset or an open-source client grants no product, storage, derived-data, customer-display, export, benchmark-publication or ML/AI right. Where official text is silent the cell is `UNRESOLVED`, never approved.
2. **Discovery ≠ enrichment.** Brand-lookalike discovery requires broad ingestion or a brand-pattern query. Exact-domain lookup, known-bad URL feeds and popularity rankings cannot find an unknown misspelling; they are enrichment, evaluation labels or controls only.
3. **Observation type matters.** `NRD` = registry creation date; `NAD` = newly active; `NOD` = first observed by passive-DNS sensors (regardless of age); `NOH` = newly observed hostname/FQDN. DomainTools' official NOD documentation states an observation "doesn't confirm a new registration, an individually configured hostname, or malicious activity" and that wildcard DNS can generate first observations. Zone presence is not registration recency.
4. **No maliciousness claim.** CT proves issuance, zone presence proves a name in a zone, NRD proves registration, pDNS proves observation, a phish label proves a third-party verdict. None establishes ownership or maliciousness; `DiscoveryCandidate.is_malicious == False` remains the contract.
5. **Leakage rule.** A labelled dataset used as a discovery input leaks ground truth into the discovery arm. Labelled corpora are held-out evaluation assets only; never ingest their URLs/domains as discovery candidates, never derive brand patterns from them.
6. **Status values (exactly one per source):** `QUALIFIED FOR INTERNAL EXPERIMENT` / `QUALIFIED FOR PROPOSED COMMERCIAL USE` / `CONDITIONALLY QUALIFIED` / `BLOCKED — LICENSING` / `BLOCKED — ACCESS` / `BLOCKED — OWNER AUTHORIZATION` / `REDUNDANT` / `NOT SUITABLE`.
7. **Cell vocabulary:** `PERMITTED`, `PERMITTED WITH CONDITIONS`, `REQUIRES AGREEMENT`, `UNRESOLVED` (activity blocked until written clarification), `PROHIBITED`, `NOT APPLICABLE`. A status may be `CONDITIONALLY QUALIFIED` even where no source is currently activated: the named condition is an owner/legal decision, not an authorization.

**Qualification matrix dimensions (all 17 are assessed for every source below):** discovery mechanism; identity scope; commercial collection; internal research; storage; derived intelligence; customer display; reports/exports; benchmark publication; attribution; access method; coverage; freshness; quota; financial cost; operational cost; independence.

---

## 1. Certificate Transparency — direct public logs vs third-party indexers

### SRC-CT-DIRECT — Direct public CT logs (RFC 6962 + Chrome CT log list v3)
**Status: CONDITIONALLY QUALIFIED**

Official evidence: RFC 6962 §3 states "Log operators MUST NOT impose any conditions on retrieving or sharing data from the log"; §4.6 defines unauthenticated `GET .../ct/v1/get-entries?start=&end=`, §4.3 `get-sth`, §4.5 audit proofs. The Chrome log list at `https://www.gstatic.com/ct/log_list/v3/log_list.json` is version `98.9`, timestamp `2026-11-28T13:35:39Z`, listing Google/Cloudflare/DigiCert/Sectigo/Let's Encrypt/TrustAsia/Geomys/IPng logs; RFC-6962 logs show `mmd: 86400` (24 h) and newer tiled logs `mmd: 60` with public `monitoring_url` (e.g. `storage.googleapis.com/...`). Log trees are enormous (e.g. `tree_size: 3501950757`). RFC 6962 is an **Experimental** RFC under IETF Trust BCP 78, not a commercial-use or redistribution licence.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of raw log entries (STH + `get-entries`); local brand-string filter over SAN/CN. Tiled logs allow object-store monitoring. |
| Identity scope | DNS names in SAN/CN; includes hostnames and wildcards, not necessarily eTLD+1. Reduction to registrable domain required before brand match or ownership claim. |
| Commercial collection | `UNRESOLVED` — RFC imposes no retrieval conditions but grants no product/commercial licence; log-operator terms not separately reviewed. |
| Internal research | `PERMITTED WITH CONDITIONS` — public, unauthenticated read protocol; owner must bound retention and processing. |
| Storage | `UNRESOLVED` — mirroring/retention rights not stated; storage cost is material (billions of entries per log). |
| Derived intelligence | `UNRESOLVED` — no grant to build a derived product/index. |
| Customer display | `UNRESOLVED`. |
| Reports/exports | `UNRESOLVED`; raw payloads must stay outside Git under existing policy. |
| Benchmark publication | `UNRESOLVED` — no attribution/publication grant; owner/legal sign-off required. |
| Attribution | No attribution mechanism specified by RFC; log ID/key available for provenance. |
| Access method | Public HTTPS RFC-6962 endpoints / tiled-log object storage from the Chrome log list; no account, no key. |
| Coverage | All publicly logged TLS issuances across listed logs; no brand-pattern query. |
| Freshness | MMD 24 h (RFC-6962 logs), 60 s (tiled logs); `not_before` is not reliable issuance time (pre/post-dating). |
| Quota | No published quota; per-log `get-entries` limits allowed; bandwidth is the practical limit. |
| Financial cost | $0 acquisition; self-hosted compute/storage/egress is quote-required/unknown. |
| Operational cost | Very high (continuous multi-log monitoring, Merkle verification, dedup, local filtering). |
| Independence | HIGH — independent of DNSniffer, commercial indexers and brand labels; multi-operator append-only data. |

### SRC-CT-CRTSH — crt.sh third-party index (Sectigo)
**Status: BLOCKED — LICENSING**

Official evidence: `https://www.sectigo.com/terms-of-use` expressly lists `crt.sh` among covered Sites; "These Terms of Use permit you to use the Site for your personal, non-commercial use only"; "You must not access or use, for any commercial purposes, any part of the Site"; Site content is owned by Sectigo and "all rights not expressly granted are reserved"; robots/spiders/monitoring/copying require prior written consent. `https://crt.sh/` shows no published data licence. A `%brand%` wildcard JSON query is third-party-observed behaviour, not a contractual query capability.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Third-party indexed `%brand%` search over public CT entries (undocumented wildcard contract). |
| Identity scope | Certificate identity strings; hostnames/SANs, not eTLD+1 by default. |
| Commercial collection | `PROHIBITED` by explicit ToU. |
| Internal research | `PERMITTED WITH CONDITIONS` — personal, non-commercial use only; PROTEUS product evaluation is not covered. |
| Storage | `PROHIBITED` — "republish, sell, download, store" restricted to narrow RAM/cache exceptions. |
| Derived intelligence | `PROHIBITED` — no derivative-works right; rights reserved. |
| Customer display | `PROHIBITED`. |
| Reports/exports | `PROHIBITED` without prior written permission. |
| Benchmark publication | `UNRESOLVED`/`PROHIBITED` — no publication grant; commercial publication barred. |
| Attribution | Sectigo copyright notice; no data licence. |
| Access method | Public web/JSON UI; no key; prior repo note: 5 req/min per-IP throttle. |
| Coverage | Broad CT index; freshness dependent on indexer ingestion. |
| Freshness | Not contractually stated; no SLA. |
| Quota | Throttle observed (~5 req/min), not a licence. |
| Financial cost | $0. |
| Operational cost | Low per query, but automated harvesting is prohibited. |
| Independence | LOW/MEDIUM — single third-party index over the same public logs; not independent validation. |

### SRC-CT-SSLMATE-EXACT — SSLMate Certificate Search API (exact-domain)
**Status: NOT SUITABLE (for discovery; permitted as bounded enrichment evaluation)**

Official evidence: `https://sslmate.com/help/reference/ct_search_api_v1` — `GET /v1/issuances?domain=DOMAIN` requires a registered domain or subordinate; SAN and CN searched; "You can make a limited number of unauthenticated 'List Issuances for a Domain' queries per hour, for personal or evaluation purposes." Production requires an account; free tier functionality "may be discontinued, altered, or restricted at any time without notice."

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Exact-domain lookup only; no brand-string or misspelling parameter. Cannot discover an unknown name. |
| Identity scope | Registered domain or subordinate; hostnames/wildcards optionally. |
| Commercial collection | `REQUIRES AGREEMENT` for production/authenticated use; free tier personal/evaluation only. |
| Internal research | `PERMITTED WITH CONDITIONS` — limited unauthenticated evaluation queries. Prior repo decision: one approved `example.com` spike only. |
| Storage | `UNRESOLVED` for product retention. |
| Derived intelligence | `UNRESOLVED`. |
| Customer display | `UNRESOLVED`. |
| Reports/exports | `UNRESOLVED`. |
| Benchmark publication | `UNRESOLVED`. |
| Attribution | Source attribution expected; no publication grant stated. |
| Access method | Unauthenticated limited queries or Bearer/Basic API key. |
| Coverage | Unexpired issuances indexed by DNS name. |
| Freshness | Pollable via `after`/`Retry-After`; `not_before` unreliable (1–24 h pre/post-dating). |
| Quota | Limited unauthenticated hourly; plan-dependent authenticated. |
| Financial cost | $0 free tier; paid tiers per prior research ($50/$500 per month). |
| Operational cost | Low. |
| Independence | HIGH as data source but **not discovery-capable**; enrichment only. |

### SRC-CT-SSLMATE-FIREHOSE — SSLMate Issuance Firehose
**Status: CONDITIONALLY QUALIFIED**

Official evidence: same API reference — `GET /v1/issuances/firehose` "Requires a subscription to Firehose Access"; continuous consumption, `Retry-After` ~5 min, `lagging_client` error; provisioned indexes from $100/month per domain (prior research: Firehose $1,000/month).

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of all issuances; local brand filter. Discovery-capable. |
| Identity scope | DNS names from SAN/CN; reduce to eTLD+1 before matching. |
| Commercial collection | `REQUIRES AGREEMENT` (Firehose subscription). |
| Internal research | `REQUIRES AGREEMENT`; no free research entitlement documented. |
| Storage | `UNRESOLVED` beyond subscription terms. |
| Derived intelligence | `UNRESOLVED`. |
| Customer display | `UNRESOLVED`. |
| Reports/exports | `UNRESOLVED`. |
| Benchmark publication | `UNRESOLVED`. |
| Attribution | Subscription terms govern; no publication grant verified. |
| Access method | Authenticated API subscription. |
| Coverage | All public issuances as indexed by SSLMate. |
| Freshness | Near-real-time stream; ~last hour on empty cursor. |
| Quota | Subscription/plan and `Retry-After` governed. |
| Financial cost | $1,000/month (prior official pricing capture) — outside all evaluated budget tiers. |
| Operational cost | High (continuous consumer, lag management). |
| Independence | MEDIUM — contracted third-party index; not owner-independent. |

---

## 2. ICANN CZDS / registry zone files

### SRC-ZONE-CZDS — ICANN Centralized Zone Data Service (gTLD zone files)
**Status: CONDITIONALLY QUALIFIED**

Official evidence: `https://www.icann.org/resources/pages/zfa-2013-06-28-en` — registry operators must provide bulk gTLD zone access at least daily; approved users "access zone data for at least three months, and download the zone data once per 24-hour period"; approval uses the registry agreement or CZDS electronic agreement; "This contractual obligation does not apply to any ccTLD"; the agreement including approved uses is in Appendix 3 (pre-2013 TLDs) or Specification 4 §2 (2013+). ICANN base registry agreement Specification 4 §2.1.5 (official HTML/PDF): use "for lawful purposes" with reasonable protection duties and explicit bans on marketing to non-customers; §2.1.3 grants a "non-exclusive, nontransferable, limited right to access". SSAC SAC-097 describes uses as DNS/security research and anti-abuse and calls a zone file "an incomplete but useful list of what domains exist in a TLD". A registry supplemental policy (.DISCOVER) requires "lawful and non-commercial purposes" and bans distribution "to any other party without the express prior written consent of Registry Operator".

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of full delegated zone; local frozen brand-pattern filter. |
| Identity scope | Names delegated/active in a gTLD zone; registrable domain plus delegated subdomains. **Zone presence ≠ registration date** and ≠ brand ownership. |
| Commercial collection | `UNRESOLVED`/`PERMITTED WITH CONDITIONS` — "lawful purposes" baseline; some per-TLD agreements impose non-commercial-only terms. |
| Internal research | `PERMITTED WITH CONDITIONS` — DNS/security research and anti-abuse are named intended uses, subject to per-TLD agreement. |
| Storage | `UNRESOLVED` — time-limited access; no historical archive from CZDS; derived retention must be owner-approved. |
| Derived intelligence | `UNRESOLVED` — limited access right, no explicit redistribution/derived-data grant; supplemental policies require written consent. |
| Customer display | `UNRESOLVED`/likely restricted by per-TLD agreement. |
| Reports/exports | `UNRESOLVED` for derived exports; raw redistribution needs written consent. |
| Benchmark publication | `UNRESOLVED` — no publication right in the base agreement. |
| Attribution | Per-TLD agreement; ICANN is not responsible for profile content/verification. |
| Access method | CZDS account, credential verification, electronic per-TLD agreement; SFTP/HTTPS download. **No account exists; none authorized.** |
| Coverage | Participating gTLDs only; no ccTLD obligation; one download per TLD per 24 h. |
| Freshness | Daily snapshot at best; no historical zone archive; approval latency not contractually bounded. |
| Quota | One download/TLD/24 h; access at least 3 months. |
| Financial cost | No fee at acquisition; storage/processing cost quote-required/unknown. |
| Operational cost | High (per-TLD approvals, large files, local diff/filter). |
| Independence | HIGH — registry-published data, independent of DNSniffer and commercial NRD vendors. |

---

## 3. NRD / newly observed / newly active datasets

### SRC-NRD-WHOISDS-FREE — WhoisDS free daily domain-only NRD list
**Status: CONDITIONALLY QUALIFIED**

Official evidence: `https://www.whoisds.com/newly-registered-domains` states the free daily "Only Domains, No Whois Data" lists (70,000 records on 2026-11-28; four recent days published) "may be reused, including for commercial purposes, without a license and without any payment." Official `https://www.whoisds.com/terms-of-use` states "NO REDISTRIBUTION: You may NOT redistribute our data to other parties" and a one-user-per-account rule; daily files older than the retention window are deleted (3 days in one clause, 10 days in another — inconsistency unresolved). Paid domains-only tier $60/month ($650/year); with WHOIS $399/month.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of each day's registration list; local brand filter. |
| Identity scope | Registrable domain names only (no WHOIS in free tier). NRD = registration, not activation or compromise. |
| Commercial collection | `PERMITTED` by explicit product-page statement for the free domain-only list; scope conflict with ToS below. |
| Internal research | `PERMITTED` for the same free list. |
| Storage | `UNRESOLVED` — retention of downloaded data and "NO REDISTRIBUTION" need reconciliation with internal storage/customer use. |
| Derived intelligence | `UNRESOLVED`/`RESTRICTED` — "NO REDISTRIBUTION" and no derived-rights grant. |
| Customer display | `UNRESOLVED` — likely redistribution; must be clarified in writing. |
| Reports/exports | `UNRESOLVED` for derived exports; raw redistribution prohibited by ToS. |
| Benchmark publication | `UNRESOLVED` — publication of raw/derived records would be redistribution. |
| Attribution | Not specified for free reuse; good practice to cite. |
| Access method | Public direct ZIP download, no account for free list. No download performed in this research. |
| Coverage | ~70,000 domains/day, 1,500+ TLDs claimed; deterministic daily subset, not full global NRD. |
| Freshness | Daily; domains generally 24–48 h old; short server retention. |
| Quota | Four recent free lists published; no stated API quota for free tier. |
| Financial cost | $0 free; paid domains-only $60/month if full feed required. |
| Operational cost | Low–moderate (ZIP ingest, dedup, local brand filter). |
| Independence | MEDIUM–HIGH — independent aggregator, but collection methods ("zone files and open source projects") are partly derivative. |

### SRC-NRD-WHOISDS-PAID — WhoisDS paid NRD tiers
**Status: CONDITIONALLY QUALIFIED**

Same official URLs as above. Paid tiers $60/mo domains-only, $99/mo dates, $149/mo dates+email, $399/mo with WHOIS; account required; "NO REDISTRIBUTION", no sharing of login, no refunds, price changes without notice.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad daily registration ingestion; richer tiers add dates/WHOIS. |
| Identity scope | Registrable domains; WHOIS tiers add personal data (minimization preference: domains-only). |
| Commercial collection | `PERMITTED WITH CONDITIONS` (paid subscription, lawful use). |
| Internal research | `PERMITTED WITH CONDITIONS`. |
| Storage | `PERMITTED WITH CONDITIONS` for own use; server-side files deleted after 3–10 days. |
| Derived intelligence | `RESTRICTED` — no redistribution; derived/publication rights not granted. |
| Customer display | `UNRESOLVED` — customer exposure may constitute redistribution. |
| Reports/exports | `UNRESOLVED`/`RESTRICTED`. |
| Benchmark publication | `UNRESOLVED`. |
| Attribution | Not specified. |
| Access method | Account + Stripe/PayPal purchase; **no account or purchase exists or is authorized**. |
| Coverage | ~1M/day claimed global; 3 days historical on active subscription. |
| Freshness | Daily, 24–48 h old. |
| Quota | Per subscribed tier/account; one user per account. |
| Financial cost | $60–$399/month. |
| Operational cost | Low–moderate. |
| Independence | MEDIUM–HIGH. |

### SRC-NRD-WHOISFREAKS-FREE — WhoisFreaks free daily 10,000 gTLD sample
**Status: BLOCKED — OWNER AUTHORIZATION (deferred; prior decision preserved)**

Official evidence: `https://whoisfreaks.com/products/newly-registered-domains` — 10,000 gTLD domains registered yesterday, "no signup and no API key", daily CSV with/without WHOIS; 442,156 domains registered 2026-11-28 vs 10,000 free sample (deterministic, biased subset). `https://whoisfreaks.com/terms` — "non-transferable, non-exclusive, revocable, and limited license"; end-users use "strictly for their own personal use"; database buyers may not "reproduce, disclose, modify or distribute the database to any third-party"; licence "rights to exploit — but not redistribute in any form, including derivative works, or making available to the public through any means"; "we do not engage with defense or military organizations ... intended for civilian and commercial use only". Paid tiers $200/$400/$600 per month. No free-sample-specific commercial grant located.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of a fixed 10k/day sample; local brand filter. |
| Identity scope | Registrable gTLD domains; WHOIS variant contains personal data (avoid). |
| Commercial collection | `UNRESOLVED` — generic limited licence, no free-sample commercial grant. |
| Internal research | `PERMITTED WITH CONDITIONS` for offline replay only (prior decision); no download performed. |
| Storage | `UNRESOLVED` — collection/caching/storage blocked pending owner authorization (OD-06/B-14). |
| Derived intelligence | `PROHIBITED` — "not redistribute in any form, including derivative works". |
| Customer display | `UNRESOLVED`/`RESTRICTED` — end-user personal use only. |
| Reports/exports | `RESTRICTED` — no distribution to third parties. |
| Benchmark publication | `UNRESOLVED`/`RESTRICTED` — "making available to the public through any means" prohibited. |
| Attribution | Not specified for free sample. |
| Access method | Public CSV URL, no account/key; deliberately not downloaded. |
| Coverage | Biased 10,000-record gTLD subset of ~442k daily registrations (access 2026-11-29). |
| Freshness | Daily, previous day. Full feed twice daily. |
| Quota | One free list/day. |
| Financial cost | $0 sample; $200–$600/month full feed. |
| Operational cost | Low. |
| Independence | MEDIUM — independent aggregator using proprietary + zone/opensource methods. |

### SRC-NOD-DOMAINDTOOLS — DomainTools Threat Feeds NOD / NOH / NAD
**Status: BLOCKED — LICENSING**

Official evidence: `https://docs.domaintools.com/api/threat-feeds/newly-observed-domains` — NOD = first observed by global passive-DNS sensors, apex-level; 2.41 records/s in a sampled minute (not a guarantee); Enterprise Account + API key required; 2 queries/min, 120/hour; 5-day query window, 90-day download archive; `206` partial handling; `domain=*brand*` substring filter; "An observation doesn't confirm a new registration, an individually configured hostname, or malicious activity"; wildcard DNS can create first observations. `https://www.domaintools.com/policies/terms-of-service` — "Limited Personal and Internal Use"; licence "solely for your own personal or internal purposes relating to your own domain acquisition or brand protection, not for the benefit of any of your customers"; §III(f) "No Resale; Use with Products or Services" — may not use data "to integrate with or improve your own, or any third party's, product or service"; §III(i) no derivative works; §III(k) "No Use in Machine Learning Algorithms or Generative Artificial Intelligence Applications"; Enterprise Subscription Agreement controls for organizations.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Real-time NOD/NOH/NAD feed; brand substring filter available server-side. |
| Identity scope | NOD apex FQDN; NOH hostname/FQDN; NAD newly active. Not registration or ownership. |
| Commercial collection | `PROHIBITED` without ESA — product integration/customer benefit expressly barred. |
| Internal research | `PERMITTED WITH CONDITIONS` only for own domain/brand protection, personal/internal purposes. |
| Storage | `RESTRICTED` — no derivative works; termination requires destruction of copies. |
| Derived intelligence | `PROHIBITED` without ESA (no derivative works, no ML/AI). |
| Customer display | `PROHIBITED` — not for customers/constituents. |
| Reports/exports | `RESTRICTED`; no resale/copy. |
| Benchmark publication | `UNRESOLVED`/`RESTRICTED` — no publication grant. |
| Attribution | DomainTools proprietary; Partner Data third-party rights may apply. |
| Access method | Enterprise account + API key/HMAC; **no account exists or is authorized**. |
| Coverage | Global sensor network; wildcard noise acknowledged by publisher. |
| Freshness | Real-time; 5-day query window; 90-day files. |
| Quota | 2/min, 120/hour. |
| Financial cost | Quote-required/unknown. |
| Operational cost | Moderate (session polling, `206` handling). |
| Independence | MEDIUM — independent sensor network; contract blocks product use. |

---

## 4. Passive DNS and internet measurement / open inventories

### SRC-PDNS-CIRCL — CIRCL Passive DNS v2.0
**Status: BLOCKED — ACCESS**

Official evidence: `https://www.circl.lu/services/passive-dns/` — "Access to CIRCL Passive DNS is restricted to trusted partners both in Luxembourg and abroad. If you are interested in gaining access, please contact us and provide details about your affiliation and the intended use." REST exact FQDN/IP lookup; CIDR not supported; TLP:CLEAR handling label, not an access grant. Footer: content TLP:CLEAR "may be distributed without restriction, subject to copyright controls".

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Exact FQDN/IP pivot only (enrichment), no brand-pattern query. |
| Identity scope | Hostnames/IPs/NS/CNAME records; boundary-spanning, not eTLD+1. |
| Commercial collection | `REQUIRES AGREEMENT` — partner-only. |
| Internal research | `REQUIRES AGREEMENT` — affiliation and intended use must be approved. |
| Storage | `UNRESOLVED` beyond TLP:CLEAR handling. |
| Derived intelligence | `UNRESOLVED`. |
| Customer display | `UNRESOLVED`. |
| Reports/exports | TLP:CLEAR distribution "subject to copyright controls"; no data licence. |
| Benchmark publication | `UNRESOLVED`. |
| Attribution | CIRCL / TLP:CLEAR. |
| Access method | Contact CIRCL; **no partnership exists**. |
| Coverage | Historical DNS from malware analysis and partners. |
| Freshness | Historical `time_first`/`time_last`; not a fresh-discovery feed. |
| Quota | maxset pagination (1000 default), cursor headers. |
| Financial cost | No published price. |
| Operational cost | Low per query; access gateway is the blocker. |
| Independence | HIGH — independent CERT sensor data, but inaccessible. |

### SRC-WEB-COMMONCRAWL — Common Crawl CDXJ / URL index
**Status: CONDITIONALLY QUALIFIED (internal research only; commercial/AI use unresolved)**

Official evidence: `https://commoncrawl.org/terms-of-use` (last updated 2024-03-07) — §1 "limited, non-assignable, non-transferable, non-sublicensable, non-exclusive" licence, all other rights reserved; §2 crawled content may be subject to separate terms of use of content owners and prohibits collecting/harvesting PII separately; §3 "CC strongly recommends that you obtain the advice of legal counsel before making any use, including commercial use"; §9 indemnity expressly covers "use of Crawled Content in connection with artificial intelligence, machine learning ... developing, training, or deploying AI Systems". `https://commoncrawl.org/cdxj-index` — CDXJ index free for anybody; monthly new index files, no all-crawls index; `index.commoncrawl.org` and S3 prefix.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Broad ingestion of URL index and local brand filter; WARC content not required for name discovery. |
| Identity scope | URLs/hostnames from crawled pages; reduce to eTLD+1. |
| Commercial collection | `UNRESOLVED`/`RESTRICTED` — legal advice recommended before commercial use. |
| Internal research | `PERMITTED WITH CONDITIONS` under the limited ToU licence. |
| Storage | `PERMITTED WITH CONDITIONS` for research; third-party content rights retained. |
| Derived intelligence | `UNRESOLVED` — no derived-product grant; §9 AI/ML indemnity burden. |
| Customer display | `UNRESOLVED`. |
| Reports/exports | `UNRESOLVED` — third-party content rights and indemnity apply. |
| Benchmark publication | `UNRESOLVED` — no publication grant; owner/legal sign-off needed. |
| Attribution | Not mandated for index; respect third-party copyrights. |
| Access method | Free public CDXJ API / S3 index files; no account. No data downloaded in this research. |
| Coverage | Monthly crawls; URL index only, no all-crawl combined index. |
| Freshness | Monthly cadence; unsuitable for same-day discovery. |
| Quota | No stated query quota; workload-dependent. |
| Financial cost | $0 corpus; in-region compute/egress quote-required/unknown. |
| Operational cost | High at WARC scale; moderate for URL-index-only analysis. |
| Independence | HIGH — independent crawl, no vendor relationship. |

### SRC-INVENTORY-TRANCO — Tranco research top-sites list
**Status: NOT SUITABLE (discovery); evaluation-control candidate only**

Official evidence: `https://tranco-list.eu/` — "A Research-Oriented Top Sites Ranking", daily list of 1,000,000 domains by 0:00 UTC, permanent citable list IDs, historical query. Upstream attribution: Cisco Umbrella (free), Majestic (CC BY 3.0), Farsight (default list), Chrome UX Report (CC BY-SA 4.0), Cloudflare Radar (**CC BY-NC 4.0**); Tranco unaffiliated with providers.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Popularity ranking; cannot discover unknown misspellings. Useful as benign/control population only. |
| Identity scope | Popular registered domains (with-subdomains variant available). |
| Commercial collection | `PERMITTED WITH CONDITIONS` at download level; upstream CC BY-NC 4.0 component blocks unrestricted commercial redistribution of the aggregate. |
| Internal research | `PERMITTED WITH CONDITIONS` — explicitly research-oriented. |
| Storage | `PERMITTED WITH CONDITIONS` for internal research; mixed upstream licences. |
| Derived intelligence | `UNRESOLVED` for product use due to CC BY-NC upstream. |
| Customer display | `UNRESOLVED`/`RESTRICTED` by CC BY-NC component. |
| Reports/exports | `PERMITTED WITH CONDITIONS` with attribution and licence compatibility check. |
| Benchmark publication | `PERMITTED WITH CONDITIONS` for research; commercial publication unresolved. |
| Attribution | Required for Majestic CC BY 3.0, CrUX CC BY-SA 4.0, Cloudflare CC BY-NC 4.0. |
| Access method | Public permanent URL / API; no account for standard list. No download performed. |
| Coverage | Top 1M popular sites, not new or lookalike domains. |
| Freshness | Daily, with permanent archived IDs. |
| Quota | None stated for download. |
| Financial cost | $0. |
| Operational cost | Low. |
| Independence | LOW for upstream rights (mixed commercial licences); methodologically independent ranking. |

---

## 5. Independent labelled datasets — EVALUATION only

### SRC-LABEL-PHISHTANK — PhishTank "Data" (Cisco Talos / OpenDNS)
**Status: CONDITIONALLY QUALIFIED (evaluation labels only)**

Official evidence: `https://phishtank.net/terms.php` — "the 'Data' ... are available for commercial use without charge"; "Content" remains personal/non-commercial; archived terms carry CC BY-SA 2.5; page states current Cisco terms are the Cisco End User License Agreement (not reviewed in this pass); robots/spidering restricted except acceptable API usage; data "not warrantied in any way for accuracy".

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Known-bad reported URLs only; not independent lookalike discovery. |
| Identity scope | Reported phishing URLs; hostname extraction possible, not an ownership claim. |
| Commercial collection | `PERMITTED WITH CONDITIONS` for "Data" (explicit); current Cisco EULA unverified. |
| Internal research | `PERMITTED WITH CONDITIONS`. |
| Storage | `UNRESOLVED` under current Cisco EULA. |
| Derived intelligence | `UNRESOLVED` — "Content" restrictions and no accuracy warranty. |
| Customer display | `UNRESOLVED` — 'Data' right is not a display licence for a product. |
| Reports/exports | `UNRESOLVED`; no redistribution grant beyond "commercial use" statement. |
| Benchmark publication | `UNRESOLVED` — owner/legal review of Cisco EULA required. |
| Attribution | CC BY-SA 2.5 notice on archived terms; link appreciated not required. |
| Access method | API key registration; new-account availability unresolved in prior research. |
| Coverage | Community-reported phishes; biased to already-detected URLs. |
| Freshness | Continuous reports; no SLA. |
| Quota | API rate limits; not verified here. |
| Financial cost | $0. |
| Operational cost | Low. |
| Independence | MEDIUM — third-party verdicts, not owner labels; **must be held out** from discovery arm to avoid leakage. |

### SRC-LABEL-PHRESHPHISH — PhreshPhish v1.0.1
**Status: CONDITIONALLY QUALIFIED (evaluation only)**

Official evidence: `https://huggingface.co/datasets/phreshphish/phreshphish` — CC BY 4.0; "should only be used for anti-phishing research"; 666,315 URL/HTML pairs (498,255 train / 168,060 test); `target` field with 335 impersonated brands; dates 2024–2025; v1.0.1 dated 2026-02-07; 975 benchmark subsets with base rates 5e-4…5e-2.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Labelled benchmark, not a live discovery feed. |
| Identity scope | URLs and brand targets (`target`), not registrable-domain ownership. |
| Commercial collection | `PERMITTED WITH CONDITIONS` — CC BY 4.0 but research-only clause. |
| Internal research | `PERMITTED WITH CONDITIONS` — anti-phishing research fits evaluation scope. |
| Storage | `PERMITTED WITH CONDITIONS` (CC BY 4.0, research-only). |
| Derived intelligence | `UNRESOLVED` — no product/derived-intelligence right beyond research. |
| Customer display | `UNRESOLVED`/`RESTRICTED` — research-only clause. |
| Reports/exports | `PERMITTED WITH CONDITIONS` for research results, with attribution. |
| Benchmark publication | `PERMITTED WITH CONDITIONS` for research publication; owner decision needed to confirm commercial-product benchmarking qualifies. |
| Attribution | CC BY 4.0 + paper citation. |
| Access method | Public HF dataset (no download performed). |
| Coverage | 666k pairs; static v1.0.1 snapshot. |
| Freshness | Static; latest samples through Dec 2025. |
| Quota | None. |
| Financial cost | $0. |
| Operational cost | Low for metadata-only use; ~36.6 GB full corpus. |
| Independence | MEDIUM–HIGH as third-party labels, but `target` labels are publisher-derived; **must be held out** — do not use URLs as discovery inputs. |

### SRC-LABEL-OPENPHISH — OpenPhish community feed
**Status: BLOCKED — LICENSING**

Official evidence: `https://openphish.com/terms.html` — "The Services are provided solely for your personal use"; academic/independent/personal research allowed "provided that such research does not support your organization's business operations"; no commercial purposes including "security operations, threat intelligence, detection, enrichment, product development, automation, customer protection, or other business functions" without prior written consent; no derivative works or third-party disclosure.

| Dimension | Assessment |
|---|---|
| Discovery mechanism | Known-bad phishing URLs; not independent lookalike discovery. |
| Identity scope | Phishing URLs/hostnames; no ownership claim. |
| Commercial collection | `PROHIBITED` without written consent. |
| Internal research | `PERMITTED WITH CONDITIONS` only if not supporting business operations — PROTEUS product evaluation is excluded. |
| Storage | `RESTRICTED` — proprietary information, no third-party making available. |
| Derived intelligence | `PROHIBITED` — no derivative works. |
| Customer display | `PROHIBITED`. |
| Reports/exports | `PROHIBITED` without written consent. |
| Benchmark publication | `UNRESOLVED`/`RESTRICTED`. |
| Attribution | Proprietary; no licence grant. |
| Access method | Public/community feed; not accessed. |
| Coverage | Community phishing URLs. |
| Freshness | Continuous; academic access 60 days per prior research. |
| Quota | Not stated. |
| Financial cost | $0 community; Intelligence Pack quote-required. |
| Operational cost | Low. |
| Independence | MEDIUM; licence blocks product-related evaluation. |

---

## 6. Preserved prior decisions (not re-opened by this document)

| Source / capability | Status preserved | Basis |
|---|---|---|
| DNSniffer CT/subdomain queries | `CONDITIONALLY QUALIFIED` — research candidate only. Unresolved commercial display, retention, derived-data, redistribution and benchmark-publication rights; OD-01 PENDING. No further live request authorized. | `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §2–4`, `DIE_05C_RESUMPTION_HANDOFF.md §3` |
| WhoisJSON Basic | `NOT SUITABLE` for discovery (enrichment only). $0/1,000 req-month/20 req-min; commercial SaaS/internal/dashboard use permitted with conditions; OEM/resale/raw export needs written agreement (OD-02/03). | Same matrix §2–4 |
| IPinfo Lite | `NOT SUITABLE` for discovery (enrichment only). CC BY-SA 4.0 with attribution, no city/VPN/proxy fields; resale/OEM needs written consent (OD-04/05). | Same matrix §2–4 |
| WhoisFreaks API | `BLOCKED — OWNER AUTHORIZATION` — deferred, 0 credits, no account/key/agreement (OD-06). | Same matrix §2–4 |
| Google Web Risk | `NOT SUITABLE` — EXCLUDED from evaluation; no entitlement asserted. | Same matrix §2 |
| VirusTotal / URLhaus / ThreatFox / AbuseIPDB / OTX / SSLMate community | `BLOCKED — OWNER AUTHORIZATION` — restricted/research-only; not commercially activated; existing integrations unchanged (OD-07). | Same matrix §2–4 |

Open-source tools (e.g. CT client libraries) are **not** treated as data-rights grants anywhere in this qualification.

---

## 7. Recommendation — NO SELECTION for G3-C

**Recommendation: NO SELECTION** of any independent discovery source for G3-C or production at this time. Basis:

1. **Licensing gate fails for every candidate.** No source has all 17 dimensions resolved for the target use. The sources with the clearest commercial wording are narrow: WhoisDS free domain-only NRD explicitly permits commercial reuse but its own ToS says "NO REDISTRIBUTION", leaving storage/derived/customer-display/benchmark-publication unresolved; SSLMate's explicit permission is exact-domain *evaluation* only and cannot discover unknown names, while its broad Firehose requires a paid agreement; direct public CT logs impose no retrieval conditions but grant no product/derived/publication rights.
2. **Access/authorization gates fail independently.** CZDS has no account or per-TLD agreement; CIRCL pDNS is partner-only; DomainTools/OpenPhish/crt.sh are contractually barred from product use; WhoisFreaks remains deferred. "Available" here means documented, not activated.
3. **Independence/leakage gate is unmet.** There is no owner-supplied independent label set, no frozen denominators and no equal-budget labelled comparison (`DIE_05C_RESUMPTION_HANDOFF.md §§5–7`). PhishTank/PhreshPhish/OpenPhish are known-bad or publisher-labelled corpora; using them as discovery inputs would leak ground truth into the discovery arm.
4. **Cost/operability gate is unmet** for the two genuinely broad independent mechanisms: direct CT monitoring is operationally heavy with unresolved storage rights; CZDS has per-TLD approval latency and unresolved derived rights.

**Permissible next step (requires a single consolidated owner decision, not granted here):** at most a bounded *internal experiment* using one frozen WhoisDS free domain-only NRD snapshot and/or one frozen direct-CT tiled-log snapshot, with raw data outside Git, no customer display, no derived product, no benchmark publication, and held-out labels authored separately. Any move to QUALIFIED FOR PROPOSED COMMERCIAL USE requires written vendor clarification of redistribution/derived/publication rights (WhoisDS) or a signed commercial agreement (SSLMate Firehose, CZDS per-TLD agreements). Absent that, NO SELECTION stands and `DIE_05C_PROVIDER_SELECTION_HANDOFF.md §4` default outcome is unchanged.

## 8. Owner decisions required (all PENDING)

| ID | Decision |
|---|---|
| OD-D1 | Confirm whether "NO REDISTRIBUTION" in WhoisDS ToS reaches internal storage, derived intelligence, customer display and benchmark publication of the free domain-only list (conflicts with product-page commercial-reuse statement). |
| OD-D2 | Authorize (or decline) creation of a CZDS account and acceptance of per-TLD zone-file agreements, including any TLD with non-commercial-only or written-consent redistribution clauses. |
| OD-D3 | Approve retention/deletion and storage boundary for any direct CT log or CZDS snapshot; confirm benchmark-publication rights absent an explicit licence. |
| OD-D4 | Confirm that evaluation-only corpora (PhishTank, PhreshPhish) are held out from every discovery arm and that no `target`/URL label seeds brand patterns. |
| OD-D5 | Resolve DNSniffer OD-01 before any commercial display, storage, derived use or publication; keep current research candidate status unchanged. |
| OD-D6 | Keep WhoisFreaks (sample and API) deferred; do not download the free sample or accept ToS. |
| OD-D7 | Approve any paid broad feed (WhoisDS paid, SSLMate Firehose) only against a written commercial-use/derived-data/publication agreement and cost ceiling. |

## 9. Official URL register (all accessed 2026-11-29)

- CT protocol/log list: <https://www.rfc-editor.org/rfc/rfc6962.txt>, <https://www.gstatic.com/ct/log_list/v3/log_list.json>, <https://www.chromium.org/Home/chromium-security/certificate-transparency/>
- CT indexers: <https://crt.sh/>, <https://www.sectigo.com/terms-of-use>, <https://sslmate.com/help/reference/ct_search_api_v1>, <https://sslmate.com/ct_search_api>, <https://sslmate.com/pricing/ct_search_api>
- Zone files: <https://czds.icann.org/>, <https://czds.icann.org/terms-and-conditions>, <https://www.icann.org/resources/pages/zfa-2013-06-28-en>, <https://itp.cdn.icann.org/en/files/registry-agreements/base-registry-agreement-21-01-2024-en.html>, <https://www.icann.org/en/system/files/files/sac-097-en.pdf>
- NRD/NOD/NOH: <https://www.whoisds.com/newly-registered-domains>, <https://www.whoisds.com/terms-of-use>, <https://whoisfreaks.com/products/newly-registered-domains>, <https://whoisfreaks.com/terms>, <https://docs.domaintools.com/api/threat-feeds/newly-observed-domains>, <https://www.domaintools.com/policies/terms-of-service>
- Passive DNS / web index / inventory: <https://www.circl.lu/services/passive-dns/>, <https://commoncrawl.org/terms-of-use>, <https://commoncrawl.org/cdxj-index>, <https://tranco-list.eu/>
- Labelled datasets: <https://phishtank.net/terms.php>, <https://openphish.com/terms.html>, <https://huggingface.co/datasets/phreshphish/phreshphish>
