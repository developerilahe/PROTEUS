# CP9.2D — Discovery Source Feasibility

**Date:** 2026-11-27
**Method:** public publisher documentation only. No datasets downloaded, no accounts created, no credentials used, no source enabled. Where the publisher does not state terms, the decision is **UNKNOWN** rather than approval.

## 1. Certificate Transparency

### crt.sh — existing integration
- Publisher: Sectigo Limited; <https://crt.sh/>. The repository has a bounded, allowlisted `secure_fetch` adapter (`core/discovery/certificate_transparency.py`) using `https://crt.sh/?q=%brand%&output=json`.
- Capability: wildcard/keyword search of logged certificate names; can reveal brand-containing domains that permutations miss. Only names with a logged certificate are visible; no completeness guarantee.
- Terms: **no formal terms/license page published** → **UNKNOWN**. Rate limit stated by the maintainer on the official Google Group: *"Requests to the crt.sh web service are now being throttled at 60 requests per IP address per minute"* with `burst=5`.
- Decision: evaluation **CONDITIONAL** (throttle-compliant, minimal use); production **UNKNOWN** pending owner review of the missing license. CT observation is evidence of a certificate, not of phishing.

### SSLMate Certificate Search API (Cert Spotter)
- Publisher: Opsmate, Inc.; <https://sslmate.com/ct_search_api/>, policy <https://sslmate.com/policies/tos>.
- Terms exact: *"You can make a limited number of 'List Issuances for a Domain' queries per hour without an account, for personal or evaluation purposes."* Free tier: 100 single-hostname and 10 full-domain queries/hour, 75/minute, 5/second.
- Decision: evaluation **APPROVED**; production **CONDITIONAL** (paid plan for volume). Strongest explicit-evaluation licensing among CT sources; no arbitrary cross-log keyword search on the free tier.

### Facebook/Meta CT API
- Graph `certificates` endpoint discontinued (`GraphMethodException` code 100). Meta Platform Terms bar selling/licensing data. Decision: evaluation **UNKNOWN**, production **RESTRICTED**. Not recommended.

## 2. Passive DNS

| Source | Terms evidence | Decision |
|---|---|---|
| Farsight DNSDB (DomainTools) | <https://docs.domaintools.com/api/dnsdb/userguide>: access licensed in several ways; academic access discretionary, not blanket free. DomainTools ToS: *"You may not use or access the Services ... to integrate with or improve your own, or any third party's, product or service"* and enterprise terms prohibit ML/AI use. | Evaluation CONDITIONAL (sales/trial), production RESTRICTED without Service Order |
| CIRCL Passive DNS | <https://www.circl.lu/services/passive-dns>: *"Access to CIRCL Passive DNS is restricted to trusted partners"*. TLP:CLEAR is a handling classification, not an access grant. Rate limits unpublished. | Evaluation RESTRICTED, production RESTRICTED |
| SecurityTrails / Recorded Future | <https://www.recordedfuture.com/legal/terms-of-use/7-0> §9.13: free tiers *"strictly limited to Customer's internal, non-commercial security purposes"*; prohibits redistribution and ML/AI training. Monthly quotas; 429 on exhaustion. | Evaluation CONDITIONAL, production CONDITIONAL with commercial plan |
| Recorded Future PassiveTotal | Support documentation requires *"commercial access to RiskIQ PassiveTotal"* with username and API key; standalone terms UNKNOWN. | Evaluation RESTRICTED, production UNKNOWN |

Passive DNS can discover names observed in DNS via inverse pivots, not arbitrary keyword search. It does not establish maliciousness.

## 3. Registration intelligence

| Source | Terms evidence | Decision |
|---|---|---|
| ICANN CZDS | <https://czds.icann.org/>: *"Approved users can access zone data for at least three months, and download the zone data once per 24-hour period."* Account + per-TLD agreement required; *"This contractual obligation does not apply to any ccTLD"*. No historical data; redistribution terms per registry. | Evaluation CONDITIONAL, production CONDITIONAL after per-TLD review |
| RDAP | Open standard; provider ToS must be published in the RDAP notices object. RDAP.org: 10 requests/10 seconds, 429 on excess. Object lookup, not bulk discovery. | Evaluation APPROVED for enrichment, production CONDITIONAL per provider |
| WhoisXMLAPI | <https://main.whoisxmlapi.com/terms-of-service>: commercial product use *"must execute a Master Service Agreement"*; no AI training without written authorization; 50 req/s, 20 concurrent. | Evaluation CONDITIONAL, production RESTRICTED without MSA |
| DomainTools | <https://www.domaintools.com/policies/terms-of-service>: use limited to *"your own domain acquisition or brand protection"*; *"You may not use ... to integrate with or improve your own ... product"*; no ML/AI use. | Evaluation RESTRICTED, production RESTRICTED absent Enterprise agreement |

CZDS is the strongest bulk gTLD brand-lookalike discovery option, but requires agreements, one download per 24h per TLD, and excludes ccTLDs.

## 4. Threat-intelligence feeds for discovery

| Source | Terms evidence | Decision |
|---|---|---|
| PhishTank | Archived terms: Data *"available for commercial use without charge"*, CC BY-SA 2.5, but current Cisco EULA not reviewed; API key and rate limits, descriptive User-Agent required. | Evaluation CONDITIONAL, production CONDITIONAL |
| openphish.com | Terms: personal/academic research only; commercial detection/enrichment/product use prohibited without written consent; academic access 60 days. | Evaluation CONDITIONAL, production RESTRICTED |
| openphish.eu | <https://www.openphish.eu/terms>: *"The API is provided free of charge for both personal and commercial use. Rate limits apply ..."* Numeric limits unpublished; relationship to openphish.com **UNKNOWN**. | Evaluation APPROVED, production CONDITIONAL |
| URLhaus | <https://urlhaus.abuse.ch/api>: fair-use community API, *"commercial or for-profit needs may require a paid subscription"*; abuse.ch Terms prohibit AI training without consent; phishing submissions explicitly excluded. | Evaluation CONDITIONAL, production RESTRICTED |
| APWG eCrime eXchange | Membership + Data Sharing Agreement + invoice; annual dues $1,500–$15,000; brand/confidence tags valuable but terms not public. | Evaluation RESTRICTED, production CONDITIONAL for members after DSA review |

Feeds supply known suspicious domains (discovery) and reputation evidence; neither is independently equivalent to confirmed maliciousness.

## 5. Candidate-source comparison for PROTEUS

| Source | Brand-lookalike discovery | Bulk | Freshness | Licensing clarity | MVP fit |
|---|---|---|---|---|---|
| Permutations | Strong for category A only | Yes, bounded | Immediate | Own code | Already implemented |
| crt.sh CT | Medium; logged certs only | Keyword query | Near real time | UNKNOWN | Conditional, throttled |
| SSLMate CT | Medium; owned domains/subdomains | Free tier limited | Near real time | Explicit eval use | Best CT candidate after approval |
| ICANN CZDS | Strong for new gTLD registrations | Full zone | Daily | Conditional agreements | Good future bulk source |
| Passive DNS | Medium; observed names only | Query-based | Historical | Mostly commercial/restricted | Deferred |
| Abuse feeds | Strong for already-reported phish | Feed/API | Live | Conditional/restricted | Future, licensed |
| Content inspection | Strong for categories B/D | Requires URLs | Live | Authorized navigation only | Deferred |

## 6. Limitations and recommendation

No source was enabled and no external data was downloaded. Reliability claims are publisher statements, not independent audits. CT proves certificate issuance; passive DNS proves observation; registration proves registration; abuse reports prove reporting. None proves phishing by itself.

Recommended order for owner review: (1) SSLMate CT Search evaluation account; (2) bounded crt.sh use with documented throttle; (3) ICANN CZDS agreements for selected gTLDs; (4) one licensed abuse feed with explicit product rights. Keep the existing verification-first evidence path unchanged for every source.
