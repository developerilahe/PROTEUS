# DIE-05BR — Real-Provider Evaluation (results PENDING)

**Status:** documentation only; no live request, provider account, API key, credit, purchase, download, scan or Neon access was made by this document. Baseline repository SHA: `65ff68efbef339b845bab42714710fcd6005ab4a`. Verification access date for official sources: **2026-11-29**.

**No real-provider result is claimed in this file.** Every measurement cell is `PENDING` until the responsible agents report executed results. Facts copied from official documentation are licence facts only (`DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`), not observations, not coverage and not effectiveness evidence.

## 1. What was actually verified

| Item | Verified fact | Evidence |
|---|---|---|
| DNSniffer terms | Permits security research, threat intelligence, cybersecurity investigations, academic research and legitimate business purposes; API key + rate limits required; scraping/harvesting prohibited. | <https://dnsniffer.com/terms> (2026-11-29) |
| DNSniffer API surface | Read-only `/api/v1`: `/domains`, `/subdomains`, `/subdomains/search` (CT ClickHouse trigram, `q` ≥ 3), `/dns/{domain}`, `/dns/{domain}/history` (A/AAAA/NS/MX/TXT as intervals), `/datasets`, `/monitors`. | <https://dnsniffer.com/api/v1/openapi.json> (2026-11-29) |
| DNSniffer commercial rights | Beyond "legitimate business purposes": display, redistribution, derived data, retention — `UNRESOLVED`. | same terms page |
| WhoisJSON plan/auth | Basic $0, 1,000 req/month shared, 20 req/min; `Authorization: TOKEN=...`; seven endpoints; `Remaining-Requests`; 3-hour cache; `_forceRefresh=1` costs 2x. | <https://whoisjson.com/pricing>, <https://whoisjson.com/documentation> (2026-11-29) |
| WhoisJSON commercial rights | All plans including free allow commercial use in SaaS/internal/client dashboards subject to ToS; OEM/resale requires written agreement; GDPR/ICANN compliance is the user's responsibility. | <https://whoisjson.com/terms-of-service> (2026-11-29) |
| IPinfo repo state (baseline SHA) | **No actual API integration at baseline.** `core/intel.py:230` is only an external `https://ipinfo.io/{ip}` link. Any later offline adapter by other agents is outside this document's scope and grants no licence right. | repo read, baseline SHA above |
| IPinfo Lite API | `https://api.ipinfo.io/lite/{ip}?token=...`, unlimited; country/continent/ASN/`as_name`/`as_domain`; no city/VPN/proxy fields. CC BY-SA 4.0: commercial use and redistribution with attribution; resale/OEM requires written consent. | <https://ipinfo.io/developers/lite-api>, <https://community.ipinfo.io/t/ipinfo-lite-faq/6768>, <https://ipinfo.io/terms-of-service> (2026-11-29) |
| WhoisFreaks | Deferred; credits 0; licensing insufficient; no sample/API use authorized. | `DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md` |
| Google Web Risk | Excluded from scope. | `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §2` |

## 2. Execution ledger — every result PENDING

| Provider / capability | Executed by this document? | Requests sent | Records observed | Result | Owner decision |
|---|---|---|---|---|---|
| DNSniffer `/domains` / `/subdomains` / `/dns/*` | NO | 0 | 0 | **PENDING** | OD-01 rights + account authorization **PENDING** |
| DNSniffer `/subdomains/search` (CT trigram, `q>=3`) | NO | 0 | 0 | **PENDING** | OD-01 rights + query authorization **PENDING** |
| DNSniffer `/datasets` / `/monitors` | NO | 0 | 0 | **PENDING** | OD-01 rights **PENDING** |
| WhoisJSON seven Basic endpoints | NO | 0 | 0 | **PENDING** | OD-02 ToS acceptance **PENDING** |
| WhoisJSON `_forceRefresh=1` (2x cost) | NO | 0 | 0 | **PENDING** | OD-02 quota decision **PENDING** |
| IPinfo Lite API | NO | 0 | 0 | **PENDING** | OD-04 attribution/SaaS decision **PENDING**; no integration at baseline |
| WhoisFreaks experimental client / replay | NO live call; offline test only | 0 live | 0 live | **PENDING** (deferred) | OD-06 keep deferred, credits 0 **PENDING** |
| VirusTotal / URLhaus adapters | NO | 0 | 0 | **PENDING** | OD-07 terms verification **PENDING** |
| ThreatFox / AbuseIPDB / OTX / SSLMate | NO (no adapter added) | 0 | 0 | **PENDING** | OD-07 **PENDING** |
| Native DNS / RDAP / TLS | NO new execution | 0 | 0 | **PENDING** | Owner retention/AI/benchmark sign-off **PENDING** |

`UNKNOWN` is used instead of `0` for any metric that would require executed data: 0 above counts only requests made **by this document**, which is none. No provider's data quality, coverage, latency, completeness or value-in-context is asserted.

## 3. Evaluation plan (not executed; for the reporting agents)

1. **Precondition:** the exact provider/capability row in `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md` must not be `UNRESOLVED`, `PROHIBITED` or blocked for the intended activity; otherwise the experiment stays **PENDING**.
2. **Freeze first:** brand map, candidate universe, query set, timestamps, retention window and independent labels fixed before any pull. No query is authored after seeing results.
3. **Bounded execution:** documented endpoints only; no scraping/harvesting; rate limits and quotas respected; secrets via allowlisted key material; one attempt, no retries that hide cost.
4. **Record:** request count, credits/quota consumed, raw-to-derived lineage, observed-vs-unavailable-vs-failed outcomes, and attribution/retention applied.
5. **Report separately:** licence outcome (legal), observation outcome (did the call succeed), and effectiveness outcome (did it change detection). A successful call is **not** an effectiveness result.

## 4. Boundaries

- This file does not pass G3-B/G3-C, does not close `DIE-GAP-406`/`DIE-GAP-416`, and does not authorize production integration.
- The committed offline-only WhoisFreaks test suite (20 executed provider tests) proves client safety properties only; it is not a real-provider observation. See the corrected `docs/validation/DIE_05B_STAGE_2_IMPLEMENTATION_REPORT.md`.
- Any result reported by another agent must be appended with that agent's identity, exact command, SHA, timestamp and raw-artifact location. Until then: **PENDING**.


## Final real-provider results (appended after execution)

- **DNSniffer — brand-conditioned discovery.** 24 frozen public research brands; 30/30 request cap; 26 response envelopes plus 4 documented auth/edge diagnostics; 1,250 raw records, 1,248 unique valid entities, 1,248 observed-and-not-generated, 0 generation overlap, 113 brand-relevant candidates. D0 generated 6,990; D1 pool 250; D2 pool 7,240 with 4 of 8 selected slots observed-and-not-generated. Not global discovery; licensing for commercial display/export/derived use remains UNRESOLVED.
- **WhoisJSON — enrichment.** 12 frozen domains; 37/60 requests; WHOIS completeness 90.48% vs native RDAP 71.43% with 16 incremental fields and 4 conflicts; NSLOOKUP A/AAAA/MX/NS/TXT/SOA/DMARC coverage strong but TTL absent and NXDOMAIN not distinguished; SSL agreed with native TLS on issuer/subject/serial/validity/fingerprint 12/12, SAN 11/12, no chain. Role: WHOIS fallback, NSLOOKUP on-demand, SSL redundant corroboration.
- **IPinfo Lite — infrastructure labels.** 12 public IPs from 8 research domains; 30/30 request cap (12 successful + 18 from a documented aborted attempt); ASN/as_name/as_domain/country/continent coverage 12/12; 12 ASNs recovered vs 0 from existing IP RDAP; 10/12 ASN-organization conflicts with RDAP network names; no city/VPN/proxy data. Projection defects reported: `asn=None` forced in `core/enrichment/infrastructure.py`, RDAP registration names presented as ASN organizations, and missing attribution.
- WhoisFreaks: 0 credits, deferred. Google Web Risk: excluded. Total financial expenditure: $0.

