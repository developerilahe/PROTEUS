# DIE-05BR — Real-Provider Evaluation (bounded experiments completed; corrected reporting)

**Status:** this document is documentation only; it makes no live request itself. It now records bounded real-provider experiments reported by the responsible agents. Baseline repository SHA at artifact generation: `65ff68efbef339b845bab42714710fcd6005ab4a`; current HEAD: `82f914d895e608715ec56871d137ba0d74357176` (the experimental code and artifacts were committed in that commit). Official-source access date: **2026-11-29**.

**Correction notice (2026-11-29):** the pre-execution `PENDING` ledger in §§1–4 and the "Final" bullets below are retained as historical text, but the reported numbers are superseded by the corrected statements in §5 and by `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json`. In particular, the artifact field name `independently_validated_relevance` is a **misnomer**: no independent adjudication or labels exist; the counts are matcher (M1–M4) relevance counts. Licence facts copied from official documentation remain licence facts only, not observations, coverage or effectiveness evidence.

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

## 2. Historical pre-execution ledger (superseded by §5 — all cells were PENDING at authoring time)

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
- Any result reported by another agent must be appended with that agent's identity, exact command, SHA, timestamp and raw-artifact location. **This condition is now satisfied by the committed artifacts listed in §5; the results below are bounded experiments, not gate passes.**


## 5. Corrected final real-provider results (2026-11-29; artifact-backed)

**DNSniffer — brand-conditioned discovery (not independent validation).** 24 frozen public research brands with `UNKNOWN` ownership; 113 **matcher-relevant candidates** (M1–M4, fingerprint `327de406…`), not "independently validated relevance" — no independent labels or adjudication exist. 1,250 source records; 1,248 unique valid canonical-hostname entities; 1,248 observed-and-not-generated; 0 overlap with the generated population; no maliciousness claim. Source accounting: 28 planned queries (24 `/subdomains/search` + 4 `/domains`); 26 response envelopes (`domains` 2, `subdomains_search` 24); `requests_cached=28` is the analyze-only reconstruction from cached envelopes, not 28 extra live calls; 4 documented diagnostics; 1 AUTH failure; 26 executed + 4 diagnostics = 30/30 ceiling; 0 snapshots used; raw bodies outside Git. **1250 records → 1251 emitted observations** is one `WEB_OBSERVATION` unit: `duplicates_dropped=0`, `records_rejected=0`, `names_rejected=0`; the artifact does not establish whether that unit is the AUTH/diagnostic envelope or a re-emission of one provider record, so the cause is **UNRESOLVED** — it is not a 1,251st source record. The 1,248 observed entities are **canonical hostnames**; ICANN registrable domains (eTLD+1) and private-suffix hosted-tenant identities (e.g. `tenant.example.github.io`) are distinct identity layers, and a hosted-subdomain token match is explicitly `hosted_subdomain_ambiguous`, never an exact registrable-domain/ownership match. The D1 pool of 250 is a **bounded retention/candidate cap** (`retention_cap=250`, `verification_slots=8`), not loss of the 1,250 source records, which remain outside Git. D0 (6,990 generated, `existing_lexical`), D1 (250 observed, `evidence_aware_relevance`) and D2 (7,240 combined, `combined_allocation`, 4/8 selected slots observed-and-not-generated) used **different schedulers**; the comparison is strategy-level, not a clean source-only ablation. Commercial display/export/derived use and temporary storage/transformation permissions remain **UNRESOLVED** (OD-01); raw data is outside Git with restricted access and no reuse/redistribution without permission; deletion status is unverified (no agent deletion report available).

**WhoisJSON — enrichment.** 12 frozen domains; 37/60 authorized requests, 37 transport calls, 1 cache hit, 0 dedup hits, 0 failures, no force-refresh; WHOIS completeness 90.48% vs native RDAP 71.43% with 16 incremental fields and 4 conflicts (3 one-day date offsets, 1 nameserver set difference); NSLOOKUP A/AAAA/MX/NS/TXT/SOA/DMARC present but TTL absent for 0 domains and NXDOMAIN not distinguished; SSL agreed with native TLS on issuer/subject/serial/validity/fingerprint 12/12, SAN 11/12, no chain. Role: WHOIS fallback, NSLOOKUP on-demand, SSL redundant corroboration. No production promotion from this 12-domain sample.

**IPinfo Lite — infrastructure labels.** 12 public IPs from 8 research domains; 12/30 requests used for reported data plus 18 requests in a documented aborted attempt (`data_claimed=false`, `raw_retained=false`) = 30/30; 0 errors, 0 reused raw responses; ASN/as_name/as_domain/country/continent coverage 12/12; 12 ASNs vs 0 from existing IP RDAP; 10/12 ASN-organization vs RDAP network-name conflicts; no city/VPN/proxy data; no observation timestamp. Projection defects reported: `asn=None` forced in `core/enrichment/infrastructure.py`, RDAP registration names presented as ASN organizations, missing attribution (CC BY-SA 4.0).

**Hash verification.** The DNSniffer implementation composite `7d5fe787…` matches HEAD `82f914d8…` when per-file hashes are computed with the script's CRLF→LF normalization (all 12 per-file values match). WhoisJSON composite `7d0b68b9…` and all four per-file hashes match HEAD. IPinfo composite `eaf5a716…` and its adapter/client/replay/script config hashes match HEAD. The manifests still record `git_head_sha`/`repo_head_sha` = baseline `65ff68ef…`, which does **not** match current HEAD. The IPinfo manifest's `die05br_ipinfo_results.json` hash `391a164a…` does **not** match the committed results file (`aa6f1d6c…`; reanalysis changed it). These are attribution facts, not evidence of a new gate pass.

WhoisFreaks: 0 credits, deferred. Google Web Risk: excluded. Total financial expenditure: $0. No independent threat labels, no precision/recall, no production activation; G3-B/G3-C/G4 remain unpassed as product claims.

