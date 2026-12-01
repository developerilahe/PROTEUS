# CP9.2F — Discovery Provider Selection

**Evidence date:** 2026-11-27
**Method:** public publisher documentation only. No account, agreement, purchase, restricted download or unauthorized live request. CP9.2E's single approved SSLMate evaluation query remains the only live provider evidence.

## 1. Capability matrix

Categories: **A** unknown-domain discovery, **B** candidate enrichment, **C** brand monitoring, **D** reputation, **E** infrastructure.

| Source / exact method | Categories | Can discover unknown domains? | Required input | Access | License / commercial rights | Published price | Status |
|---|---|---|---|---|---|---|---|
| SSLMate CT Search `GET /v1/issuances?domain=...` | B, C | **NO** — exact registered domain/subdomain only; no brand-string parameter | Registered domain | unauthenticated evaluation queries; account for continued use | evaluation explicitly permitted; production ToS applies | USD 0 / 50 / 500 per month | APPROVED FOR CURRENT EVALUATION |
| SSLMate Firehose `/v1/issuances/firehose` | A, C | **DOCUMENTED, NOT TESTED** — consume all CT issuances, filter brand strings locally | none after subscription | paid key | account terms; details not evaluated | USD 1,000/month | CONDITIONAL — owner action |
| SSLMate Cert Spotter monitoring | B, C | NO — watchlist of known domains | known domains | subscription | standard terms | from USD 15/month | CONDITIONAL |
| crt.sh `%BRAND%` wildcard search | A, C, E | **DOCUMENTED THIRD-PARTY BEHAVIOUR, NOT TESTED** — brand token substring over CT | brand token | public, no key | **no published license/terms** | USD 0, no SLA | CONDITIONAL — PoC only |
| ICANN CZDS zone files | A, E | **TECHNICALLY PLAUSIBLE** — full registered-name enumeration per gTLD, local brand match | account + per-TLD agreement | free, approval required | lawful use under per-TLD agreement; redistribution terms per registry | no fee; storage/processing cost unknown | CONDITIONAL — owner action |
| SecurityTrails DSL `POST /v1/search/list` keyword | A, C, E | **DOCUMENTED** — hostname substring over 630M domains | API key | paid; free 1,000 req/month | pricing page shows commercial-use row; redistribution UNKNOWN | USD 500/month (20k), USD 1,500/month (65k) | CONDITIONAL |
| Farsight DNSDB Flex `/dnsdb/v2/flex` | A, E | **DOCUMENTED** — regex/glob over passive DNS | API key | trial/subscription | ToS bars product integration and ML/AI use absent agreement | UNKNOWN — sales quote | RESTRICTED |
| WhoisXMLAPI Brand Alert `/api/v2` with `withTypos` | A, C, E | **DOCUMENTED** — 7,596+ TLDs, typo variants, daily registrations | API key | 500 free requests | internal use only; **MSA required** for commercial product; AI/ML prohibited without consent | DRS from USD 129/month; 10 credits/request, 300 with typos | RESTRICTED pending MSA |
| WhoisXMLAPI NRD feed | A, E | DOCUMENTED — ~450k new domains/day filtered locally | quote/license | quote | same MSA/AI restrictions | quote only | RESTRICTED |
| CIRCL Passive DNS | E | NO — exact FQDN/IP, partner-only | exact value | trusted partners | no wildcard discovery documented | no published price | RESTRICTED |
| Zenodo 8041387 / PhreshPhish / Zenodo 8364668 / 14332167 / 21379702 | D | NO — offline evaluation only | static files | open | CC BY 4.0 with attribution; upstream terms not re-verified | USD 0 | APPROVED for evaluation |

Full field-level records, URLs and tested flags are in `tests/cp92f/capability.py`.

## 2. Verified facts vs assumptions

- **Verified in official docs:** SSLMate exact-domain search and its rate limits; CZDS one-download-per-24h and gTLD-only scope; DNSDB Flex syntax; WhoisXMLAPI Brand Alert parameters and MSA/AI clauses; SecurityTrails DSL and quota errors; published prices for SSLMate tiers, Firehose and SecurityTrails.
- **Third-party / unverified:** crt.sh `%brand%` wildcard behavior and truncation under load; exact numeric limits for crt.sh, CIRCL and several feeds.
- **Untested:** every discovery-capable source except the SSLMate exact-domain query. Documentation is not integration evidence.
- **Unknown:** redistribution rights for CZDS-derived zone data beyond per-TLD agreements, SecurityTrails redistribution terms, DNSDB pricing, CIRCL limits.

## 3. Concrete recommendation

**MVP recommendation: Option 2 — keep permutation generation and add SSLMate CT Search strictly as candidate enrichment for known domains, behind the ownership-safety layer.** Reasons: it is the only source with explicit current evaluation permission, no account or purchase, bounded cost, and it improves evidence quality without claiming unknown-domain discovery. It does not solve the coverage gap.

**Discovery PoC candidate: crt.sh `%BRAND%`** — the only no-account path that can technically return brand-containing names from a bare token. Classification: CONDITIONAL, **proof of concept only**; no live query in CP9.2F because licence and rate-limit terms are UNKNOWN.

**Future paid candidates after owner action:** SSLMate Firehose (USD 1,000/month, fully documented continuous CT stream) and SecurityTrails DSL keyword (USD 500/month, commercial-use pricing). Both require account, terms review and retention policy.

**Rejected as primary discovery:** WhoisXMLAPI Brand Alert (MSA + AI/ML prohibition), Farsight DNSDB (no public price, integration restrictions), CIRCL passive DNS (partner-only), ICANN CZDS as an immediate MVP path (per-TLD approval latency and per-registry terms). Research datasets are ground truth only.

## 4. Owner actions required

1. Approve any provider account, trial or purchase before it is created.
2. Verify commercial-use and redistribution rights for crt.sh (currently UNKNOWN) before any live discovery PoC.
3. Approve per-TLD CZDS agreements and a retention policy if zone-file ingestion is pursued.
4. Supply or approve an authoritative owned/authorized domain inventory; lexical similarity and certificate SANs are not ownership evidence.
5. Approve an independent evaluation dataset with unseen brands before claiming incremental discovery value.

## 5. Remaining limitations

No unknown-domain discovery source has been integrated or measured in PROTEUS. Zone-file results in CP9.2F are synthetic. Real coverage, freshness and provider reliability remain unmeasured for all discovery-capable options. This checkpoint does not authorize production integration.
