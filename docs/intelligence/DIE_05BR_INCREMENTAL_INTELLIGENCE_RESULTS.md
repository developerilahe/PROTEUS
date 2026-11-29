# DIE-05BR — Incremental Intelligence Results (PENDING)

**Status:** documentation only. No live provider call, dataset acquisition, label creation, benchmark execution or measurement was performed by this document. Baseline SHA: `65ff68efbef339b845bab42714710fcd6005ab4a`. Access date for official licence sources: **2026-11-29**.

**All incremental-intelligence results are PENDING / UNKNOWN.** No number below is a measurement. `UNKNOWN` is deliberate and must never be reported as `0`.

## 1. Question this document is meant to answer

Does a real provider surface domains that the current generation-only pipeline would not have produced, and what is the measured value of those domains? This is the G3-C question. It requires a licensed source (G3-B), independent labels and a frozen candidate universe. **None of the three exists yet**, so no answer is recorded.

## 2. Measurement contract (agreed shape, not yet populated)

| Field | Definition that will be used | Current value |
|---|---|---|
| Frozen prior set `P` | Candidate domains produced by generation at a pinned SHA, pinned brand map and pinned budget (2,000 generated / 8 verified / 250 retained). | **PENDING** |
| Provider set `S` | Domains observed from one explicitly licensed, bounded provider pull. | **PENDING** |
| Unique contribution `U = S − P` | Domains in `S` absent from `P`, after canonical identity normalization. | **UNKNOWN** (no `S`) |
| Overlap `O = S ∩ P` | Domains found by both; not counted as incremental. | **UNKNOWN** (no `S`) |
| Independent labels `L` | Labels authored before pull, with annotator identity and adjudication rule. | **NOT CREATED** |
| Incremental precision | Labelled-true fraction of `U` with explicit denominator. | **UNKNOWN** |
| Incremental recall contribution | Change in recall against the frozen held-out set at equal budget. | **UNKNOWN** |
| Cost per incremental true positive | Credits/quota + storage + analyst time divided by labelled true `U`. | **UNKNOWN** |
| Novel-brand count | Distinct unseen brands represented in `U`. | **UNKNOWN** |
| False-positive burden | False `U` items per brand per day with stated denominator. | **UNKNOWN** |
| Provenance admissibility | Fraction of `U` with traceable source/entity/observation/collection time and no `NO_THREAT_VERDICT` misuse. | **UNKNOWN** |

## 3. Per-provider incremental status

| Provider / capability | Licensed for this use? | Pull executed? | Incremental contribution | Blocker |
|---|---|---|---|---|
| DNSniffer `/domains`, `/subdomains`, `/dns/{domain}`, `/subdomains/search` | Rights beyond "legitimate business purposes" **UNRESOLVED** | NO | **PENDING / UNKNOWN** | OD-01 written display/derived/retention rights; owner account decision |
| WhoisJSON seven Basic endpoints | Commercial use permitted with ToS conditions; no bulk competing-service harvesting | NO | **PENDING / UNKNOWN** | OD-02 acceptance, quota (1,000/month, 20/min), attribution, GDPR/ICANN duties |
| IPinfo Lite API | CC BY-SA 4.0 with attribution; no city/VPN/proxy data; no integration at baseline SHA | NO | **PENDING / UNKNOWN** | OD-04 attribution/SaaS decision; IP enrichment is a different layer from domain discovery |
| WhoisFreaks free NRD sample | Deferred; credits 0; insufficient licensing | NO | **PENDING / UNKNOWN** | OD-06 owner acquisition authorization, exact URL/variant, 7-day retention, independent labels |
| VirusTotal / URLhaus / ThreatFox / AbuseIPDB / OTX / SSLMate | All non-research rights **UNRESOLVED** this pass | NO | **PENDING / UNKNOWN** | OD-07 official terms; most are enrichment/known-domain sources, not licensed broad discovery |
| Native DNS / RDAP / TLS | Public protocols, no provider licence | NO new pull | **PENDING / UNKNOWN** | Cannot discover unknown names alone; retention/AI/benchmark sign-off |

## 4. Explicit non-results

- No unique domain has been attributed to any provider.
- No overlap or novelty percentage has been computed.
- No cost-per-incremental-true-positive has been computed.
- No provider is `RECOMMENDED FOR PRODUCTION`, `TOO EXPENSIVE` or `REDUNDANT`.
- No earlier synthetic DIE-05A/B number is relabelled as a real-provider incremental result.
- `NO_THREAT_VERDICT` means "absence of a threat classification", not "benign", and is not an incremental result.

## 5. Completion criteria for replacing PENDING

A result may replace `PENDING` only when all of the following are recorded together: (1) resolved permission row from the licensing matrix for the exact activity; (2) owner authorization with SHA and timestamp; (3) frozen prior set and label set hashes; (4) executed request ledger with zero unaccounted credits/quota; (5) provenance-admissible raw observations stored outside Git under the agreed retention; (6) independently reproduced denominators; (7) named reporting agent. Until all seven are present, this document stays **PENDING**.


## Final information-gain summary

- New fields: DNSniffer CT-derived hostnames and certificate metadata; WhoisJSON last-changed/registrar/status/DNS record breadth; IPinfo ASN/as_name/as_domain/country/continent.
- Duplicate fields: registrar, creation/expiry dates, nameservers (RDAP); A/AAAA/MX/NS/TXT (native DNS); SSL issuer/subject/validity/fingerprint (native TLS).
- Conflicts: WhoisJSON 4 (3 one-day date offsets, 1 nameserver set difference); IPinfo 10/12 ASN-organization vs RDAP network name.
- Independently introduced entities: 1,248 DNSniffer hostnames absent from generation; no maliciousness claim.
- Empirical maliciousness precision/recall remain BLOCKED — no independent threat labels for the real provider populations.

