# DIE-05BR — Incremental Intelligence Results (bounded experiments completed; corrected reporting)

**Status:** this document performs no live call or label creation itself; it now reports agent-executed bounded experiments. Baseline SHA at artifact generation: `65ff68efbef339b845bab42714710fcd6005ab4a`; current HEAD: `82f914d895e608715ec56871d137ba0d74357176`. Official-source access date: **2026-11-29**.

**Correction notice (2026-11-29):** the `PENDING / UNKNOWN` contract in §§1–5 is retained as the historical pre-execution contract and is superseded by §6. `UNKNOWN` is still used where no independent labels exist. The artifact key `independently_validated_relevance` is a misnomer for **matcher-relevance counts** (M1–M4); there is no independent adjudication. Details and hashes: `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json`.

## 1. Question this document was written to answer (pre-execution; see §6)

Does a real provider surface domains that the current generation-only pipeline would not have produced, and what is the measured value of those domains? This is the G3-C question. It requires a licensed source (G3-B), independent labels and a frozen candidate universe. **None of the three exists yet**, so no answer is recorded.

## 2. Historical measurement contract (agreed shape; populated only in part by §6)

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

A result may replace `PENDING` only when all of the following are recorded together: (1) resolved permission row from the licensing matrix for the exact activity; (2) owner authorization with SHA and timestamp; (3) frozen prior set and label set hashes; (4) executed request ledger with zero unaccounted credits/quota; (5) provenance-admissible raw observations stored outside Git under the agreed retention; (6) independently reproduced denominators; (7) named reporting agent. **Status after execution (§6):** bounded measurements (4, 5 and 7 in part, with raw data outside Git and committed artifact hashes) are recorded, but (1), (2), (3)'s label set and (6)'s independent reproduction remain unsatisfied; therefore the document reports coverage only and does not claim G3-C completion.


## 6. Corrected information-gain summary (artifact-backed)

- **Identity layers (do not conflate):** the 1,248 observed entities are **canonical hostnames** (A-label form, no root dot). **ICANN registrable domains** (eTLD+1 under the ICANN PSL) are the unit used for exact brand-domain matching; **private hosted-tenant identities** are hostnames under a private PSL suffix, where the eTLD+1 denotes a hosted platform tenant rather than an independently registrable domain. The matcher explicitly labels a token found only in a hosted subdomain as `hosted_subdomain_ambiguous` and scores it 0.0; it is never an exact registrable-domain or ownership match.
- **Unique contribution measured without labels:** `U = S − P` = **1,248 observed canonical hostnames** absent from the generated population; overlap `O = 0`. The 1,250 raw source records deduplicate to 1,248 unique valid entities; the extra emitted observation (1,251) is one `WEB_OBSERVATION` unit, with `duplicates_dropped=0` — cause (diagnostic envelope vs re-emission) **UNRESOLVED**, not a 1,251st source record. The **250-entity D1 pool is a bounded retention/candidate cap** (`retention_cap=250`, 8 verification slots), not a loss of source records; raw bodies remain outside Git.
- **Relevance is matcher-only:** **113** candidates are relevant under M1–M4 (fingerprint `327de406…`). The artifact field `independently_validated_relevance` is a misnomer; no annotator identity, adjudication rule or independent label set exists. Incremental precision, recall contribution, cost per labelled true positive, novel-brand count and false-positive burden remain **UNKNOWN / BLOCKED**.
- **Strategy-level, not source-only:** D0 used `existing_lexical` over 6,990 generated entities, D1 used `evidence_aware_relevance` over 250 observed entities, and D2 used `combined_allocation` over 7,240 combined entities (4/8 selected slots observed-and-not-generated). Different schedulers were used, so these comparisons do **not** isolate source contribution; they are strategy-level outcomes, not a clean ablation.
- **New fields:** DNSniffer CT-derived hostnames; WhoisJSON last-changed/registrar/status/DNS record breadth; IPinfo ASN/as_name/as_domain/country/continent. **Duplicate fields:** registrar, creation/expiry dates, nameservers (RDAP); A/AAAA/MX/NS/TXT (native DNS); SSL issuer/subject/validity/fingerprint (native TLS). **Conflicts:** WhoisJSON 4 (3 one-day offsets, 1 nameserver set difference); IPinfo 10/12 ASN-organization vs RDAP network name.
- **Empirical maliciousness precision/recall remain BLOCKED** — no independent threat labels for the real-provider populations. `NO_THREAT_VERDICT` is absence of a verdict, not a benign label. Temporary storage/transformation rights for DNSniffer data remain **UNRESOLVED** (OD-01); retained raw data is outside Git with restricted access and no reuse/redistribution without permission; deletion status unverified (no agent report available). Financial cost $0; no production activation and no G3-B/G3-C gate pass as a product claim.

