# DIE-05B — Incremental Intelligence Analysis (conceptual, no measurements)

**Status:** documentation-only conceptual analysis. **No request was executed, no data was acquired, and no measurement is reported.** All empirical fields are `PENDING` or `UNKNOWN`, never zero. Access date for official source facts: 2026-11-29 (`DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md`). Repository `HEAD = 6526d1fb373019d99c71358bf6b5f86021573a35`.

## 1. Why the layers must be separated

A single provider response can carry several kinds of evidence. Conflating them produces false findings: a newly registered name is not a malicious name, a shared nameserver is not ownership, and a cached record is not a live observation. PROTEUS must keep the following layers distinct so that each claim carries only the evidence that supports it.

| Layer | Question it answers | WhoisFreaks capabilities that can inform it (official docs only) | What it does **not** establish |
|---|---|---|---|
| **Discovery** | "Does this candidate name exist in an observed source at all?" | NRD domain-only sample (`whois=false`); subdomain discovery; reverse WHOIS/DNS result sets as name enumerators | Ownership, registration recency beyond the source's own field, maliciousness |
| **Enrichment** | "What attributes does the provider report for this name?" | Live WHOIS (registrar, dates, nameservers, statuses), live DNS, SSL intelligence | That attributes are current or complete; WHOIS may be a 210 cached record or 206 partial |
| **Historical** | "What did past records say, and when?" | Historical WHOIS (records back to 1986 per product page), historical DNS | First observation by passive sensors (NOD/NOH), activation time, or a registrant's intent |
| **Relationship** | "Which names share registrant, registrar, nameserver or IP infrastructure?" | Reverse WHOIS, reverse DNS, subdomain sets, shared nameserver/registrar fields | Ownership or control: lexical or infrastructure association is not an ownership claim |
| **Maliciousness** | "Is this name abusive, and with what confidence?" | Provider **Domain Reputation** is a vendor verdict, not ground truth; independent labels required (`label_source`, `label_confidence`, `label_scope`) | Discovery never establishes maliciousness; no verdict may be created from failure, no-match, cache hit, staleness or `NOT_ATTEMPTED` |

## 2. Layer-by-layer incremental claim rules

**Discovery.** Only a positive, traceable observation can add a discovery candidate. NRD maps to `NEW_REGISTRATION` with `registration_time_source` from the source's own `create_date`; snapshot date, query time and download time are never promoted to registration or first-seen time (`experiments/discovery/adapters/nrd_sample.py:8-16`, `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md §1`). The free sample is a deterministic 10,000-record gTLD subset and misses dormant domains; absence from it is never a negative.

**Enrichment.** Live WHOIS/DNS/SSL add attributes to a candidate already admitted by discovery. A `206` partial response may lack registrar contacts; a `210` response is the provider's latest stored record, not live data. Both must be labelled with their response class and never written as live observations. Derived identity fields are rejected on conflict and retained separately (`source_supplied`) per the integrity contract.

**Historical.** Historical records are deduplicated on change and can be billed per query (WHOIS) or per page (DNS). They describe past registrations, not "first seen" by PROTEUS. Future-dated records and stale records must be counted and excluded from freshness claims.

**Relationship.** Reverse WHOIS is billed 5 credits/page and can expose registrant personal data; reverse DNS is 5 credits/page. Any relationship pivot is a *candidate-generating* operation, subject to the ToS personal-use and no-redistribution restrictions. DNS control does not equal ownership; ownership status remains `PROTECTED` / `ABSTAIN` / `ESCALATE` from the owner-signed inventory (`DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md §D`).

**Maliciousness.** No layer above yields a maliciousness verdict. Any abuse label must come from independent publisher/analyst labelling and be recorded with explicit scope and confidence. Provider reputation output, if ever used, is a vendor opinion requiring its own licensing and evidence review; it is not part of the currently proposed query population.

## 3. Measurement design (all pending)

Incremental coverage is measured only against frozen artifacts and explicit denominators:

- Freeze before first pull: generator SHA, brand map, TLD/token dictionaries, partition salt, matcher/policy fingerprints, and the exact URL variant (`?whois=false` recommended for data minimisation, an explicit owner decision).
- Compare generation-only (D0), observation-only (D1) and combined (D2) at identical caps (2,000 generated / 8 live requests / 250 retained candidates / 20 inspections / 20 observations) per `DIE_02_BENCHMARK_SPECIFICATION.md`.
- Required denominators: unique discovered names, \|discovered ∩ generated\| / \|discovered\|, observed-and-not-generated scoped positives / all scoped positives in window, recall delta at equal budget, candidate-volume delta, freshness/future-dated counts, failure/staleness rate, ownership safety counts, leakage report, cost per accepted unique name.
- Every observation carries `license_ref`, `snapshot_id`, `content_fingerprint`, `upstream_source_id`, `source_record_id`, timestamps and `transformation_version`; experiments replay offline from frozen manifests.
- Report `UNKNOWN` where no licensed source is approved; do not report 0.

## 4. Status register — no fabricated measurements

| Quantity | Status |
|---|---|
| Accounts / keys / balance checks | 0 / none / none |
| API requests or sample downloads | 0 |
| Discovered names, incremental coverage, recall delta | **UNKNOWN / PENDING** |
| Failure, staleness, freshness, FP/FS counts | **UNKNOWN / PENDING** |
| Credit consumption | **0** this session; experiment ceiling proposed but **NOT approved** |
| Licensing for exact commercial/evaluation use | **UNRESOLVED / REQUIRES AGREEMENT** |
| Stage 2 status | **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED** |

## 5. Data-handling constraints carried into any future experiment

No DNS resolution, browser navigation or probing of discovered names; no Neon or production DB; raw data outside the repository, encrypted, 7-day raw TTL, normalized metadata ≤12 months; no raw provider payload in git; personal WHOIS fields discarded (prefer `whois=false`); no transfer or redistribution of provider data outside the application context; no source-derived token enters the generator; no positive finding from a failure or cached/stale observation. Any change requires a new owner decision.
