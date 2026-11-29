# DIE-07 — Enrichment Implementation Handoff (provider governance)

**Status:** handoff documentation only. No code, test, CI, provider activation, account, purchase or live request was made by this document. Baseline SHA: `65ff68efbef339b845bab42714710fcd6005ab4a`. Official-source access date: **2026-11-29**.

DIE-07 is correlation and dedup with source attribution (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §2`). This handoff transfers **permission constraints and evidence rules**, not an authorization to implement a provider. All owner decisions remain **PENDING**. Repo states below refer to baseline SHA `65ff68ef…`; offline adapters added concurrently by other agents are outside this document's ownership and grant no licence right.

## 1. What DIE-07 may and may not consume

| Source | Current repo state | What DIE-07 may use | What DIE-07 must not do |
|---|---|---|---|
| VirusTotal | Real adapter in `core/enrichment/reputation.py`. | Existing adapter output with provenance; research/evaluation only. | Treat commercial/SaaS/publication rights as resolved (OD-07 PENDING); remove or disable the integration. |
| URLhaus | Real adapter in `core/enrichment/reputation.py`. | Same as VirusTotal; retain source attribution. | Assert commercial rights without OD-07. |
| ThreatFox | No adapter. | Nothing until terms resolved. | Add an adapter or live call under this handoff. |
| AbuseIPDB | No adapter; prior docs say licensing unknown. | Nothing until terms resolved. | Add an adapter or claim commercial use. |
| AlienVault OTX | OSINT links/fixture labels in `core/intel.py:257,372`. | Fixture-labelled links only, clearly marked `OFFLINE FIXTURE`. | Present fixture conclusions as live provider evidence. |
| SSLMate CT Search | Experimental spike in `tests/cp92*`; evaluation-only allowance recorded in DIE-05A docs. | Bounded evaluation evidence already in artifacts, with its original label. | Redistribute, publish or productize CT results without OD-07. |
| Native DNS / RDAP / TLS | Existing native collection. | Observations with provenance and freshness; public-protocol data. | Ignore GDPR/ICANN duties, retention rules or personal-data minimization. |
| IPinfo (`core/intel.py:230`) | **At baseline: external link only; no API integration.** | The link as an analyst convenience. | Claim IPinfo Lite data is collected, or use Lite as city/VPN/proxy data (OD-04/OD-05 PENDING). |
| DNSniffer | No adapter at baseline; terms verified. | **Nothing yet** — rights beyond "legitimate business purposes" unresolved (OD-01). | Customer display, storage, export, derived use, scraping/harvesting. |
| WhoisJSON | No adapter at baseline; terms verified. | **Nothing yet** — ToS acceptance and quota decision pending (OD-02). | Bulk harvesting, duplicate accounts, OEM/resale without written agreement (OD-03). |
| WhoisFreaks | Experimental client committed, offline by default, credits 0. | Offline replay and deterministic tests only. | Live transport, credit spend, sample download, procurement (OD-06). |
| Google Web Risk | Excluded. | Nothing. | Any entitlement claim. |

## 2. Evidence rules for correlation edges

1. Every edge must name the observation(s) and source(s) that produced it; edges are association, not maliciousness (`DIE-GAP-313`, DIE-07 gate).
2. Provider-reported observations carry `PROVIDER_REPORTED` provenance with entity, observation time and collection time; incomplete provenance is inadmissible, not silently upgraded.
3. `NO_THREAT_VERDICT` means no threat classification was made — **not** a benign verdict. Never invert it into a negative reputation signal.
4. Reputation no-match must not raise confidence or create corroboration (`DIE-GAP-219`, remediated in DIE-04; preserve).
5. Fixture/synthetic observations must remain labelled and must not be mixed with live provider evidence.
6. Cache/dedup must preserve original observation time and source, not relabel a cached record as freshly observed.
7. External-AI forwarding of provider data is a separate `UNRESOLVED` activity; do not route provider records into prompts or third-party models under this handoff.
8. Benchmark publication of raw or derived provider data is a separate `UNRESOLVED` activity; attribution obligations (IPinfo Lite CC BY-SA; WhoisJSON "where feasible") must be carried into any future report.

## 3. Prerequisites before any implementation

| Gate | Requirement | Status |
|---|---|---|
| G3-B | Licensed source + resolved permission cell for the exact activity. | **PENDING** — no source approved |
| G3-C | Measured incremental coverage with independent labels. | **PENDING** — no real data, no labels |
| G4 | Equal-budget production improvement evidence. | **DEFERRED** |
| OD-01…OD-08 | Owner decisions in `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §4`. | **PENDING** |
| DIE-06 | Versioned evidence store / lineage prerequisite (roadmap §2). | **DEFERRED** |

DIE-07 feeds DIE-02 effectiveness metrics; it does not pass them. No detection or product claim is authorized by this handoff.

## 4. Suggested order if owner approves later

1. Resolve the exact permission cell and owner decision (matrix §4).
2. Implement the policy architecture layers L0–L8 from `DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md` in the experimental namespace first; offline transport by default.
3. Reproduce the committed offline WhoisFreaks test pattern (20 executed provider tests, zero live calls) as the minimum safety bar for any new adapter.
4. Run bounded, labelled, equal-budget evaluation; record results with explicit denominators and **UNKNOWN**, never `0`, for missing data.
5. Only after G3-C/G4: propose production wiring as a separate, owner-approved change.

## 5. Non-goals of this handoff

- No removal of existing integrations.
- No activation of DNSniffer, WhoisJSON, IPinfo Lite, WhoisFreaks or any other provider.
- No account creation, key issuance, credit use, purchase, download or live request.
- No change to scoring, budgets (2,000 generated / 8 requests / 250 retained) or production schema.
- No claim that production discovery gaps `DIE-GAP-006/237/402/406` are closed.
