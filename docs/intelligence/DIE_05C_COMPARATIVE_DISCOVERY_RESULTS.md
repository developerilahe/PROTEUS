# DIE-05C — Comparative Discovery Results (status and evidence scope)

**Status:** documentation/status synthesis only. This document makes no code, test, CI, account, credential, purchase, download, live request or gate-pass change. **Date:** 2026-11-29. **Repository baseline at writing:** `379eaacffb62f15de4345247645a0d4f2abf1661` (current `HEAD`; tracked working tree clean).

**Authoritative order:** DIE-07C → **DIE-05C** → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16 (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §0`). DIE-07C is documentation-closed with no gate pass; DIE-05C now reports the comparative-discovery evidence state; DIE-06 remains deferred and owns G4.

## 0. Gate interpretation (historical meanings preserved)

The historical gate definitions in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3` and `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§2–3` are not redefined here.

| Gate | Historical definition (verbatim) | Consolidated interpretation for this document | Status |
|---|---|---|---|
| G3-B | “source/license approval” (DIE-05B) | A licensed source **and** the resolved exact permission cell for the named activity, in writing. | **NOT PASSED** |
| G3-C | “incremental coverage measured with independent labels” (DIE-05C) | Equal-budget incremental coverage measured against a separate, pre-frozen independent label set with explicit denominators. | **NOT PASSED** |
| G4 | “equal-budget production improvement” (decomposition); §2 row also states “lineage/idempotency verified” | Both historical wordings retained; the stricter reading applies. Production promotion is **owned by DIE-06**. | **NOT PASSED — owned by DIE-06** |

DIE-05C does not pass G3-B, G3-C or G4. It does not close `DIE-GAP-006`, `237`, `402`, `406`, `416`, `400`, `414` or `415`.

## 1. Evidence base actually read

Source facts and repository state were read from: `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_PROVIDER_SELECTION_HANDOFF.md`, `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`, `DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md §§3,6`, `DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`, `DIE_07C_ACCOUNTING_AND_PROVIDER_SECURITY_REPORT.md`, `DIE_01_GAP_REGISTER.md`, and `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3`. Artifacts read: `die05br_report_corrections.json`, `die07b_performance.json`, `die07b_validation.json`, `die07c_clean_performance.json`, `die07c_clean_validation.json`, `die07c_budget_reconciliation.json`, `die07c_browser_e2e.json`.

Parallel-track outputs were re-read before finalizing:

- **Source qualification:** `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md` and `die05c_source_manifest.json` (report SHA-256 `b127fcb36e9e1741a12edc8868b8641f23167aa1a49fa049751c1473a3512b26`; 15 sources assessed across 17 dimensions; outcome **NO SELECTION**). No source is activated; official-source access date 2026-11-29.
- **Benchmark/label integrity:** `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md` and `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json` (HEAD `379eaacf…`). Benchmark population **BLOCKED / NOT ESTABLISHED**; partitions `NOT_INSTANTIATED_NO_POPULATION`; leakage checks `NOT_RUN — NO ELIGIBLE POPULATION` with 0 records, 0 partitions and 0 datasets evaluated. Zenodo 8041387 and PhreshPhish v1.0.1 are permitted **regression** data only, not held-out.
- **Comparative experiment (re-read before finalizing):** `experiments/discovery/die05c_config.py`, `die05c_scheduler.py`, `die05c_metrics.py`, `die05c_runner.py`, and artifacts `die05c_frozen_config.json` (SHA-256 `b64b247e616ea6c56aef602cee333441023f1ab05086bc0a7b60824cab2892bf`), `die05c_candidate_funnel.json`, `die05c_per_brand_metrics.json`, `die05c_source_ablations.json`, `die05c_scheduler_ablations.json`, `die05c_performance.json`, `die05c_source_selection.json`. The harness freezes inputs before evaluation, uses source-neutral M4 ranking at identical effective budgets, and reports `result_kind: synthetic`, `empirical_status: BLOCKED`/`NOT_CLAIMED`, 0 live requests, no Neon, no provider activation, no production change. All measured outcomes are **synthetic-controlled only**; every label-dependent metric is `UNKNOWN` with denominator unavailable (`undefined_reason: independent_labels_blocked`). No effectiveness claim is made.

- **DIE-07C artifact correction record (re-read):** `die05c_correction_record.json` is a read-only follow-up review of DIE-07C benchmark artifacts at HEAD `379eaacf…`. It preserves historical bytes and qualifies several values: 63 charged debits (80 is reconciled request outcomes, not charges); 32 concurrent ledger debits (the 128 counter delta is not a ledger charge); ledger reservation rows supersede zero-valued scenario summaries; `implementation_sha` values are repository commit pointers, not implementation SHA-256s; the earlier browser artifact was superseded for JS-error acceptance; a final integrated browser E2E run passes 2/2 with unexpected JavaScript errors treated as failures, and the correction record remains authoritative for pre-fix discrepancies. Discrepancies DIE05C-C1…C6 remain documented, not silently reconciled.

## 2. Source qualification (G3-B)

No source is licensed for the target production/gated-comparison use. Exact permission cells are recorded in `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §3`; all owner decisions OD-01…OD-08 and acquisition decisions B-01…B-15 remain `PENDING`.

| Source | Exact permitted use (verified) | Blocked for this checkpoint | Status |
|---|---|---|---|
| DNSniffer CT/subdomain API | Internal research and “legitimate business purposes”; `/subdomains/search` with hard `q >= 3`; research-only brand-conditioned observation | SaaS display, storage, derived intelligence, redistribution, benchmark publication | **UNRESOLVED — not licensed (OD-01)** |
| WhoisJSON Basic | `$0`, 1,000 req/month, 20/min; commercial SaaS/internal/client-dashboard use with ToS, attribution, GDPR/ICANN duties | OEM/resale/raw export (written agreement), external AI, benchmark publication | **CONDITIONAL — not approved for G3-B (OD-02/03)** |
| IPinfo Lite | CC BY-SA 4.0 with attribution; country/continent/ASN only | City/VPN/proxy fields (not in Lite), resale/OEM, external AI | **CONDITIONAL — enrichment layer, not domain discovery (OD-04/05)** |
| WhoisFreaks free gTLD NRD sample | Published free sample, offline replay only | Collection, caching, storage, derived/publication rights; 0 credits | **DEFERRED (OD-06)** |
| VirusTotal / URLhaus | Research-only adapters retained unchanged | Commercial/SaaS/publication use | **RESTRICTED (OD-07)** |
| ThreatFox / AbuseIPDB / OTX / SSLMate | No adapter or unresolved official terms | Any commercial activation | **UNRESOLVED (OD-07)** |
| Native DNS / RDAP / TLS | Public protocols; enrichment of known names only | Unknown-name discovery alone; benchmark publication without sign-off | **NOT APPLICABLE / UNRESOLVED publication** |

The independent qualification pass (`DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`) extended this to **15 sources** across 17 dimensions: `CONDITIONALLY QUALIFIED` — direct public CT logs (RFC 6962), SSLMate Firehose, ICANN CZDS, WhoisDS free/paid NRD, Common Crawl CDXJ, PhishTank Data, PhreshPhish; `BLOCKED — LICENSING` — crt.sh, DomainTools NOD/NOH/NAD, OpenPhish; `BLOCKED — ACCESS` — CIRCL pDNS; `BLOCKED — OWNER AUTHORIZATION` — WhoisFreaks; `NOT SUITABLE` for discovery — SSLMate exact-domain, Tranco. PhishTank/PhreshPhish/OpenPhish are **evaluation labels only** and must be held out to avoid leakage. New owner decisions OD-D1…OD-D7 are all `PENDING`.

Denominators: sources with all 17 dimensions resolved for the target use = **0 of 15**; owner authorizations granted = **0 of 8** OD plus **0 of 7** OD-D decisions; executed live provider requests = **0**. G3-B is **NOT PASSED**; outcome **NO SELECTION**.

## 3. Independent label integrity (G3-C prerequisite)

No independent label set exists. The benchmark/label-integrity pass (`DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json`) determined **BLOCKED / NOT ESTABLISHED**: no source supplies all three independent label dimensions (brand relationship, owner-signed authorization, independent security verdict) for the same entities under lawful exact-use rights. Partitions are `NOT_INSTANTIATED_NO_POPULATION`; leakage checks `NOT_RUN — NO ELIGIBLE POPULATION` with **0 records / 0 partitions / 0 datasets** evaluated and no pass asserted. Zenodo 8041387 and PhreshPhish v1.0.1 are local, hash-verified and permitted **regression only** — historical/development cohorts, not held-out. The split salt `die05c-v1` is **UNFROZEN**; a known provenance contradiction (CP9.2A `accepted_count` 7289 vs 7412) must be resolved by the owner before any regression reuse.

| Requirement | Observed value / denominator | Status |
|---|---|---|
| Independent labels authored before pull | **0 of 20–30** required unseen brands | **NOT CREATED** |
| Annotator identity / adjudication rule carried on labels | **0 of 0** labels | **UNDEFINED** |
| Frozen held-out brands with generator hash, brand map, TLD/token dictionaries and partition salt | **0 of 20–30** | **NOT CREATED** |
| Hard negatives (benign lexical lookalikes, reserved sibling TLDs, parked/shared-hosting controls) | **NOT MEASURED** / 0 defined sets | **BLOCKED** |
| Ownership-signed authoritative inventory (`VERIFIED_OWNED`/`VERIFIED_AUTHORIZED`) | **0 of 1** inventory | **OPEN (G2)** |
| Leakage report and log of held-out inspections | **0** reports / **0** logged inspections | **NOT CREATED** |

The artifact field `independently_validated_relevance` is a documented **misnomer**: it holds matcher-relevance counts, not labels. Incremental precision, recall contribution, cost per labelled true positive, novel-brand count and false-positive burden are therefore `UNKNOWN` / `BLOCKED`, never `0`.

## 4. Comparative experiment configuration and measured denominators

The production caps are unchanged: **2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations**. Any other budget is a named variant, not production behaviour. The comparative-experiment artifacts were re-read (§1); all results are `result_kind: synthetic` with the frozen config SHA `b64b247e6…`. No real-provider or independent-label result exists.

Verified bounded-experiment facts that *are* backed by committed artifacts (`DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`):

| Metric | Value with explicit denominator | Interpretation |
|---|---|---|
| Raw source records | **1,250** | DNSniffer bounded pull; raw bodies outside Git |
| Unique valid canonical hostnames | **1,248 / 1,250** records | 2 duplicates rejected/normalized |
| Observed-and-not-generated unique contribution `U = S − P` | **1,248 / 1,248** unique entities | Coverage only, not label-validated |
| Overlap `O = S ∩ P` | **0 / 1,248** unique entities | No generated-set overlap in this bounded pull |
| Matcher-relevant candidates (M1–M4, fingerprint `327de406…`) | **113 / 1,248** observed entities | Matcher relevance, **not** independent validation |
| Emitted observation units | **1,251 / 1,250** source records | One extra `WEB_OBSERVATION` unit; cause **UNRESOLVED**, not a 1,251st record |
| D0 generated pool | **6,990** entities, `existing_lexical` | Strategy arm |
| D1 observed pool | **250** entities, `evidence_aware_relevance` | Retention cap, not lost records |
| D2 combined pool | **7,240** entities, `combined_allocation`, 4/8 slots observed | Strategy arm |
| Scheduler-controlled equal-budget comparison | **0 of 3** arms share a scheduler | D0/D1/D2 are **strategy-level**, not a clean source-only ablation |
| WhoisJSON enrichment | **37 / 60** authorized requests; 1 cache hit; 0 failures | 12-domain fallback evidence, not promotion |
| IPinfo Lite labels | **12 reported + 18 aborted = 30 / 30** requests; 0 errors | ASN coverage 12/12; 10/12 conflicts vs RDAP network name |
| Live provider requests for labelled comparison | **0** | No G3-C evidence |
| Empirical maliciousness precision / recall | **UNKNOWN** — labelled true positives **0 / 0 independent labels** | No accuracy claim; `NO_THREAT_VERDICT` is absence of a verdict, not benign |
| Cost per labelled true positive | **UNKNOWN** — denominator **0** labelled true positives | NOT MEASURED |
| Novel-brand count in `U` | **UNKNOWN** — denominator **0** independent brand labels | NOT MEASURED |
| False-positive burden | **UNKNOWN** — denominator **0** independent labels | NOT MEASURED |
| Replica / multi-worker quota behaviour | **NOT MEASURED** — 0 replica runs | From `DIE_07C_OPERATIONAL_CLOSURE_REPORT.md §§5,8` |

**Synthetic-controlled equal-budget results (not real, not labelled, not production).** From `die05c_source_ablations.json`, `die05c_per_brand_metrics.json`, `die05c_candidate_funnel.json`, `die05c_performance.json` and `die05c_source_selection.json`, all with frozen config SHA `b64b247e6…`, `result_kind: synthetic`:

| Metric | Value with explicit denominator | Boundary |
|---|---|---|
| D0 generated population | **2,001** distinct entities (6 frozen brand profiles; per-brand generator cap 2,000) | Synthetic controlled corpus |
| D1 distinct observed entities | **1,557** | Synthetic controlled corpus |
| Incremental D1-not-D0 / overlap / union | **1,539 / 18 / 3,540** entities | Overlap Jaccard **18 / 3,540 = 0.00508** |
| D2-minus-D0 matched / D2-minus-D1 matched | **1,032 / 802** (denominator: distinct matched candidates before ranking) | Volume deltas only, not labelled value |
| D0 entities displaced by D2 at K=8 | **6 / 8 = 0.75** | Offline ranking depth K=8; K=20/50/100/250 are diagnostics that never raise caps |
| Per-brand `source_coverage_at_8` / `abstention` (example brand) | **2 / 285 = 0.0070** / **63 / 285 = 0.2211** | 6 synthetic brands; `relevant_fixture_entities` are synthetic reference labels, **not** independent held-out labels |
| All label-dependent metrics | **UNKNOWN** — denominator unavailable, `undefined_reason: independent_labels_blocked` | 0 independent label sets |
| Local timings (canonicalize 3.37 s / 3,540 records, match 5.01 s / 3,540, parse 2.50 s / 1,708, rank 0.25 s / 4 arms, peak memory 5,146,347 bytes) | **MEASURED LOCAL ONLY** on synthetic corpus; `extrapolation: NOT_PERFORMED` | No production volume, provider latency, cost or contention inference |
| Resume correctness | **PASS** on 7-record synthetic NRD-shaped fixture (`COMPLETE`/`FAILED` checkpoints) | Not a 1M-record or live-stream result |
| Source-selection outcome | **NO_SELECTION**, `empirical_status: BLOCKED` | 5 candidate categories all `CANDIDATE_ONLY` with `license_status: UNRESOLVED`; G3-B/C/G4 all `NOT_PASSED` |

## 5. Selection decision

**NO SELECTION.** This is also the recorded outcome of `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md §7` and `die05c_source_manifest.json::recommendation` (0 of 15 sources qualified for the target use). No source is `SELECTED FOR G3-C`, `RECOMMENDED FOR PRODUCTION`, `OPTIONAL FALLBACK`, `TOO EXPENSIVE` or `REDUNDANT`. The only defensible decisions are:

- **Conditional research sources** for a future gated experiment: DNSniffer CT brand-conditioned observation (research-only, OD-01 unresolved), WhoisJSON Basic (conditional, OD-02/03), IPinfo Lite (conditional attribution, OD-04/05, enrichment only), native DNS/RDAP/TLS (public protocols, enrichment only), plus the newly qualified direct public CT logs, SSLMate Firehose, ICANN CZDS and WhoisDS free domain-only NRD (all `CONDITIONALLY QUALIFIED`, none activated). See `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md`.
- **Deferred / excluded**: WhoisFreaks (credits 0), Google Web Risk (excluded), VirusTotal/URLhaus (restricted), ThreatFox/AbuseIPDB/OTX/SSLMate (unresolved); crt.sh, DomainTools and OpenPhish are `BLOCKED — LICENSING`, CIRCL pDNS `BLOCKED — ACCESS`.
- **Permissible next step (not authorized here):** at most one bounded internal experiment using one frozen WhoisDS free domain-only NRD snapshot and/or one frozen direct-CT tiled-log snapshot, under a single consolidated owner decision, raw data outside Git, no customer display, no derived product, no benchmark publication and independently authored held-out labels (OD-D1…OD-D7, B-01…B-15).

`die05c_source_selection.json` independently records `decision: NO_SELECTION`, `empirical_status: BLOCKED`, `result_kind: synthetic`, with five stated reasons: no licensed source for the exact use (G3-B), no independent labels (G3-C), synthetic-only equal-budget comparison, no production integration or lineage/idempotency evidence, and no DNSniffer raw-data reuse. Its `gates` map records G3-B / G3-C / G4 all `NOT_PASSED`.

A final source selection requires: (1) resolved exact-use licence for the named activity; (2) owner authorization with SHA and timestamp; (3) frozen prior set and independent label set hashes; (4) executed request ledger with zero unaccounted quota; (5) provenance-admissible raw observations under approved retention; (6) independently reproduced equal-budget denominators; (7) named reporting agent. Satisfied today: (5) in part (raw data outside Git, hashes committed), bounded coverage numbers; unsatisfied: (1), (2), (3)'s labels, (6).

## 6. Gate and gap status

| Item | Status |
|---|---|
| G3-B source/licence approval | **NOT PASSED** — 0 resolved exact-use cells, 0 authorizations |
| G3-C independent-label incremental coverage | **NOT PASSED** — 0 independent labels, 0 equal-budget labelled arms |
| G4 equal-budget production improvement | **NOT PASSED — owned by DIE-06**; D0/D1/D2 used different schedulers |
| DIE-GAP-006/237/402/406/416 (discovery licensing/integration) | **OPEN** |
| DIE-GAP-400/414/415 (empirical effectiveness) | **OPEN** — precision/recall UNKNOWN |
| DIE-06 production promotion | **DEFERRED** — gated on G3-B/C/G4 |
| Live validation | **BLOCKED — 0 requests**; one consolidated owner approval pending |

## 7. Maliciousness and accuracy boundary

Discovery never establishes maliciousness. No maliciousness precision, recall, calibration or accuracy is claimed: the denominator of independent threat labels is **0**. `NO_THREAT_VERDICT` means no threat classification was made, not a benign label, and must not be inverted into a negative signal. Provider-reported infrastructure labels (IPinfo ASN/country, WhoisJSON WHOIS fields) are enrichment observations with provenance, not threat verdicts. Association edges are not common control or maliciousness (`DIE-GAP-313`).

## 8. Non-authorization and reproduction

Nothing here authorizes account creation, agreement acceptance, balance checks, API calls, sample downloads, credit consumption, purchases, deployment, Neon access or production integration. Bounded results are reproducible offline from committed manifests and SHA-256 hashes with raw bodies outside Git; no raw provider data is committed. All parallel-track artifacts named in §1 were re-read; upgrading any `UNKNOWN`/`NOT MEASURED`/`BLOCKED` metric requires new evidence — a licensed source, independent labels or measured production improvement — not a re-read alone.

## 9. Evidence inventory

`DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`, `DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md`, `DIE_05C_PROVIDER_SELECTION_HANDOFF.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md §§3,6`, `DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`, `DIE_07C_ACCOUNTING_AND_PROVIDER_SECURITY_REPORT.md`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3`, `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json`, `die05c_source_manifest.json`, `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json`, `die05c_frozen_config.json`, `die05c_candidate_funnel.json`, `die05c_per_brand_metrics.json`, `die05c_source_ablations.json`, `die05c_scheduler_ablations.json`, `die05c_performance.json`, `die05c_source_selection.json`, `die05c_correction_record.json`, `experiments/discovery/die05c_config.py`, `die05c_scheduler.py`, `die05c_metrics.py`, `die05c_runner.py`, `die05c_experiment.py`, `tests/evaluation/test_die05c.py`.
