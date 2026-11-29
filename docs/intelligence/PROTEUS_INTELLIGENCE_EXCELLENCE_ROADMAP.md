# PROTEUS Detection & Intelligence Excellence Roadmap

Status: proposed. No checkpoint after DIE-01 is authorized by this document. All later work requires owner approval and the promotion gates below.

## 0. Authoritative consolidated sequence (2026-11-29; status-only correction)

This section is authoritative for checkpoint order. The DIE-01…DIE-12 table in §2 and the earlier label mappings in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §§1–3` are retained as historical records; where labels conflict, the owner-specified sequence below applies.

**Immediate order: DIE-07C → DIE-05C → DIE-05D → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.** (Historical order after DIE-05D: DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16. After completed DIE-08: DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16. **After completed DIE-09: DIE-10 → DIE-11 → DIE-12 → DIE-13–16**; DIE-06 promotion remains gated on G3-B/C/G4 and is not bypassed by DIE-08 or DIE-09.)

| Order | Checkpoint | Current status |
|---|---|---|
| 1 | DIE-07C | Operational closure documentation; live validation BLOCKED — 0 requests. See `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`. |
| 2 | DIE-05C | Comparative independent discovery / source selection; **NO SELECTION**, no licensed source, independent labels or gated comparison. G3-B/C/G4 not passed. See `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, §3f. |
| 3 | DIE-05D | Bounded WhoisDS free domain-only NRD **FURTHER RESEARCH** only — L1 discovery coverage measurable from real observations (awaiting artifact re-read); L2 AWAITING_HUMAN_ANNOTATION; L3/L4 BLOCKED; commercial activation blocked. G3-B/C/G4 not passed. See `DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md`, `DIE_05D_ANNOTATION_PROTOCOL.md`, §3g. |
| 4 | DIE-06 | Production independent discovery/scheduling — DEFERRED; promotion gated on licensing (G3-B), independently labelled incremental coverage (G3-C) and measured equal-budget value (G4). |
| 5 | DIE-08 | Visual/behavioural — controlled implementation and documentation delivered; **not gated**, no real-world detection claim. See §3h. |
| 6 | DIE-09 | Temporal evidence — controlled implementation/documentation delivered; versioned tenant-scoped evidence store, exact-SHA artifact dedup, immutable reference versions, deterministic change outcomes, retention safeguards; **not gated**, no empirical or deployment claim. See §3i. |
| 7 | DIE-10 | Unified risk/calibration — not started. |
| 8 | DIE-11 | Campaign — not started. |
| 9 | DIE-12 | Continuous monitoring — not started. |
| 10 | DIE-13–16 | Evidence-grounded AI → analyst lifecycle → reports/SOC → acceptance pilot — not started. |

No empirical discovery gap (DIE-GAP-006/237/402/406/416), detection-effectiveness gap or promotion gate is closed by DIE-07C. DIE-07B status corrections are recorded in §3e; the DIE-05B Stage 1 correction in §3b is status-only and does not rewrite historical artifacts.

## 1. Principle

Detection effectiveness and software correctness are separate properties. The sequence moves from evidence and measurement to experiments, then to production changes. No stronger product claim is permitted before its gate passes. **E** = experiment (tests/temporary harnesses, no production detection change, no provider activation). **P** = production (owner-approved).

## 2. Checkpoints

| ID | Objective and scope | Depends on | Deliverables | Measurable success criteria | Security / cost constraints | Boundary and promotion gate |
|---|---|---|---|---|---|---|
| DIE-01 | Comprehensive audit: real pipeline, capability status, generation/normalization, discovery limits, information gathering, website inspection, provenance, scoring, clustering, AI, historical benchmarks, product gaps. | — | Six reports + sanitized artifacts in `docs/intelligence/`. | Actual pipeline mapped; every capability classified; historical numbers traced; gaps registered. | Read-only; no Neon; no live scans; no provider activation. | **E — COMPLETE**; historical benchmarks reproduced offline from approved snapshots outside the repo; maliciousness precision/recall and real discovery coverage remain BLOCKED. |
| DIE-02 | Scientific benchmark v1: frozen dataset manifests, temporal/brand-holdout/campaign-grouped splits, independent labels, negative population, ground-truth timestamps, Recall@K/Precision@K/abstention/calibration metrics. | DIE-01 | Benchmark spec, harness, frozen results, provisional thresholds. | Reproducible baseline; leakage checks pass; 1–2 false high alerts/brand/day and other design-partner targets defined with explicit denominators. | No paid keys; no malicious URL navigation; publisher terms respected. | **E. Gate G0:** benchmark credible before any detection claim. |
| DIE-03 | Canonical observation/evidence contract and provider adapters: typed outcomes (observed, negative, unavailable, failed, not attempted), provenance, idempotency, lineage. | DIE-01 | Contract module, adapter tests, replay-safe semantics. | No provider failure yields a positive finding; all existing adapters conform; idempotent replay. | No new provider enabled; no production schema changes. | **E. Gate G1:** contract/lineage stable. |
| DIE-04 | Ownership safety and authoritative domain inventory: promote experimental eligibility logic; reserved/verified-owned names never auto-trigger. | DIE-02, DIE-03 | Inventory adapter, eligibility rules, zero-false-suppression tests. | Reserved sibling TLDs ineligible; verified-owned never auto-flagged; cross-tenant safety preserved. | Owner-provided inventory; no lexical-only ownership claims. | **E→P. Gate G2:** owner signs inventory and safety review. |
| DIE-05 | Independent discovery experiments: licensed broad CT observation or zone-file/ND feeds; measure incremental coverage over generation. | DIE-03, DIE-04 | Adapter spikes, coverage/cost notes, no live default. | A domain enters without being generated first; unique contribution and overlap measured; licensing verified. | No account/purchase without owner approval; throttling; no raw feed committed. | **E only. Gate G3:** licensed source and measured incremental coverage before any discovery claim. |
| DIE-06 | Versioned evidence store and checkpoint/replay; append-only observations, TTL/freshness, content-hash screenshots, durable artifacts. | DIE-03 | Store design in experimental namespace, replay test. | Replay reproduces DIE-02 metrics; stale evidence labelled; screenshots durable in test. | RLS tenant key; no shared Neon; no destructive migration. | **E. Gate G4:** lineage/idempotency verified. |
| DIE-07 | Correlation and dedup with source attribution, explainable clusters; separate infrastructure relationship from common control. | DIE-06 | Cluster module, experiments, provenance-preserving edges. | Every edge traces to named observations; association never presented as maliciousness; overlap measured. | No new external calls. | **E — documentation handoff + bounded provider experiments reported; no production wiring**, feeds DIE-02 effectiveness metrics. |
| DIE-08 | Analyst decision lifecycle: status, notes, actor, append-only audit, reopen, false-positive flag. | DIE-01 scope; DIE-04 for eligibility | Migration (owner-approved), API, dossier UI, tests. | Cross-tenant denial; invalid transitions blocked; risk tier unchanged; immutable audit. | RLS/FORCE RLS; no app-level DELETE; CSRF; tenant ID mandatory. | **P. Gate G5:** closed-loop pilot ready. |
| DIE-09 | Watchlist and stored scan/domain diff; on-demand change summary; single-worker guard. | DIE-08 | Watchlist API/UI, diff endpoint, tests. | Deterministic diff; no duplicate scans on refresh; fails closed if multi-worker. | No automatic external writes. | **P.** Not "continuous monitoring" until DIE-11. |
| DIE-10 | Provenance-preserving investigation report (HTML/PDF + JSON provenance). | DIE-08 | Report endpoint, preview/download, escaping tests. | Report matches UI evidence; fixture/live labels intact; no secrets. | Tenant auth; no untrusted HTML; no live calls unless authorized. | **P. Gate G6:** pilot-acceptable format. |
| DIE-11 | Minimal alerting and one opt-in workflow connector (webhook/ticket). | DIE-09 | Alert rules/events, dedup, ack, disabled-by-default dispatch, one connector. | One deduped alert per change; ack works; zero notification without config. | Opt-in endpoints; rate limits; no secrets in payloads. | **P.** Completes the "continuous monitoring" claim only here. |
| DIE-12 | Design-partner pilot and promotion review; mid-market/MSSP segment and cost model. | DIE-08–DIE-11 | Pilot report, full cost/license model, metrics vs DIE-02 targets, go/stop decision. | Provisional targets met; analyst confidence recorded; per-tenant cost bounded. | No compliance claims; documented AI data handling; no unverified provider activation. | **P review. Gate G7:** PMF evidence before enterprise/continuous marketing or paid-provider expansion. |

## 3. Promotion gates

G0 benchmark credibility → G1 evidence contract → G2 ownership safety → G3 licensed discovery with measured incremental coverage → G4 lineage/idempotency → G5 closed-loop UX → G6 report acceptance → G7 pilot PMF. A failed gate returns the checkpoint to experiment status; no gate is bypassed by marketing need.

## 3a. DIE-05 decomposition (DIE-05A/B/C and DIE-06)

| ID | Objective | Gate | Scope |
|---|---|---|---|
| DIE-05A | Offline independent discovery engine, source adapters, matching, equal-budget experiments and acquisition research. | G3-A experimental readiness; no empirical effectiveness claim. | Experimental only; no provider activation. |
| DIE-05B | Owner-authorized acquisition of real observation snapshots and licensed sources. | G3-B source/license approval. | No live scanning; defined retention and permitted use. |
| DIE-05C | Comparative real-data evaluation and source selection. | G3-C incremental coverage measured with independent labels. | No production integration. |
| DIE-06 | Production discovery architecture and intelligent scheduling. | G4 equal-budget production improvement. | Requires G3-C evidence. |

Supporting experimental infrastructure does not close production discovery gaps (DIE-GAP-006/402/406/237).

## 3b. DIE-05B staged status (2026-11-29; status updates only)

No gate is passed or bypassed by this status record. Production discovery gaps remain open (`DIE_01_GAP_REGISTER.md`).

| Stage | Status | Gate | Evidence / boundary |
|---|---|---|---|
| DIE-05A (experimental engine) | **COMPLETE — experimental only** | G3-A experimental readiness; no empirical effectiveness claim | D0/D1/D2 synthetic demonstration, 11/11 mutations rejected; B2/B5 blocked, B7 controlled helper only |
| DIE-05B Stage 1 (performance, integrity, bounded streaming/NRD adapter) | **ENGINEERING READINESS PASS WITH LIMITATIONS — G3-A NOT PASSED** (status correction only) | Final SHA `6526d1fb373019d99c71358bf6b5f86021573a35`, recorded suites and 400/400 `match`/`match_reference` equivalence exist; licensed source and independent labels still required; 1M streaming INCOMPLETE at ~993 rec/s processed | `DIE_05B_DISCOVERY_PERFORMANCE_REPORT.md §7`, `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md`, `docs/validation/DIE_05B_IMPLEMENTATION_REPORT.md` (final results); historical PENDING wording preserved there; no production wiring |
| DIE-05B Stage 2 (owner-authorized acquisition) | **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED** | G3-B source/licence approval not passed | Staged recommendation: free WhoisFreaks daily gTLD NRD sample first (one ≤10k snapshot, $0, 20–30 unseen brands, independent labels, 7-day raw retention); ICANN CZDS secondary only after Stage 1 scalability review. `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md`, `DIE_05B_REAL_OBSERVATION_PILOT_PROTOCOL.md`, `DIE_05B_REAL_OBSERVATION_RESULTS.md` |
| DIE-05B Stage 3 / DIE-05C (comparative real-data evaluation and source selection) | **BOUNDED EXPERIMENTS COMPLETED — NOT GATED** | G3-C with independent labels not met | DNSniffer/WhoisJSON/IPinfo bounded experiments executed and committed at `82f914d8…`; 113 matcher-relevant candidates (not independently validated), 1,248 observed canonical hostnames, 0 overlap; D0/D1/D2 used different schedulers; precision/recall still `UNKNOWN`, never 0 |
| DIE-06 (production discovery architecture) | **DEFERRED** | G4 equal-budget production improvement | Requires G3-C evidence; caps unchanged at 2,000 generated / 8 requests / 250 retained candidates |

## 3c. DIE-05BR documentation status (2026-11-29; status updates only)

No gate is passed or bypassed by this status record. Bounded real-provider experiments are now complete; owner decisions and production rights remain PENDING / UNRESOLVED.

| Item | Status | Gate / boundary | Evidence |
|---|---|---|---|
| Provider commercial licensing matrix | **COMPLETE — documentation only** | No provider activated; `UNRESOLVED` rights block the named activity | `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md` |
| Real-provider evaluation | **BOUNDED EXPERIMENTS COMPLETE — not gated** | Results by other agents, committed at `82f914d8…`; display/derived/retention rights (OD-01) unresolved; no production activation | `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5` |
| Incremental intelligence results | **MEASURED WITHOUT LABELS — coverage only** | 1,248 observed canonical hostnames absent from generation, 0 overlap, 113 matcher-relevant candidates; no independent labels, so precision/recall `UNKNOWN` | `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6` |
| Provider permission architecture / DIE-07 handoff | **PROPOSED — not implemented for production** | Experimental adapters/artifacts committed; offline-by-default and fail-closed policy only; no production wiring | `DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md §6` |
| WhoisFreaks | **DEFERRED — credits 0, licensing insufficient** | No account, key, credit, sample or agreement | `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §4` (OD-06) |
| Google Web Risk | **EXCLUDED** | No entitlement asserted | same matrix §2 |
| G3-B / G3-C / G4 | **PENDING / DEFERRED** | Licensed source and independently labelled incremental coverage still required; bounded experiments are not a gate pass | `docs/validation/DIE_05BR_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json` |

## 4. Provisional targets (not approved industry standards)

At least 60% held-out recall, at least 50% precision in the highest-risk tier, and 1–2 false high-priority alerts per brand per day. Each requires an explicit denominator, population definition and business context from DIE-02 before use. Production scoring must not be tuned against these numbers before the benchmark exists.

## 5. Preserve / redesign / postpone

- **Preserve:** FastAPI/FastAPI lifespan, RLS tenant model, HMAC domain ownership verification, db_safety.py boundary, bounded secure HTTP fetch, Playwright sandbox, evidence-aware assessment concepts, existing provenance schema concepts, CI workflows, single-worker deployment manifest.
- **Substantial redesign:** discovery boundary (generation is one input, not the discovery limit), evidence contracts and temporal storage, dual scoring model unification after calibration, clustering edge semantics.
- **Incremental improvement:** normalization/PSL versioning, budget scheduler to use cached evidence before lexical truncation, inspection placement relative to the eligibility gate, screenshot service routing, stale/missing-value semantics.
- **Postpone:** automated takedown, continuous monitoring claims, graph database, broad feed ingestion without licensing, new permutation algorithms until held-out evidence justifies them.


## 3d. DIE-07A implementation status (2026-11-29)

Enrichment foundation implemented in production paths; provider capabilities remain disabled by default and no new live provider requests were made. This is not a gate pass and does not close independent discovery or empirical effectiveness gaps.

| Item | Status | Boundary | Evidence |
|---|---|---|---|
| Native DNS/RDAP/TLS improvements | **IMPLEMENTED** | Controlled fixtures; extended DNS collection is opt-in and bounded | `DIE_07A_NATIVE_INTELLIGENCE_IMPROVEMENTS.md` |
| Infrastructure semantic corrections | **IMPLEMENTED** | Legacy fields preserved and marked unverified; historical data untouched | `DIE_07A_EVIDENCE_PROJECTION_MATRIX.md` |
| IPinfo Lite adapter | **READY FOR AUTHORIZED VALIDATION - DEFAULT OFF** | Owner authorization plus explicit enablement required | `DIE_07A_PROVIDER_INTEGRATION_REPORT.md` |
| WhoisJSON fallback | **IMPLEMENTED - LIVE BLOCKED** | Durable quota migration not authorized | same report |
| Provider policy enforcement | **IMPLEMENTED** | Eleven downstream operations fail closed | `docs/security/DIE_07A_PROVIDER_POLICY_ENFORCEMENT_REPORT.md` |
| G3-B / G3-C / G4 | **PENDING** | Licensed source, owner decisions and independent labels required | `docs/validation/DIE_07A_IMPLEMENTATION_REPORT.md` |

## 3e. DIE-07B status (2026-11-29; status updates only)

No gate is passed or bypassed by this record. The owner-specified consolidated sequence (DIE-01 audit … DIE-16 acceptance pilot), its superseded-terminology mapping and the preserved historical gate definitions are recorded in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §§1–3`; §2 of this roadmap remains the historical checkpoint table and is not replaced here.

| Item | Status | Boundary | Evidence |
|---|---|---|---|
| Durable restart-safe provider quota | **IMPLEMENTED — DEFAULT DISABLED; VERIFIED ON DISPOSABLE PG** | Migration `0012_provider_accounting` + `core/provider_accounting.py`; downgrade to 0011 then upgrade head, 9/9 DB tests and 46 combined DB tests; replica behaviour NOT MEASURED; no live request | `docs/intelligence/benchmarks/artifacts/die07b_validation.json`, `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md §3` (corrects stale NOT VERIFIED wording) |
| Progressive collection (DNS/RDAP/TLS) | **PARTIALLY REMEDIATED** | `ProgressivePolicy` + per-request `BudgetLedger` implemented, all opt-ins default-off; no measured effectiveness | `docs/intelligence/DIE_07B_OPERATIONAL_ENRICHMENT_REPORT.md §2` |
| Adapter integration into resolver/evidence path | **IMPLEMENTED — DEFAULT DISABLED** | Injected callback and nine-condition activation gate; owner authorization and explicit enablement required; no live transport | `docs/intelligence/DIE_07B_OPERATIONAL_ENRICHMENT_REPORT.md §3` |
| Provider governance / sink enforcement | **IMPLEMENTED — DEFAULT DISABLED** | Eleven downstream cells plus `enforce_sink`/`require_sink` call sites; provenance-based identity; external AI denied | `docs/security/DIE_07B_PROVIDER_SECURITY_VALIDATION.md §2` |
| Live provider validation | **BLOCKED — 0 requests** | No owner authorization for an exact population; one consolidated approval request pending; no provider active | `docs/validation/DIE_07B_IMPLEMENTATION_REPORT.md §6` |
| Empirical detection effectiveness / independent discovery licensing / evaluation gaps | **OPEN** | Not closed by DIE-07B; precision/recall UNKNOWN; G3-B/C/G4 not passed | `DIE_01_GAP_REGISTER.md` DIE-07B annotations |
| Collection performance (DIE-07B runtime) | **MEASURED — CONTROLLED SYNTHETIC ONLY** | `die07b_performance.json`: 10 scenarios × 2 profiles, synthetic fixtures, fixed latencies, 0 live requests; production timing/contention still NOT MEASURED; clean post-fix DB measurements 9/9, 46, 2/2 + 1/1; no clean post-fix CI result recorded | `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md §§2,4–5` (JSON authoritative; markdown timings stale) |
| DIE-07C operational closure | **DOCUMENTATION CLOSED — NO GATE PASS** | Live validation BLOCKED — 0 requests; one consolidated approval request pending; empirical and independent-discovery gaps OPEN | `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`, `docs/security/DIE_07C_ACCOUNTING_AND_PROVIDER_SECURITY_REPORT.md` |

## 3f. DIE-05C status (2026-11-29; status-only updates, no gate pass)

Status-only correction following documentary closure of DIE-07C. Historical gate meanings in §§2–3 and `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3` are preserved verbatim; the consolidated interpretation below does not redefine them. G4 production promotion is **owned by DIE-06** and is **not passed by DIE-05C**. Documentation baseline `379eaacf…`; final SHA / tests / CI pending from parent (see `docs/validation/DIE_05C_IMPLEMENTATION_REPORT.md`).

| Item | Status | Gate / boundary | Evidence |
|---|---|---|---|
| Comparative discovery results | **DOCUMENTED — NO SELECTION, NOT GATED** | 0 of 15 sources resolved for the target use; 0 independent labels / 20–30 held-out brands; 0 equal-budget labelled arms; 0 live requests. G3-B/C/G4 not passed. | `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md` |
| Source qualification (G3-B) | **OPEN — NO SELECTION** | Independent pass assessed 15 sources / 17 dimensions; 0 have all dimensions resolved for the target use. DNSniffer OD-01, WhoisJSON OD-02/03, IPinfo OD-04/05, WhoisFreaks OD-06, plus OD-D1…OD-D7 and B-01…B-15 PENDING. | `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`, `die05c_source_manifest.json`, `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, comparative results §2 |
| Independent label integrity (G3-C prerequisite) | **BLOCKED / NOT ESTABLISHED** | Benchmark population BLOCKED / NOT ESTABLISHED; 0 labels / 20–30 unseen brands; partitions `NOT_INSTANTIATED_NO_POPULATION`; leakage checks `NOT_RUN` with 0 records / 0 partitions / 0 datasets; salt `die05c-v1` UNFROZEN; Zenodo 8041387 and PhreshPhish v1.0.1 are regression only. `independently_validated_relevance` is a misnomer for matcher-relevance counts. | `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json`, comparative results §3 |
| Comparative experiment artifacts | **SYNTHETIC-CONTROLLED RESULTS — NOT GATED, NOT PRODUCTION** | Frozen config SHA `b64b247e6…`; identical budgets, source-neutral M4 ranking, K=8 production-relevant (K=20/50/100/250 diagnostic only); 0 live requests, no Neon, no provider activation, no production change. Measured synthetic coverage/volume only: D0 2,001 entities, D1 1,557, overlap 18/3,540 (Jaccard 0.00508), D2−D0 / D2−D1 matched 1,032 / 802, displacement at K=8 6/8; all label-dependent metrics UNKNOWN (`independent_labels_blocked`); performance local-only, extrapolation NOT_PERFORMED. `die05c_source_selection.json`: NO_SELECTION, G3-B/C/G4 NOT_PASSED. | `die05c_frozen_config.json`, `die05c_candidate_funnel.json`, `die05c_per_brand_metrics.json`, `die05c_source_ablations.json`, `die05c_scheduler_ablations.json`, `die05c_performance.json`, `die05c_source_selection.json`, `die05c_correction_record.json` (DIE-07C artifact qualifications DIE05C-C1…C6); comparative results §4; DIE-06 handoff §9 |
| Bounded real-provider coverage | **MEASURED WITHOUT LABELS — coverage only** | 1,250 records → 1,248 unique canonical hostnames; U = 1,248 / 1,248 observed-and-not-generated; O = 0 / 1,248; 113 matcher-relevant candidates / 1,248 (M1–M4, not independent labels); 1,251 emitted observations / 1,250 records (one extra unit, cause UNRESOLVED). | `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, comparative results §4 |
| Empirical maliciousness accuracy | **UNKNOWN — NO CLAIM** | Labelled true positives 0 / 0 independent threat labels; precision/recall, cost per labelled true positive, novel-brand count and false-positive burden UNKNOWN, never 0. `NO_THREAT_VERDICT` ≠ benign. | comparative results §4, §7 |
| DIE-06 research handoff | **RESEARCH HANDOFF — NOT A PROMOTION** | Conditional sources only, exact permitted use, default-off adapters, unchanged caps (2,000/8/250/20/20), replica NOT MEASURED, live validation BLOCKED — 0 requests; rollback/feature-disable documented. G4 owned by DIE-06. | `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md` |
| Empirical discovery / effectiveness gaps | **OPEN** | DIE-GAP-006/237/402/406/416 and DIE-GAP-400/414/415 remain open; DIE-06 promotion deferred on G3-B/C/G4. | `DIE_01_GAP_REGISTER.md` DIE-05C annotations |

## 3g. DIE-05D status (2026-11-29; status-only; no gate pass)

Status-only insertion following documentary closure of DIE-05C. Historical gate meanings in §§2–3 and `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3` are preserved verbatim. Final SHA / tests / CI were verified by the parent on the final integrated SHA and are recorded in the parent's final owner response (see `docs/validation/DIE_05D_IMPLEMENTATION_REPORT.md`). DIE-06 owns G4 and is **not** promoted by DIE-05D.

| Item | Status | Gate / boundary | Evidence |
|---|---|---|---|
| Frozen inputs | **FROZEN — READ DIRECTLY** | 1 WhoisDS free domain-only NRD snapshot (2026-11-28, 70,000 domains, no WHOIS), ≤100,000 records / ≤100 MiB / 5 real research brands / $0 / 7-day raw retention / 0 site visits / 0 enrichment calls; brand profiles SHA `eef81057…`, acquisition manifest SHA `4236219d…`. DIE-05C synthetic reference corpus has **6** frozen profiles (`b64b247e6…`), not 3. | `die05d_acquisition_manifest.json`, `die05d_brand_profiles.json`, `die05c_frozen_config.json` |
| Exact WhoisDS permission | **INTERNAL RESEARCH MAY QUALIFY — COMMERCIAL ACTIVATION BLOCKED** | Explicit "may be reused, including for commercial purposes" clause; ToS "NO REDISTRIBUTION"; customer display, customer-facing reports and persistent derived findings `UNRESOLVED_BLOCKED`; raw redistribution `PROHIBITED`; retention-window inconsistency unresolved (OD-D1). No authorizations granted (0 of OD-D1…OD-D7 and B-01…B-15). | `DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md §1`; `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md §3` |
| L1 discovery coverage | **MEASURABLE FROM REAL OBSERVATIONS — AWAITING ARTIFACT RE-READ** | Source-layer counts with explicit denominators; no synthetic value substituted; canonical hostnames (1,248 / 1,250 in DIE-05C) are not ranking-depth results; per-brand 8-slot production budget, not a global 8-slot budget. | `DIE_05D_ANNOTATION_PROTOCOL.md §§2–3` |
| L2 brand association | **AWAITING_HUMAN_ANNOTATION** | 0 annotation records / 5 frozen brands; annotator identity and adjudication rule required; matcher relevance is not a label. | `DIE_05D_ANNOTATION_PROTOCOL.md §4` |
| L3 threat detection | **BLOCKED — NO INDEPENDENT LABELS** | 0 / 0 independent threat labels; precision/recall `UNKNOWN`, never 0; `NO_THREAT_VERDICT` ≠ benign. | `DIE_05D_ANNOTATION_PROTOCOL.md §5` |
| L4 customer protection | **BLOCKED — NO OWNERSHIP INVENTORY AND NO DISPLAY RIGHT** | Owner-signed inventory 0 / 1; customer display and persistent-derived rights unresolved; no product effectiveness claim. | `DIE_05D_ANNOTATION_PROTOCOL.md §6` |
| G3-B / G3-C / G4 | **NOT PASSED / LIKELY NOT PASSED / NOT PASSED BY DIE-05D** | G3-C pass requires independent labels **and** equal per-brand budgets (0 labels, 0 labelled arms); G4 owned by DIE-06; DIE-06 promotion DEFERRED. | `DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md §5` |
| DIE-05C discrepancy corrections | **SCOPED — HISTORICAL ARTIFACTS PRESERVED** | Six synthetic brands (not 3); per-brand 8-slot budget; hostname counts not tied to K; source-neutral M4 is an offline control, not the production scheduler; browser E2E execution evidence exists (`PASSED` artifact + JS-error classifier) subject to preserved DIE05C-C6 qualification. | `DIE_05D_IMPLEMENTATION_REPORT.md §4` |
| Empirical discovery / effectiveness gaps | **OPEN** | DIE-GAP-006/237/402/406/416 and DIE-GAP-400/414/415 not closed. | `DIE_01_GAP_REGISTER.md` DIE-05D annotations |

## 3h. DIE-08 status (2026-11-29; status-only, no gate pass)

Status-only insertion following DIE-08 visual/behavioural work. The historical §2 checkpoint table (where DIE-08 names the analyst decision lifecycle, now DIE-14) and gate meanings in §§2–3 are preserved; the owner-specified DIE-08 label is visual/behavioural. **Immediate order after DIE-08: DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.** No gate is passed, no empirical/discovery/effectiveness gap is closed, no acquisition or completed human annotation is created, and G3-B/C/G4 remain not passed. Final SHA, tests and CI were verified by the parent on the final integrated SHA; exact values are recorded in the parent's final owner response (see `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`).

| Item | Status | Gate / boundary | Evidence |
|---|---|---|---|
| Local visual engine | **IMPLEMENTED — CONTROLLED, OPT-IN / DEFAULT-OFF** | Pillow-only hashing and exact SHA-256/DOM-signature comparison; per-method algorithm identity and explicit `UNAVAILABLE`/`BLOCKED`/`FAILED` states; no network, no HTML/JS execution, no scoring credit, no native OCR binary. | `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md`, `core/visual/` |
| Synthetic Brand-DNA removal / reference identity | **IMPLEMENTED — CONTROLLED** | Hash-generated `logo_match`/`visual_match`/`login_form` and invented matched phrases removed from live envelopes; retained legacy fields null and `NOT COLLECTED`; `similarity_pct` relabelled as lexical. Reference profiles are process-local identity/version seams, not durable assets. | `core/intel.py`, `core/visual/reference.py`, `frontend/src/lib/presentation.ts` |
| Inspection and evidence integration | **IMPLEMENTED — CONTROLLED** | Passive form/destination semantics, bounded favicon observation (default off), page/console errors, main HTTP status and render-stability observation; converted to URL-scoped, inconclusive, credit-free evidence with shared-source correlation. Not field-validated. | `core/inspection/`, `core/intelligence/adapters.py`, `DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md` |
| Controlled visual benchmark / browser E2E | **SYNTHETIC-CONTROLLED ONLY — NOT PRODUCTION, NOT GATED** | Controlled transformations with explicit denominators; browser E2E `PASSED` 13/13 on local fixtures, 0 live requests; precision/recall on real phishing **NOT MEASURED**; no live site visits, provider calls or independent labels. Controlled similarity does **not** establish real-world phishing detection. | `DIE_08_CONTROLLED_VISUAL_BENCHMARK.md`, `die08_browser_e2e.json` |
| Durable screenshots / content-addressed dedup / reference history / retention / temporal visual change / cross-restart availability | **DEFERRED — DIE-09 HANDOFF** | Screenshots remain process-local and references break after restart/replica; no migration, blob store, version history or retention policy was introduced. | `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md §DIE-09 handoff`, `DIE_01_GAP_REGISTER.md` (003, 225, 408) |
| OCR and other unsuitable technologies | **OMITTED — DOCUMENTED** | No OCR binary, trained models or native libraries selected; OCR is an injectable seam reporting `UNAVAILABLE`; logo crop and remote favicon fetch are not performed. | `core/visual/ocr.py`, `DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md` |
| Empirical detection / independent discovery / gates | **OPEN / UNCHANGED** | DIE-GAP-006/237/402/406/416 and 400/414/415 remain open; 0 independent threat labels; DIE-06 promotion DEFERRED; G3-B/C/G4 not passed. | `DIE_01_GAP_REGISTER.md` DIE-08 annotations |

## 3i. DIE-09 status (2026-11-29; status-only, controlled implementation, no gate pass)

Status-only insertion following DIE-09 durable-evidence/temporal work. The historical §2 checkpoint table (where DIE-09 names watchlist/stored diff and DIE-06 names versioned evidence) and the gate meanings in §§2–3 are preserved verbatim; under the owner-specified sequence, DIE-09 is the **temporal evidence** checkpoint and the older watchlist/diff scope belongs to continuous monitoring (DIE-11/12). **Immediate order after DIE-09: DIE-10 → DIE-11 → DIE-12 → DIE-13–16.** No gate is passed, no empirical/discovery/effectiveness gap is closed, no acquisition/provider activation/completed human annotation is created, and G3-B/C/G4 remain not passed. Final SHA, tests and CI were verified by the parent on the final integrated SHA; exact values are recorded in the parent's final owner response (`docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §1`).

| Item | Status | Gate / boundary | Evidence |
|---|---|---|---|
| Durable evidence store | **IMPLEMENTED — CONTROLLED / TENANT-ISOLATED** | Migration `0013_durable_evidence` (down-revision `0012_provider_accounting`): five FORCE-RLS tables, composite tenant FKs, narrow column-level app grants and no application DELETE. PostgreSQL metadata + durable local filesystem bytes behind an abstraction. | `DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md`, `migrations/versions/0013_durable_evidence.py`, `persistence/durable_store.py` |
| Artifact dedup / integrity | **IMPLEMENTED — CONTROLLED** | Exact SHA-256 byte identity and tenant-scoped `(organization_id, sha256)` uniqueness; tenant-keyed uuid5 object identity; atomic writes and digest/length validation on retrieval. Perceptual hashes remain comparison-only, never identity, dedup or risk. | `core/artifacts/storage.py`, `DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md §4` |
| Immutable reference versions / retention | **IMPLEMENTED — CONTROLLED** | Positive integer versions with `IMMUTABLE`/`SUPERSEDED` and no app UPDATE; DRY_RUN/APPLY retention sweeps with 180-day default and audited events; active-reference guard before byte deletion. | `persistence/durable_store.py`, `DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md` |
| Temporal comparison / change outcomes | **IMPLEMENTED — CONTROLLED** | Eight explicit outcomes over DNS/RDAP/TLS/visual/infrastructure/behavioral observations; semantic normalization, PROTEUS-vs-source time separation, authoritative-only removals, idempotent, no score/verdict field. | `core/temporal/`, `tests/test_die09_change_detection.py`, `DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md` |
| Application/history UI | **IMPLEMENTED — CONTROLLED (read-only); BOUNDED FINDING PROJECTION** | Tenant-authenticated `/api/durable/*` history/compare/artifact/reference routes and `durable_evidence` status exist; `app.py` projects a bounded current-outcome `historical_intelligence` summary onto findings, and frontend views use opaque reference tokens and never render unavailable/expired/stale/conflicted states as safe or as removals. Full multi-investigation finding history/visual/reference views are not populated; unavailable groups show `NOT COLLECTED`. | `persistence/routes.py`, `app.py`, `frontend/src/lib/presentation.ts`, `frontend/tests/die09-history.test.mjs`, `DIE_09_IMPLEMENTATION_REPORT.md §5` |
| Storage/performance, restart and browser E2E | **CONTROLLED / LOCAL; RESTART/BROWSER ARTIFACTS `FAILED` AT FINALIZATION, EARLIER RUNS `PARTIAL`/`NOT_RUN` — SEE IMPLEMENTATION REPORT §4** | Disposable-PG storage/dedup, migration/RLS, retention, replay and reference-version measurements are `MEASURED`, including store-level cross-process byte retrieval and tenant denial; final restart/browser artifacts record `FAILED` (`backend not ready`, uvicorn app-import error, 0 steps/checks), while earlier harness runs observed during verification were `PARTIAL` with screenshot/reference/history steps `UNAVAILABLE`. No restart or browser PASS, multi-replica, host-loss, production or deployment claim. | `docs/intelligence/benchmarks/artifacts/die09_*.json`, `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §4` |
| Empirical detection / independent discovery / gates | **OPEN / UNCHANGED** | DIE-GAP-006/237/402/406/416 and 400/414/415 remain open; 0 independent threat labels; no new scoring weights; DIE-06 promotion DEFERRED; G3-B/C/G4 not passed. | `DIE_01_GAP_REGISTER.md` DIE-09 annotations |
