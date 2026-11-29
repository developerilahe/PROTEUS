# PROTEUS Detection & Intelligence Excellence Roadmap

Status: proposed. No checkpoint after DIE-01 is authorized by this document. All later work requires owner approval and the promotion gates below.

## 0. Authoritative consolidated sequence (2026-11-29; status-only correction)

This section is authoritative for checkpoint order. The DIE-01…DIE-12 table in §2 and the earlier label mappings in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §§1–3` are retained as historical records; where labels conflict, the owner-specified sequence below applies.

**Immediate order: DIE-07C → DIE-05C → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.**

| Order | Checkpoint | Current status |
|---|---|---|
| 1 | DIE-07C | Operational closure documentation; live validation BLOCKED — 0 requests. See `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`. |
| 2 | DIE-05C | Comparative independent discovery / source selection; no licensed source, independent labels or gated comparison. See `DIE_05C_RESUMPTION_HANDOFF.md`. |
| 3 | DIE-06 | Production independent discovery/scheduling — DEFERRED; promotion gated on licensing (G3-B), independently labelled incremental coverage (G3-C) and measured equal-budget value (G4). |
| 4 | DIE-08 | Visual/behavioural — not started. |
| 5 | DIE-09 | Temporal evidence — not started. |
| 6 | DIE-10 | Unified risk/calibration — not started. |
| 7 | DIE-11 | Campaign — not started. |
| 8 | DIE-12 | Continuous monitoring — not started. |
| 9 | DIE-13–16 | Evidence-grounded AI → analyst lifecycle → reports/SOC → acceptance pilot — not started. |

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
