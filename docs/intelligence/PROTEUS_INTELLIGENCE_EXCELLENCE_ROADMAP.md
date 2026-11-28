# PROTEUS Detection & Intelligence Excellence Roadmap

Status: proposed planning baseline per owner direction. DIE-02 is the only active checkpoint. No later checkpoint is authorized by this document. All promotion gates remain in force.

## 1. Operating principle

Measurement precedes change. Each checkpoint is accepted only by the DIE-02 benchmark suites named in its gate. **E** = experiment only (no production detection change). **P** = production change requiring separate owner approval. A failed gate returns the checkpoint to E.

## 2. Phase I — Measurement and correctness

| ID | Objective | Depends on | Benchmark suites determining success | Gate |
|---|---|---|---|---|
| DIE-01 | Comprehensive intelligence audit; capability/gap register; historical baseline. | — | B1 historical reproduction, B8 funnel mapping | COMPLETE WITH LIMITATIONS |
| DIE-02 | Permanent scientific benchmark infrastructure, frozen datasets, leakage controls, offline replay, budget-aware baseline. | DIE-01 | All ten suites at infrastructure level; empirical subset only where data exists | **G0**: infrastructure PASS + scope-specific scientific status |
| DIE-03 | Evidence contracts and canonical domain identity: typed observation outcomes, versioned normalization, PSL/Unicode data governance. | DIE-02 | B3, B4, B10 | **G1**: identity/evidence contract stable, no cross-layer drift |
| DIE-04 | Critical pipeline integrity and ownership integration: inspection before eligibility, live infrastructure promotion, ownership gate, screenshot routing. | DIE-03 | B4, B7, B8 | **G2**: no generated-only finding presented as observed; zero verified-owned self-accusation |

## 3. Phase II — Detection expansion

| ID | Objective | Depends on | Suites | Gate |
|---|---|---|---|---|
| DIE-05 | Independent discovery experiments: licensed observation sources; unique contribution over generation. | DIE-03, DIE-04 | B2, B9 | **G3**: genuine independent observation and incremental coverage measured under license |
| DIE-06 | Production discovery architecture and intelligent scheduling: replace lexical top-N-only selection; evidence-aware budget allocation. | DIE-05, DIE-04 | B1, B6, B8, B9 | **G4**: equal-budget improvement, no workload regression |
| DIE-07 | Deep DNS, RDAP, TLS and infrastructure intelligence: CNAME/SOA/RCODE/TTL, failure semantics, freshness, observed-discarded fields. | DIE-03 | B4, B10 | **G5**: evidence correctness and completeness improve without fabricated values |
| DIE-08 | Advanced website, visual and behavioral intelligence: real status/errors, visual similarity, controlled impersonation fixtures. | DIE-04, DIE-07 | B3, B4, B5 | **G6**: behavior-backed classification improves, false positives bounded |

## 4. Phase III — Intelligence reliability

| ID | Objective | Depends on | Suites | Gate |
|---|---|---|---|---|
| DIE-09 | Temporal evidence store and durable artifacts: append-only observations, first/last seen, screenshots, replay. | DIE-03, DIE-07 | B4, B10 | **G7**: replay reproduces frozen metrics; stale evidence labelled |
| DIE-10 | Risk scoring unification and calibration: retire parallel scores, probability semantics only where evidenced. | DIE-02, DIE-08, DIE-09 | B5, B6 | **G8**: calibration evidence exists or probability claims removed |
| DIE-11 | Campaign intelligence and evidence-backed correlation: source attribution, time-bounded edges, no common-control overclaim. | DIE-09 | B2, B4, B5 | **G9**: clusters trace to observations; shared hosting does not escalate alone |
| DIE-12 | Continuous monitoring and change detection: watchlist, stored diff, alert dedup, single-worker guard. | DIE-09 | B10, B9 | **G10**: real temporal lead time measured; no duplicate scans per refresh |

## 5. Phase IV — Commercial product

| ID | Objective | Depends on | Suites | Gate |
|---|---|---|---|---|
| DIE-13 | Evidence-grounded AI analyst: provenance-preserving prompts, post-generation validation, injection defenses. | DIE-09, DIE-10 | B4, B5 | **G11**: no AI claim without cited evidence; no action authority |
| DIE-14 | Analyst investigation lifecycle: status, notes, assignment, append-only audit, reopen. | DIE-04 | B7, B8 | **G12**: cross-tenant denial, immutable audit, false-positive capture |
| DIE-15 | Reports, notifications and SOC integration: deterministic report, one opt-in connector, no secret leakage. | DIE-13, DIE-14 | B4, B9 | **G13**: report matches UI evidence; opt-in dispatch only |
| DIE-16 | Competitive acceptance and design-partner pilot. | DIE-10..DIE-15 | B1–B10 | **G14**: provisional targets met with explicit denominators; PMF evidence |

## 6. Provisional targets (not approved standards)

Held-out recall ≥60%, highest-risk tier precision ≥50%, and 1–2 false high-priority alerts per brand/day. Each requires a declared target population, entity scope, threat class, detection window, budget, minimum sample size, confidence interval and abstention treatment from DIE-02. They are design-partner hypotheses, not universal industry thresholds, and are not mandatory for intermediate engineering commits.

## 7. Mandatory safety non-regressions

No fabricated evidence; no future-evidence leakage; no cross-tenant leakage; no generated-only entity presented as discovered; no provider outage interpreted as benignness; no synthetic evidence used as real-world detection evidence; no ownership assumption without applicable evidence; no unauthorized network access. Violation blocks promotion regardless of recall.

## 8. Preserve / redesign / postpone

- **Preserve:** FastAPI/RLS tenancy, HMAC domain ownership, `db_safety.py`, bounded secure HTTP, Playwright sandbox, existing evidence-aware concepts, CI, single-worker deployment.
- **Redesign:** discovery boundary, evidence contracts/temporal store, dual scoring unification, clustering semantics, verification scheduling.
- **Incremental:** PSL/Unicode versioning, inspection placement, screenshot routing, missing-value semantics, private-suffix handling.
- **Postpone:** automated takedown, continuous-monitoring claims, graph database, broad feed ingestion without licensing, new permutation algorithms absent held-out evidence.
