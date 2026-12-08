# PEEP Master Roadmap

## Current research checkpoint: PEEP-04 (acceptance entry FAIL)

PEEP-02 ENGINEERING: **CLOSED WITH LIMITATIONS** (HCD4/HCD5 delivered; exact-SHA
CI green; five-brand browser acceptance PASS).
PEEP-02 EMPIRICAL DISCOVERY EFFECTIVENESS: **PENDING INDEPENDENT PROSPECTIVE
VALIDATION** (zero independent corroboration, zero human decisions).
PEEP-03 multimodal detection effectiveness is **IN PROGRESS**. G3-B/G3-C/G4
definitions and unpassed status are preserved; no promotion or deployment.

## Checkpoints

| ID | Name | Status | Dependencies |
|---|---|---|---|
| PEEP-01 | Independent benchmark construction | PARTIALLY IMPLEMENTED (2026-12-08 closure reconciliation; acquisition blocked) | DIE-16A engineering acceptance |
| PEEP-02 | Discovery effectiveness | ENGINEERING CLOSED WITH LIMITATIONS; empirical effectiveness pending independent prospective validation | PEEP-01 |
| PEEP-02-HCD5 | Technical-evidence verification | DELIVERED | PEEP-02 |
| PEEP-03 | Multimodal detection effectiveness | PARTIALLY IMPLEMENTED (2026-12-08 closure reconciliation; empirical targets unmet) | PEEP-01, PEEP-02 engineering closure |
| PEEP-04 | Detection intelligence, multimodal fusion and empirical optimization | Engineering delivered with limitations; implementation exact-SHA CI green; acceptance entry FAIL | PEEP-03 corrected measurements |
| PEEP-05 | Actual AI analyst effectiveness | PEEP-05E hardening PASS WITH LIMITATIONS; PEEP-05F engineering PASS WITH LIMITATIONS, human evaluation package READY, human effectiveness PENDING; additional live inference separately approved | PEEP-03, separately approved budget |
| PEEP-06 | End-to-end effectiveness | Engineering PASS WITH LIMITATIONS; capstone demo READY WITH LIMITATIONS; live AI compatibility PENDING; 17/17 controlled browser scenarios PASS; 3,043 backend / 154 frontend tests pass | PEEP-05 |

DIE-16D operational readiness and DIE-16E commercial acceptance remain subsequent.
Engineering acceptance from DIE-16A is preserved. PEEP-04 includes the owner's
explicitly approved restoration of accepted production scoring; no experimental
scoring promotion or deployment.

PEEP-06 engineering acceptance: **PASS WITH LIMITATIONS** (2026-12-08). The real
browser report-creation gap is fixed; all 17 mandatory scenarios pass in the
controlled disposable environment; no open P0/P1 defects. Live AI/provider
compatibility, human operational effectiveness and commercial readiness remain
separately PENDING/NOT ESTABLISHED. See
[the PEEP-06 report](reports/PEEP_06_COMPLETE_PLATFORM_ACCEPTANCE_REPORT.md).

## Roadmap closure reconciliation — 2026-12-08

Status-only reconciliation against the CP, DIE and PEEP acceptance record at
`1a6d65f9b590004df23f64b223755ee26a3fb732`. Decision:
**ENGINEERING ROADMAP COMPLETE WITH LIMITATIONS**. All authorized engineering
checkpoints are implemented and dispositioned; no Category A engineering blocker
remains. DIE-06 remains deferred by G3-B/C/G4, and DIE-16D/E remain operational
and commercial stages, not engineering work.

This does **not** retroactively accept PEEP-01, PEEP-03 or PEEP-04; those remain
PARTIALLY IMPLEMENTED with their empirical targets unmet. PEEP-02 engineering
remains accepted with limitations while empirical discovery effectiveness stays
pending. Live AI/provider compatibility, human effectiveness and commercial
readiness remain pending/not established.

See [master closure report](../validation/PROTEUS_MASTER_ROADMAP_CLOSURE_REPORT.md),
[stage closure matrix](../validation/PROTEUS_MASTER_STAGE_CLOSURE_MATRIX.md),
[remaining requirements](../validation/PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md)
and [final operational roadmap](../validation/PROTEUS_FINAL_OPERATIONAL_ROADMAP.md).

## Acceptance gates

- PEEP-01: actual acquisition attempts, verified usable data where available, benchmark construction, working validation infrastructure, committed documentation.
- PEEP-02: independently labelled incremental discovery value under equal budgets.
- PEEP-03: empirical multimodal detection metrics with confidence intervals.
- PEEP-04: calibration and experimental improvement validated on untouched test data.
- PEEP-05: real model grounding, factual consistency, citations, uncertainty, security.
- PEEP-06: monitoring, alert quality, discovery latency, analyst workload, investigation outcomes.

## Current status

PEEP-01: PARTIALLY IMPLEMENTED (closure reconciliation, 2026-12-08). 1 qualifying dataset acquired (PhreshPhish, 1,000 rows, 453 phish / 547 benign). 0 qualifying independent datasets for discovery. 0 human-reviewed annotations. Evaluation infrastructure: existing `evaluation/` components reused. New PEEP-specific tests not yet implemented.

PEEP-02: engineering closed with limitations; empirical discovery effectiveness pending independent prospective validation. PEEP-02-HCD5 delivered. PEEP-03: actual detectors executed on eligible offline data; empirical baseline established but below all PEEP-04 research objectives; M5/M6 unavailable and M7/M8 classification NOT COMPUTABLE. No promotion.
