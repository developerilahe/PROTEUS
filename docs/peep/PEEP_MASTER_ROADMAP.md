# PEEP Master Roadmap

## Checkpoints

| ID | Name | Status | Dependencies |
|---|---|---|---|
| PEEP-01 | Independent benchmark construction | In progress | DIE-16A engineering acceptance |
| PEEP-02 | Discovery effectiveness | Not started | PEEP-01 |
| PEEP-03 | Multimodal detection effectiveness | Not started | PEEP-01 |
| PEEP-04 | Experimental assessment improvement and calibration | Not started | PEEP-03 |
| PEEP-05 | Actual AI analyst effectiveness | Not started | PEEP-03, separately approved budget |
| PEEP-06 | End-to-end effectiveness | Not started | PEEP-02, PEEP-03 |

DIE-16D operational readiness and DIE-16E commercial acceptance remain subsequent.
Engineering acceptance from DIE-16A is preserved. No production scoring, discovery or deployment changes during PEEP.

## Acceptance gates

- PEEP-01: actual acquisition attempts, verified usable data where available, benchmark construction, working validation infrastructure, committed documentation.
- PEEP-02: independently labelled incremental discovery value under equal budgets.
- PEEP-03: empirical multimodal detection metrics with confidence intervals.
- PEEP-04: calibration and experimental improvement validated on untouched test data.
- PEEP-05: real model grounding, factual consistency, citations, uncertainty, security.
- PEEP-06: monitoring, alert quality, discovery latency, analyst workload, investigation outcomes.

## Current status

PEEP-01: In progress. 1 qualifying dataset acquired (PhreshPhish, 1,000 rows, 453 phish / 547 benign). 0 qualifying independent datasets for discovery. 0 human-reviewed annotations. Evaluation infrastructure: existing `evaluation/` components reused. New PEEP-specific tests not yet implemented.
