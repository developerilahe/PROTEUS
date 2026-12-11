# PIC-03 — Evaluation Readiness Matrix

Tasks A–F as defined in `evaluation/pic03_data.py:TASK_CONTRACTS` and
`task-eligibility.json`. "Ready" means a usable population with documented
eligibility exists today — not that effectiveness has been measured.

| Task | Population | Eligible (dev-side) | Verdict |
|---|---|---:|---|
| A. Controlled assessment correctness | DEMO-03A development (80) + PIC-02 invariant synthetics | 80 + synthetic checks | **READY** (pre-existing, preserved) |
| B. Historical evidence interpretation | PhreshPhish train subset (1,000 inert records, 2024-07-04→2025-09-08) | 1,000 converted; 406 brand-conditioned eligible | **READY for eligibility/availability measurement** (new in PIC-03) |
| C. Brand attribution | PhreshPhish phish-with-target | 406 train (51 distinct target brands); 453 test held-out frozen | **POPULATION ACQUIRED**; no attribution-accuracy evaluation run (deferred to a frozen PIC-04+ protocol) |
| D. Archived visual evidence | — | 0 | **NOT READY** — Phish360 license blocker (see register); no screenshots held |
| E. Generic phishing classification research | LegitPhish V2 (101,219), PhiUSIIL V2 (235,795) | n/a (external research only) | **REGISTERED ONLY** — deliberately not wired into PROTEUS pipeline; no classifier built |
| F. Evidence availability & uncertainty | PhreshPhish adapter populations + DEMO-03A abstention classes | 1,000 train (594 abstained w/ reason) + DEMO-03A dev | **READY** |

Negative-class statement (unchanged, now re-verified on the new train subset):
no dataset held contains a legitimate population with independently supported
brand context — PhreshPhish benign records have **0** source-provided targets
in both train subset (0/594) and test shard (0/547) — so brand-conditioned
precision/FPR/specificity remain **NOT EVALUABLE**. PIC-03 does not calculate
them.

Integrity headline (details in `partition-integrity.json`): train-subset vs
test-shard sha256 overlap 0, URL overlap 0; registrable-domain overlap 55 and
target-brand overlap 16 flagged as related-family risk; upstream split is
temporal (boundary 2025-09-08). Within-dataset duplicate URLs: LegitPhish 346,
PhiUSIIL 425, PhreshPhish subsets 0; conflicting-label URLs 0 everywhere.
