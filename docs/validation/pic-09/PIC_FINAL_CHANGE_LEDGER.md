# PIC-01–09 Final Change Ledger

| Checkpoint | Revision | Production changes | Headline measurement |
|---|---|---|---|
| PIC-01 | `bc3c5dd1` | none (diagnostic `evaluation/pic01_baseline.py`) | Dev baseline reproduced exactly; budget-8 starvation quantified (2/80) |
| PIC-02 | `14b955be` | `core/scoring.py`, `core/analysis/risk.py`: existence signals → 0 pts | Elevated negatives 11/26 → 1/26 (dev); positives 30→28/43; emission unchanged |
| PIC-03 | `828accf5` | none (data: `evaluation/pic03_*`, acquired train subset untracked) | 406 brand-eligible train records; FPR/precision NOT EVALUABLE (0 benign-with-target) |
| PIC-04 | `4b6774af` | `core/providers/whoisjson.py`: SUBJECT_MISMATCH rejection; normalized timestamp storage | Contract probes 6/9 → 9/9 |
| PIC-05 | `c5fd7db7` | `core/temporal/change.py`: out-of-order → INCOMPARABLE; monitoring test head; DIE-09C hash regen | Replay 11/12 → 12/12; durable+restart proven on disposable PG |
| PIC-06 | `f53c71ea` | `core/intelligence/adapters.py`: fake-OCR fencing to FIXTURE | Synthetic corpus 16/17 → 17/17 |
| PIC-07 | `3a73b58d` | `conflicts.py`/`evidence.py`: scope caching + independence bucketing | 500-record workload 5,578.78 → 250.6 ms median (22.3×) |
| PIC-08 | `bbf0f709` | `core/ai_context.py`: newest-first ordering; test doubles/env isolation | Corpus 26/27 (ordering) → 27/27 |
| PIC-09 | (this commit) | `core/ai_validation.py`: 4 new forbidden-conclusion rules + uncited-definitive check; `core/ai_context.py`: exact-duplicate dedup + invalid-timestamp ordering; test doubles (rate-limit) | Schema-valid counterexamples: 4 bad flagged / 4 controls accepted; held-out frozen eval reproduced (budget-8 0/40) |

All PIC commits are linear ancestors of PIC-09 HEAD (verified
`git merge-base --is-ancestor` for each). No production provider was
activated, no budget/generation/scheduling changed at any checkpoint.
