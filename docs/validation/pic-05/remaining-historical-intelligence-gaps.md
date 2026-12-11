# PIC-05 — Remaining Historical Intelligence Gaps

1. **No real-world historical observations.** All PIC-05 evidence is
   controlled synthetic replay (12 scenarios) on a disposable DB.
   Operational monitoring readiness is **not** established; automated
   external monitoring remains disabled (by design).
2. **Historical/prospective detection effectiveness: NOT EVALUABLE.**
   Temporal correctness ≠ detection accuracy; no independent corpus with
   historical infrastructure evidence exists (PIC-03 residuals preserved:
   406 eligible positives + 594 missing-brand-context in PhreshPhish train
   subset, no brand-mapped benign population, 55/16 family overlap).
3. **Why prior demo timelines were empty:** demonstration data were saved/
   embedded outputs, not fresh scans ingested through
   `prepare_durable_evidence` into that database. The durable write path in
   `app.py` is additive and failure-isolated; when ingestion goes through
   the supported interface (PIC-05 DB replay), history populates, survives
   restart (new engine/session), and stays tenant-isolated. No presentation
   defect was found; the gap was missing fixture ingestion, not persistence.
4. **Out-of-order guard scope:** the engine now refuses to treat an
   older-timestamped observation as current when both timestamps parse.
   Observations without parseable timestamps keep prior behaviour
   (caller-ordered comparisons still required upstream).
5. **Visual/behavioural temporal comparisons** exist (`compare_visual`,
   `compare_behavioral`) but have no recorded-evidence population in PIC-05
   (Task D blocked since PIC-03).
6. **Case linkage** is validated by the existing DIE-14 DB suite plus the
   MonitoringStore alert-idempotency probe; a full browser alert→case walk
   on provider-shaped data was not run (no activation, synthetic only).
7. **`test_frontend_dossier.py`** still references retired `static/app.js`
   (classified in PIC-04); untouched in PIC-05.
8. **Owner working-tree migration edit** (`0011_domain_ownership.py`
   granting `neondb_owner`) breaks fresh local migrations without a
   `neondb_owner` role; PIC-05 worked around it by creating the role inside
   the disposable container only. The repo file was not modified.
