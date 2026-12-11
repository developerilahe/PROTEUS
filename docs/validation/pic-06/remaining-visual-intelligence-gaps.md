# PIC-06 — Remaining Visual Intelligence Gaps

1. **No independent visual evaluation population.** Historical FV1 top-1
   (66.99%, n=306 holdout) rests on Phish360-derived data that is not held
   locally and whose licensing remains unresolved (PIC-03). PIC-06 measured
   controlled correctness on synthetic fictional-brand images only; no
   top-1/top-3/FPR claims are made for real-world performance.
2. **No production independent brand attribution.** `core/visual` compares
   against one tenant-selected monitored reference (brand-conditioned).
   The PEEP FV1 top-1 attribution research code is not wired into the
   production assessment pipeline; promoting it would need its own
   checkpoint with a licensed population.
3. **OCR is seam-only.** No OCR binary/dependency is selected (by design,
   `core/visual/ocr.py`); real OCR would need a dependency/licensing
   decision. The test-only fake engine is now fenced at the evidence
   adapter (FIXTURE provenance) so it can never pose as live OCR.
4. **Logo detection absent:** logo method is explicitly UNAVAILABLE
   (no crop/object detection). Favicon comparison exists only in the
   orchestrator against caller-supplied bytes + reference asset.
5. **No reference assets held:** registry starts empty; durable,
   licensed brand reference assets (with per-asset provenance/permission)
   do not exist yet. Evaluation images must never double as references.
6. **No brand-conditioned legitimate population** (PIC-03 residual):
   legitimate known-brand visual performance is not computable; FPR 5.70%
   (detector, n=970 dev) and visual top-1 (n=306 holdout) are different
   populations/targets and must not be conflated.
7. **Hosted historical fixture ingestion** remains a separate release task
   (PIC-05 residual). Equal-timestamp conflict handling in temporal
   comparison also remains a follow-up (PIC-05 guard covers strictly
   out-of-order only).
