# PEEP-04R-C-VISUAL — Visual Intelligence and Full Multimodal Integration

**Baseline:** `658e9282a8f927ec9aee61818208a968433c3ac6`
**Boundary:** development-only. Publisher test screenshots were not opened; PWD2016 and CGO3 acceptance cohorts remain sealed. Production scoring is unchanged.

## A. Dataset qualification

The Kaggle distribution contains 10,748 parquet rows and 10,748 PNG/JPEG screenshots in two byte-identical directories. Joining by normalised URL and label to the official Phish360 trainval Parquet matched 7,976 of 7,977 records; one record has no Kaggle counterpart. Label agreement is complete for matched rows.

| Metric | Actual |
|---|---:|
| Kaggle screenshot files | 10,748 |
| `screenshots/` vs `images/` mirror mismatches | 0 (size 0; 100-file hash sample 0) |
| Official trainval rows matched | 7,976 |
| Publisher test rows not used | 2,772 |
| Readable trainval screenshots | 7,971 |
| Corrupt screenshots | 5 |
| Unique trainval screenshots | 7,970 |
| Exact duplicate groups | 1 |
| Fully joined URL+HTML+image trainval rows | 7,976 |
| Phishing / legitimate joined | 3,059 / 4,917 |
| Known phishing brands | 46 |
| Cross-partition exact image overlap | 0 |

The dataset is a Phish360 mirror with screenshots, not a newly independent benchmark. Kaggle licence terms were not separately verified; owner academic access does not establish redistribution or commercial rights. **Usage limitation:** local research only; no raw images, HTML or derived caches are committed. Technical availability and permitted use are documented separately.

## B. Visual effectiveness

Reference galleries used training-partition screenshots only, capped at 12 per brand; calibration set thresholds; validation+holdout were evaluated. Unknown controls were legitimate and unknown-brand pages.

| Method | Population | Top-1 | Top-3 | Unknown rejection |
|---|---:|---:|---:|---:|
| V0 pHash | 917 known / 1,474 controls | 6.00% | 25.95% | 94.30% |
| V1 OCR | 917 known / 1,474 controls | 68.81% | 82.66% | 0.00% |
| V2 CLIP whole | 917 known / 1,474 controls | 45.80% | 78.95% | 96.40% |
| V3 CLIP top reference | 917 known / 1,474 controls | 30.53% | 71.65% | 96.74% |
| V4 CLIP center reference | 917 known / 1,474 controls | 20.83% | 49.95% | 95.52% |
| V5 OCR+CLIP | 917 known / 1,474 controls | 67.83% | 84.84% | 85.55% |

Top-1 counts rejected images as incorrect. CLIP methods measure whole-screenshot or training-derived region similarity, **not logo detection**. The 80% top-1 target: NOT MET (best 67.83%).

## C. Multimodal effectiveness

Identical joined validation+holdout rows; modality thresholds calibrated at 4.5% FPR.

| Configuration | Population | Precision | Recall | FPR | F1 | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| M0 B4 | 2,391 | 67.23% | 82.12% | 24.90% | 0.739 | 80.26% |
| M1 URL | 2,391 | 92.12% | 86.70% | 4.61% | 0.893 | 88.54% |
| M2 HTML | 2,391 | 93.63% | 96.18% | 4.07% | 0.949 | 98.87% |
| M3 Visual | 2,391 | 94.96% | 92.37% | 3.05% | 0.936 | 97.11% |
| M4 URL+HTML | 2,391 | 93.81% | 99.24% | 4.07% | 0.964 | 99.92% |
| M5 URL+visual | 2,391 | 94.52% | 97.82% | 3.53% | 0.961 | 100.00% |
| M6 HTML+visual | 2,391 | 94.01% | 95.86% | 3.80% | 0.949 | 98.87% |
| M7 Full multimodal | 2,391 | 93.72% | 97.71% | 4.07% | 0.957 | 98.87% |
| M8 Modality-aware | 2,391 | 96.34% | 97.49% | 2.31% | 0.969 | 98.45% |

Paired incremental deltas (full minus URL+HTML): M5-M1 F1 +0.050 to +0.088; M6-M2 and M7-M4 confidence intervals include zero. Visual incremental value: positive over URL-only, NOT DEMONSTRATED over URL+HTML.

## D. Generalization and integration

Visual evidence is available only for Phish360; cross-dataset visual generalization is **not claimed**. URL+HTML and missing-visual fallback were previously measured across Phish360 and PhreshPhish development sources; this checkpoint did not reopen those acceptances. Shortcut audit: image-dimension AUC about 0.49-0.50, file-size AUC 0.20-0.26, OCR-length AUC 0.22-0.31; visual-score AUC 0.982-0.994 within Phish360 only. Missing screenshots are reported as `UNAVAILABLE`, never benign.

The frozen experimental wrapper composes B4 with the visual classifier and training-only brand gallery. A controlled real screenshot + HTML passed the interface: brand `UNKNOWN`, visual score `0.364`, multimodal call `PHISH`. One PostgreSQL scheduled cycle completed with real OCR and CLIP runners, investigation/evidence creation, `INITIAL` escalation and visual metadata in durable observations. Production scoring and monitoring policy were not replaced.

## E. Delivery

Model freeze records CLIP checksum `583fd1110a...`, visual model/gallery/fusion checksums, training/eval membership, thresholds, abstention and missing-modality policies. Resources: 5.56 GB screenshots read; 23,913 CLIP vectors, 7,971 OCR records, about 2 CPU-hours, 0 downloads. Tests: 9 visual regression tests, 54 targeted backend tests (9 skipped) and 219 evaluation tests passed. Final SHA and exact-SHA CI are recorded in the delivery message.

- KAGGLE SCREENSHOTS QUALIFIED: **YES (7,971 readable trainval images)**
- FULLY JOINED URL+HTML+IMAGE SAMPLES: **7,976**
- QUALIFIED VISUAL EVALUATION POPULATION: **917 known / 1,474 controls**
- VISUAL TOP-1 ACCURACY: **67.83% (V5, top-3 84.84%)**
- THREE-MODALITY EVALUATION: **EXECUTED**
- VISUAL INCREMENTAL VALUE: **positive over URL-only, NOT DEMONSTRATED over URL+HTML**
- MODALITY-SPECIFIC CALIBRATION: **EXECUTED**
- PHISH360 TEST SCREENSHOTS ACCESSED: **NO**
- PWD2016 ACCEPTANCE PREDICTIONS: **0**
- CGO3 ACCEPTANCE ACCESSED: **NO**
- SHARED NEON ACCESSED: **NO**
- EXTERNAL AI INFERENCE: **0**
- FINANCIAL EXPENDITURE: **$0**
- PRODUCTION SCORING CHANGED: **NO**
- EXACT-SHA CI: **RECORDED IN DELIVERY MESSAGE**
- DEPLOYMENT: **NO**
- PEEP-05 STARTED: **NO**
