# PEEP-04R-F — Final Detection Optimization and Robust Generalization

**Baseline:** `2e8379b5237e92680608a36cf04a4d80d6e01eb8`
**Boundary:** development-only. PWD2016 (2,200), CGO3 (1,121) and Phish360 publisher test screenshots were sealed; zero predictions on them. Production scoring unchanged. Selection rule was predeclared in `peep04r_f_protocol.json` before optimization.

## A. Visual recognition

Reconciliation: 7,976 trainval rows matched; 7,971 readable and 5 corrupt. The 2,772 unused Kaggle rows are 2,757 test-only, 14 shared-URL and 1 trainval-duplicate rows; the publisher reports 2,771 test records. None of those screenshots was opened. The gallery uses training-partition **phishing screenshots, not legitimate brand assets**. Legitimate rows have no brand labels and were correctly treated as unknown-brand controls; legitimate known-brand performance is not computable. Validation and holdout remain development-exposed; parameters were fitted on calibration and configurations selected on validation only.

| Method | Population | Top-1 | Top-3 | Unknown rejection |
|---|---:|---:|---:|---:|
| Previous V5 | 917 known / 1,474 controls | 67.83% | 84.84% | 85.55% |
| FV0 previous re-run | same | 50.33% | 85.62% | 96.54% |
| FV1 normalized (selected) | same | 66.99% | 96.08% | 98.98% |
| FV2 alias/exact | same | 55.56% | 96.08% | 99.80% |
| FV3 multi-reference | same | 56.21% | 96.41% | 99.59% |
| FV4 margin open-set | same | 66.01% | 96.08% | 98.98% |
| FV5 gallery quality | same | 64.38% | 93.46% | 98.98% |

FV1 substantially improves top-3 and unknown rejection but **does not reach 80% top-1**. It is retained as an investigation capability, not a promoted detector. Brand ranking is measured on whole screenshots and regions, not logo detection.

## B. Cross-source generalization

| Configuration | Phish360 P/R/FPR | PhreshPhish P/R/FPR | Worst-source FPR | Eligible |
|---|---|---|---:|---|
| G2 combined (prior) | 98.69/89.33/0.64 | 88.41/68.93/5.78 | 5.78% | No |
| G3 source-balanced (prior) | 98.27/89.72/0.85 | 87.16/72.88/6.86 | 6.86% | No |
| G4 shortcut-controlled (prior) | 98.68/88.93/0.64 | 88.72/66.67/5.42 | 5.42% | No |
| G7 normalized context | 97.76/94.89/1.36 | 88.31/79.21/6.72 | 6.72% | No |
| G8 context gate | 97.65/95.00/1.42 | 88.28/79.03/6.72 | 6.72% | No |
| G9 legit safeguard | 97.76/94.89/1.36 | 88.31/79.21/6.72 | 6.72% | No |
| G10 length-reduced | 97.88/95.33/1.29 | 87.24/78.09/7.32 | 7.32% | No |
| G11 down-weighted shortcuts | 97.65/94.89/1.42 | 88.28/79.03/6.72 | 6.72% | No |
| G12 abstaining | 97.76/94.89/1.36 | 88.31/79.21/6.72 | 6.72% | No |

None of the six new configurations met all objectives on both sources; worst-source FPR remained 6.7–7.3%. Normalized/contextual features improved PhreshPhish recall but not FPR. No new URL+HTML model is selected.

## C. Multimodal detection

Exact confusion matrices and abstentions are in `peep04r_f_modality_policy_results.json`.

| Configuration | Precision | Full recall | FPR | F1 | Coverage |
|---|---:|---:|---:|---:|---:|
| M4 URL+HTML | 93.82% | 99.24% | 4.07% | 0.9645 | 99.92% |
| M5 URL+visual | 94.52% | 97.71% | 3.53% | 0.9609 | 99.96% |
| M7 Full multimodal | 93.72% | 97.60% | 4.07% | 0.9562 | 98.83% |
| M8 Modality-aware | 96.34% | 97.39% | 2.31% | 0.9686 | 98.41% |
| FP1 equally conservative URL+HTML | 94.89% | 99.13% | 3.32% | 0.9696 | 100.00% |
| FP2 M5 at equal coverage | 95.41% | 97.39% | 2.92% | 0.9639 | 99.46% |
| FP3 M7 at equal FPR | 95.30% | 97.17% | 2.99% | 0.9622 | 98.83% |

M8’s paired F1 interval versus M4 includes zero. At equivalent coverage or FPR, URL+HTML-only policies match or exceed M8. The gain is attributable to conservative thresholds and abstention, not visual discrimination. Natural HTML absence was zero; controlled removal is reported separately and is not evidence about unreachable sites.

## D. Final decisions

Shortcut perturbations: CLIP brand top-1 changed from 68.00% to 67.33% under half-size resize and JPEG q50, with 91% and 87% prediction agreement; metadata stripping preserved 99.7% agreement. Dimension AUC ≈0.49 and file-size AUC 0.26 indicate weak dimension dependence. Selected configuration: **existing M4 URL+HTML**, retained as a research candidate; **FV1 visual** retained for investigation; **M8** as alternative policy. None is acceptance-ready because visual evidence is Phish360-only and cross-source objectives remain unmet. Product verification passed with real screenshot/HTML evidence, brand candidates, OCR/CLIP, explicit missing-visual abstention, investigation creation and PostgreSQL monitoring; detector version identified. Resources: 6+6+4 bounded configurations, no new data/models, $0. Tests: 8 new, 54 targeted backend (9 skipped), 219 evaluation passed. Final SHA and CI are in the delivery message.

- VISUAL TOP-1 ≥80%: **NO (66.99%)**
- UNKNOWN REJECTION OBJECTIVE: **MET (98.98%)**
- CROSS-SOURCE PRECISION OBJECTIVE: **NOT MET (worst 88.31%)**
- CROSS-SOURCE RECALL OBJECTIVE: **NOT MET (worst 79.21%)**
- CROSS-SOURCE FPR OBJECTIVE: **NOT MET (worst 6.72%)**
- MISSING-HTML IMPROVEMENT: **NOT ESTABLISHED (0 natural cases)**
- VISUAL INCREMENTAL VALUE: **NONE OVER URL+HTML AT EQUIVALENT COVERAGE**
- EQUIVALENT-COVERAGE COMPARISON: **EXECUTED**
- MODEL FREEZE: **RESEARCH CANDIDATES ONLY**
- INDEPENDENT ACCEPTANCE READINESS: **NO**
- PWD2016 ACCEPTANCE PREDICTIONS: **0**
- CGO3 ACCEPTANCE ACCESSED: **NO**
- PHISH360 TEST SCREENSHOTS ACCESSED: **NO**
- SHARED NEON ACCESSED: **NO**
- PRODUCTION SCORING CHANGED: **NO**
- EXTERNAL AI INFERENCE: **0**
- FINANCIAL EXPENDITURE: **$0**
- EXACT-SHA CI: **RECORDED IN DELIVERY MESSAGE**
- DEPLOYMENT: **NO**
- PEEP-05 STARTED: **NO**
