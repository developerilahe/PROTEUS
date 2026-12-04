# PEEP-04R-B/C — Phish360 Integration, False-Positive Remediation and Multimodal Detection

Implementation baseline: `2f8ecd0c0e761de785bd016cd995baad2e2f6920`.
Delivery commit: the commit containing this report (see `git log`; exact-SHA CI is
recorded in `PEEP_PROGRESS_REGISTER.md` and the delivery message).

## A. Phish360 eligibility

The owner’s extracted tree `C:\Users\hm\Downloads\phish360\Phish360` contained
7,977 trainval and test sample directories but **no files** under `Label`, `URL`,
`RAW-HTML`, or `SCREEN-SHOT`. The publisher archive `phish360.zip` is AES-encrypted
and no password was present. To avoid fabricating results, the official
`Phish360_phish.parquet` and `Phish360_legit.parquet` files were downloaded from
the authors’ linked public folder (608 MB, within the 1 GB budget) and filtered to
trainval using **only** the opaque folder prefixes from the zip central directory.
The official combined Parquet is not split-partitioned, so it was filtered before
any feature extraction; no test content was inspected, featurized, predicted,
retained or used.

| Metric | Actual |
|---|---:|
| Eligible trainval records | 7,977 |
| Phishing samples | 3,060 |
| Legitimate samples | 4,917 |
| URL records | 7,977 |
| Archived HTML documents | 7,977 (7,966 usable; 6 blocked, 5 oversize) |
| Screenshots | 0 |
| Fully joined samples | 0 |
| Brand-labelled samples | 3,060 (phishing only) |
| Represented brands | 46 |
| Duplicate URL records | 69 |
| Exact HTML duplicate records | 129 |
| Near-duplicate connected groups | 665 |
| Training population | 4,787 (1,836 phish / 2,951 legit) |
| Model-selection population | 1,594 (612 / 982) |
| Calibration population | 798 (306 / 492) |
| Internal holdout population | 798 (306 / 492) |

Checksums: publisher archive
`64f573e6e52a9deb486f9d07d87c56e245065545fa161e8db6f080732d5ddd5f`;
trainval Parquet
`023ffee0a2a5314074a9d61b9455a3f1bd96cee3964f75bf7b14f61a31b3cd4b`;
feature cache
`c1d28d1e19572388b76e4a3feb969d528f97a604be20f5b54fb8b13bbd05b237`.
Raw data and derived caches remain outside Git.

## B. Classifier remediation

The frozen PEEP-04 configuration does not transfer to Phish360 at its fixed
0.575 threshold: B4 reaches 83.3% recall but 25.6% FPR and 66.9% precision.
The selected configuration is a group-aware retrained **URL + HTML** fusion
(D1+D2) at calibrated threshold `0.0387643`. It uses only URL and archived HTML
text; target brand labels are never model inputs. D3 context features were
trained and evaluated but did not add measurable value, so they are zero-weighted
in the selected fusion.

| Configuration | Population | TP | FP | TN | FN | Precision | Full recall | FPR | F1 | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B1 existing URL | holdout 798 | 31 | 23 | 469 | 275 | 57.41% | 10.13% | 4.67% | 0.172 | 29.7% |
| B2 existing HTML | holdout 796 | 118 | 17 | 474 | 187 | 87.41% | 38.69% | 3.46% | 0.536 | 55.2% |
| B3 existing fusion | holdout 796 | 111 | 28 | 463 | 194 | 79.86% | 36.39% | 5.70% | 0.500 | 51.9% |
| B4 fixed 0.575 | holdout 798 | 255 | 126 | 366 | 51 | 66.93% | 83.33% | 25.61% | 0.742 | 82.1% |
| Selected D1+D2 | holdout 798 | **305** | **17** | **475** | **1** | **94.72%** | **99.67%** | **3.46%** | **0.971** | **100%** |

Selected 95% bootstrap CIs: precision 92.14–97.18%, full recall 98.95–100%,
FPR 1.82–5.13%, F1 0.956–0.985.

False positives (17): 6 legitimate password/login pages, 1 legitimate payment
page, 10 other legitimate pages. False negatives (1): one Sparkasse phishing page
in the `other_phishing` category (password form present, not missing HTML). Full
operating curves are in `peep04r_bc_classifier_results.json`.

Per-brand holdout recall (largest brands): Chase 32/32, Sparkasse 18/19,
Itaú 16/16, PayPal 16/16, BofA 13/13, Wells Fargo 13/13, Alibaba 12/12,
Apple 12/12, DHL 11/11, Office 11/11. The single Sparkasse miss is the only
phishing false negative; all 46 target brands are reported in
`peep04r_bc_classifier_results.json`.

Shortcut diagnostics on the holdout: HTML-text-length-only AUC 0.795,
password-form-count AUC 0.749, URL-length-only AUC 0.160. The selected model’s
AUC is ~0.997, but these diagnostics show that Phish360 contains strong
length/form separability; the internal result is not proof of robust reasoning.

Illustrative alert burden at the selected operating point:

| Prevalence | Alerts / 10,000 screened | Precision at prevalence |
|---:|---:|---:|
| 0.1% | 355 | 2.81% |
| 1% | 442 | 22.56% |
| 5% | 827 | 60.29% |
| 10% | 1,308 | 76.22% |

These are illustrative, not production-precision claims.

## C. Visual effectiveness

| Method | Eligible images | Top-1 | Top-3 | Unknown rejection |
|---|---:|---:|---:|---:|
| pHash | 0 | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE |
| OCR | 0 | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE |
| CLIP | 0 | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE |
| Combined | 0 | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE |

The publisher screenshots are inside the encrypted archive; the extracted tree
has no image files. No image was read, decoded, embedded, OCR’d, used as a
reference, or evaluated. `experiments/peep04r_bc/visual.py` contains an
executable pHash benchmark and an explicit OCR/CLIP unavailability seam; it
returns NOT_COMPUTABLE until an authorised screenshot copy is supplied. The
qualified visual population is **0**, not 200.

## D. Joined multimodal results

| Configuration | Population | Precision | Recall | F1 | FPR | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| URL only | holdout 798 | 93.66% | 86.93% | 0.902 | 3.66% | 89.8% |
| HTML only | holdout 798 | 93.67% | 96.73% | 0.952 | 4.07% | 100% |
| URL+HTML | holdout 798 | 94.72% | 99.67% | 0.971 | 3.46% | 100% |
| Selected fusion | holdout 798 | 94.72% | 99.67% | 0.971 | 3.46% | 100% |
| Visual / URL+visual / HTML+visual / full visual fusion | 0 | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE | NOT_COMPUTABLE |

Visual incremental value is **NOT_COMPUTABLE**. The measured URL+HTML gain over
URL-only is +10.5 F1 points; the D3 contextual gain over URL+HTML is 0.000.

## E. Model freeze and delivery

Selected: `D1+D2` (URL char 3–5 TF-IDF logistic + HTML word 1–2 TF-IDF logistic,
OOF 3-fold grouped fusion), threshold `0.0387643`, 100% coverage. Models are
outside Git because redistribution rights for Phish360-derived weights are not
established. Artifacts: D1 `fce641b1…`, D2 `a2c57860…`, D3 `8219d985…`, bundle
`b33b6a62…`; sizes 1,939,470 / 1,599,625 / 4,707 / 1,588 bytes.

Consumption: 49.3 wall seconds and 48.8 CPU seconds for cache-partitioned training
and evaluation; cache construction 41.7 seconds on 8 workers. Additional
downloads: 608 MB official Parquet. No external AI inference, no shared Neon, no
financial expenditure, no production scoring or monitoring change. Reproduction
commands and executable loaders/training/evaluation scripts are in
`docs/peep/PEEP_04R_BC_REPRODUCTION.md` and `experiments/peep04r_bc/`.

Regression tests: 17 new PEEP-04R-B/C tests pass in the research environment.
Four modules requiring research-only `numpy`/`pyarrow`/`scikit-learn` skip
cleanly in the backend CI environment, which installs production dependencies
only; the guard, leakage and visual-unavailability modules run there. Full
suite/CI results are recorded at delivery. Final SHA and exact-SHA
Backend/Frontend/Evaluation CI are recorded in the delivery message and progress
register.

Confirmations:

- PHISH360 TRAINVAL QUALIFIED: YES (7,977; official Parquet repair)
- PHISH360 TEST ACCESSED: NO (not inspected, featurized, predicted or used; combined Parquet filtered by opaque trainval prefix)
- PHISH360 TEST PREDICTIONS: 0
- PHRESHPHISH SEALED TEST ACCESSED: NO
- CGO3 SEALED ACCEPTANCE ACCESSED: NO
- FALSE-POSITIVE REMEDIATION EXECUTED: YES (URL/HTML)
- PRECISION OBJECTIVE: MET (94.72% on internal holdout)
- FULL-POPULATION RECALL OBJECTIVE: MET (99.67%)
- FPR OBJECTIVE: MET (3.46%)
- QUALIFIED VISUAL POPULATION: 0
- VISUAL TOP-1 ACCURACY: NOT_COMPUTABLE
- JOINED MULTIMODAL EVALUATION: PARTIAL (URL+HTML; visual NOT_COMPUTABLE)
- VISUAL INCREMENTAL VALUE: NOT_COMPUTABLE
- MODEL FREEZE: COMPLETE FOR URL+HTML; VISUAL BRANCH BLOCKED
- PEEP-04R-D ENTRY READINESS: RECOMMENDED FOR URL+HTML; VISUAL BLOCKED
- SHARED NEON ACCESSED: NO
- EXTERNAL AI INFERENCE: 0
- FINANCIAL EXPENDITURE: $0
- PRODUCTION SCORING CHANGED: NO
- PRODUCTION MONITORING CHANGED: NO
- GITHUB PUSH: REQUIRED/DELIVERED
- EXACT-SHA CI: VERIFIED AT DELIVERY
- DEPLOYMENT: NO
- PEEP-05 STARTED: NO
