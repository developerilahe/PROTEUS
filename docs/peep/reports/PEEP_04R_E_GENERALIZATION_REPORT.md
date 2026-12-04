# PEEP-04R-E — Cross-Dataset Generalization, Robust Selection and Shortcut Remediation

**Baseline:** `b3766b9d99c8e1dd656bbf432255661abd7199e1`
**Scope:** development experiments on previously eligible trainval populations only. Phish360 publisher test and PhreshPhish final are acceptance-exposed and were not used for selection. CGO3 remains sealed. Visual work is deferred. Production scoring is unchanged.

## A. Measurement corrections

The PEEP-04R-D figures reconcile once abstentions are placed correctly. The 2x2 partitions each population: TP+FP+TN+FN equals the population, positive abstentions sit inside FN, and negative abstentions sit inside TN. Full-population recall is TP/(TP+FN) and therefore already counts positive abstentions as misses. Decided recall is TP/(TP+FN−positive abstentions). FPR is FP/(FP+TN); coverage removes both abstention classes.

| Primary population | Model | TP | FP | TN | FN | pos/neg abstain | Precision | Full recall | FPR | Coverage |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Phish360 test (2,237) | Selected URL+HTML | 932 | 107 | 1,174 | 24 | 0 / 0 | 89.70% | 97.49% | 8.35% | 100% |
| Phish360 test (2,237) | B4 @ 0.575 | 738 | 64 | 1,217 | 218 | 173 / 142 | 92.02% | 77.20% | 4.9961% | 85.92% |
| PhreshPhish final (6,889) | Selected URL+HTML | 2,098 | 687 | 2,942 | 1,162 | 0 / 0 | 75.33% | 64.36% | 18.93% | 100% |
| PhreshPhish final (6,889) | B4 @ 0.575 | 2,492 | 174 | 3,455 | 768 | 499 / 355 | 93.47% | 76.44% | 4.7947% | 87.60% |

The 81 and 488 figures in the prior report are not false-positive counts. They are the numbers of legitimate password pages in the two primary populations; 14 of 81 and 279 of 488 were false positives. The selected model's false positives are 107 and 687.

B4's Phish360 FPR is 64/1,281 = 0.0499609680 (4.9961%), which rounds to 5.00% but is below the ceiling before rounding. PhreshPhish is 174/3,629 = 0.0479470929. Exclusion categories overlap and cannot be summed: Phish360 loses 5 missing-HTML records, then 31 unique exact/near-duplicate records, then 498 unique domain-overlap records; PhreshPhish loses 582 missing-HTML, 6 near-duplicate, then 3,407 domain-overlap records.

B4's stored bundle threshold is 0.3258769, but the frozen acceptance comparator applies the PEEP-04-FINAL operating point 0.575. The Phish360 model applies 0.0387643 directly. Both scores are sigmoid-calibrated research estimates, not production probabilities. All B4 and Phish360 artifact checksums match the frozen manifests.

## B. Generalization results

Development-only, worst-source threshold calibrated at a 4.5% per-source FPR cap on the calibration partition and evaluated once on holdout.

| Configuration | Phish360 dev P / R / FPR | PhreshPhish dev P / R / FPR | Worst-source FPR | Min coverage |
|---|---|---|---:|---:|
| G0 B4 unchanged | 61.66 / 79.45 / 26.60 | 96.86 / 87.01 / 1.81 | 26.60% | 76.90% |
| G1 Phish360 model | 94.05 / 100.00 / 3.40 | 63.01 / 77.97 / 29.24 | 29.24% | 98.68% |
| G2 Combined | 98.69 / 89.33 / 0.64 | 88.41 / 68.93 / 5.78 | 5.78% | 79.96% |
| G3 Source-balanced | 98.27 / 89.72 / 0.85 | 87.16 / 72.88 / 6.86 | 6.86% | 83.04% |
| G4 Shortcut-controlled | 98.68 / 88.93 / 0.64 | 88.72 / 66.67 / 5.42 | 5.42% | 79.07% |
| G5 Conservative fusion | 99.41 / 66.40 / 0.21 | 96.70 / 49.72 / 1.08 | 1.08% | 60.35% |
| G6 Improved fallback | 98.27 / 89.72 / 0.85 | 83.64 / 77.97 / 9.75 | 9.75% | 87.22% |

| Configuration | Phish360 ROC-AUC / PR-AUC | PhreshPhish ROC-AUC / PR-AUC |
|---|---:|---:|
| G0 B4 unchanged | 0.860 / 0.743 | 0.994 / 0.991 |
| G1 Phish360 model | 1.000 / 0.999 | 0.816 / 0.665 |
| G2 Combined | 0.998 / 0.996 | 0.949 / 0.930 |
| G3 Source-balanced | 0.998 / 0.995 | 0.956 / 0.941 |
| G4 Shortcut-controlled | 0.998 / 0.996 | 0.942 / 0.925 |
| G5 Conservative fusion | 0.998 / 0.995 | 0.956 / 0.941 |
| G6 Improved fallback | 0.998 / 0.995 | 0.948 / 0.933 |

No configuration met precision ≥90%, full recall ≥70% and FPR ≤5% on both sources. The frozen detectors are mirror images across sources. Combined training repairs Phish360 but leaves PhreshPhish at 87–89% precision and 5.4–6.9% FPR. G5 buys FPR with unacceptable recall. G6's fallback precision is 83.6% and FPR 9.75% on PhreshPhish.

Pooled-threshold calibration was the earlier artefact: it produced 15–16% PhreshPhish FPR while appearing compliant on Phish360. Worst-source thresholding removes that illusion. Calibration-to-holdout FPR overshoot remains about 2.4 points on PhreshPhish.

## C. Shortcut and fallback analysis

HTML text length is strongly predictive on Phish360 (AUC 0.864, shorter pages more suspicious) and moderately predictive on PhreshPhish (0.757). Password-input presence separates Phish360 (AUC 0.717) but is uninformative on PhreshPhish (0.501), where legitimate password pages dominate errors. URL length reverses direction between sources (AUC 0.832 versus 0.264), a clear dataset-specific dependency.

Retraining the HTML modality on 500, 1,000, 2,000 or 4,000 characters leaves PhreshPhish precision at 86.2–88.3%, recall at 72.3–74.0% and FPR at 6.1–7.6%. Length capping therefore does not remove the failure. Missing-HTML URL-only fallback remains weak: development holdout n=28, precision 52.9%, recall 64.3%, FPR 57.1%; the exposed PhreshPhish subset was n=582, precision 68.1%, recall 41.1%, FPR 30.8%. **Missing-HTML fallback improvement: NOT DEMONSTRATED.**

## D. Selected detector

**Unchanged B4 is retained; no new model is promoted.** No configuration was eligible on both development sources. The combined models improved Phish360 but regressed PhreshPhish, so they do not demonstrate a compliant generalization gain. B4 is simplest and the only configuration whose prior independent comparator results met the numerical criteria, but it is **not declared robust**: its Phish360 development FPR is 26.6%. Fresh independent acceptance is mandatory and may reject it.

| Artifact | SHA-256 |
|---|---|
| B4 bundle | `70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da` |
| B4 D1 | `013a9b23dc3e144cc0dc6036c86304c7a512a9a4b14ff1e9baaa847116c10d00` |
| B4 D2 | `6ac9fcd8322420ad099ab3b29e6261bb97870975e467712b733bddcaab8757c1` |
| B4 fusion | `7dfd15a011f123d878ce8c1110ba4a105fd1d3b8b8e269a625c5161f9a02f11a` |
| B4 membership | `0b717653a21fe91a38043c478aa62fc61f5a163b76084b43ab497215241e611a` |

Thresholds: D1 0.5362589, D2 0.5310880, bundle D4 0.3258769, acceptance operating point 0.575, abstain below 0.20. The URL-only fallback reuses the fusion-calibrated 0.575 threshold, which is a known limitation.

## E. New acceptance population

CompPhish was investigated but no accessible URL+HTML archive was located. PhishIntention (2.5 GB) left insufficient headroom within the 3 GB transfer ceiling; PILWD-134K (8.36 GB) and VanNL126k (5.12 GB) exceed it outright. PWD2016 (30,000 records, 1.16 GB) was selected within the 3 GB transfer and 6 GB storage ceilings.

| Stage | Phishing | Legitimate |
|---|---:|---:|
| Valid URL + HTML ≥500 B + text ≥20 chars | 4,473 | 14,140 |
| After exact-HTML, near-text and domain dedup | 933 | 12,819 |
| After cross-source overlap exclusion | 801 | 11,430 |
| Sealed cohort (capped) | 800 | 1,400 |

Excluded overlaps were, for phishing, 42 exact URL, 1 exact HTML, 6 near-duplicate text and 83 registrable-domain matches; for legitimate pages, 1,389 domain matches. The cohort is PWD2016, published 2016/2018, with URL, raw HTML and extracted text. It has no per-record collection timestamp and no brand labels. Rights are academic research use per the source publication; no explicit dataset licence was located, and raw content is kept outside Git. Overlap was excluded by exact URL, exact HTML, near-duplicate text (simhash ≤3) and registrable domain against development and exposed acceptance identifiers. The cohort is sealed, was not featurized or scored, and **0 acceptance predictions** were executed.

## F. Delivery

Implemented `experiments/peep04r_e/` (reconciliation, cohort builder, runner, manifest builder), manifests, product verification, tests, and this report. The selected B4 detector passed the experimental interface and one controlled PostgreSQL monitoring cycle: interface `PHISH` on controlled HTML, missing HTML `ABSTAIN`, 64-hex evidence reference, monitoring `COMPLETED / INITIAL`, detector version `peep04-internal-v1:70bf19647c...`. Production scoring and monitoring were not changed.

**Delivery:** pushed to `origin/main`; final SHA and CI results are in the delivery message.

- PEEP-04R-D MEASUREMENTS RECONCILED: **YES**
- B4 ARTIFACTS PRESERVED: **YES**
- CROSS-DATASET EXPERIMENTS EXECUTED: **YES (7 configurations)**
- SHORTCUT ABLATIONS EXECUTED: **YES (4 length caps)**
- MISSING-HTML FALLBACK IMPROVEMENT: **NOT DEMONSTRATED**
- SELECTED DETECTOR: **G0 B4 unchanged, retained not promoted**
- NEW UNTOUCHED ACCEPTANCE COHORT: **QUALIFIED / SEALED (2,200 records)**
- NEW ACCEPTANCE PREDICTIONS: **0**
- MODEL FREEZE: **B4 re-affirmed; no new model frozen**
- VISUAL ACCEPTANCE: **DEFERRED**
- PRODUCTION SCORING CHANGED: **NO**
- SHARED NEON ACCESS: **NO**
- EXTERNAL AI INFERENCE: **0**
- FINANCIAL EXPENDITURE: **$0**
- EXACT-SHA CI: **REPORTED IN DELIVERY MESSAGE**
- DEPLOYMENT: **NO**
- PEEP-05 STARTED: **NO**
