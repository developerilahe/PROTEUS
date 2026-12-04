# PEEP-04R-D — Independent URL and HTML Detection Acceptance

Baseline: `3f7e4bc9113e046280f5e29c0d0b1647a4e6f256`.
Protocol: `docs/peep/manifests/peep04r_d_acceptance_protocol.json`
(SHA-256 `fa16199069d7c2401c34d3af46fa2e6325f27ab6dc7da36a498fa2941eb713f5`,
written before either acceptance population was opened).

## 1. Frozen configuration verification

| Artifact | Expected SHA-256 | Actual | Status |
|---|---|---|---|
| `bundle.json` | `b33b6a62…` | `b33b6a62…` | MATCH |
| `D1.json` | `fce641b1…` | `fce641b1…` | MATCH |
| `D2.json` | `a2c57860…` | `a2c57860…` | MATCH |
| `D3.json` | `8219d985…` | `8219d985…` | MATCH |
| Threshold | `0.03876433093579745` | `0.03876433093579745` | MATCH |

Selected configuration: D1+D2 URL+HTML fusion. No retraining, threshold
optimization, or alternative-winner selection was performed. The internal
holdout membership and calibration membership were not reused for acceptance.

## 2. Populations and leakage

| Dataset | Original | Paired HTML | Exact-qualified | Domain-qualified (primary) |
|---|---:|---:|---:|---:|
| Phish360 publisher test | 2,771 (1,272 phish / 1,499 legit) | 2,766 (1,270 / 1,496) | 2,735 (1,254 / 1,481) | 2,237 (956 / 1,281) |
| PhreshPhish final | 10,884 valid (4,978 / 5,906) | 10,302 (4,620 / 5,682) | 10,296 (4,614 / 5,682) | 6,889 (3,260 / 3,629) |

Phish360 test leakage: 14 exact URL, 13 exact HTML, 13 near-duplicate HTML,
515 domain overlaps, 5 missing HTML. PhreshPhish final leakage: 0 exact URL,
0 exact HTML, 6 near-duplicate HTML, 3,407 domain overlaps, 582 missing HTML,
111 invalid/missing URLs. CGO3's 1,121 acceptance records remain sealed.

The combined official Parquet was physically read to isolate trainval by opaque
folder prefix before PEEP-04R-B/C development; test labels, URLs, HTML and
images were not inspected, retained, featurized or used then. Test content was
opened only after this protocol was written; labels were evaluation-only.

## 3. Acceptance results

### Phish360 publisher test (domain-qualified primary, n=2,237)

| Configuration | TP | FP | TN | FN | Pos. abst. | Neg. abst. | Precision | Full recall | F1 | FPR | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D1 URL | 751 | 137 | 1,144 | 205 | 116 | 301 | 84.57% | 78.56% | 0.8145 | 10.69% | 81.36% |
| D2 HTML | 905 | 68 | 1,213 | 51 | 0 | 0 | 93.01% | 94.67% | 0.9383 | 5.31% | 100% |
| **Selected URL+HTML** | **932** | **107** | **1,174** | **24** | **0** | **0** | **89.70%** | **97.49%** | **0.9343** | **8.35%** | **100%** |
| B4 fixed 0.575 (comparator) | 738 | 64 | 1,217 | 218 | 173 | 142 | 92.02% | 77.20% | 0.8396 | 5.00% | 85.92% |

Selected group-aware 95% CIs: precision 87.91–91.70%, full recall
96.40–98.37%, FPR 6.81–9.88%, F1 0.9235–0.9464. Selected PR-AUC 0.9896,
ROC-AUC 0.9915. **Decision: FAIL** — precision is 0.30 pp below 90%, and FPR
is 8.35% versus the 5% ceiling. The failure persists on the paired (P 90.59%,
FPR 8.62%) and exact-qualified (P 90.81%, FPR 8.37%) populations; it is not an
artifact of the domain exclusion.

### PhreshPhish final (domain-qualified primary, n=6,889)

| Configuration | TP | FP | TN | FN | Precision | Full recall | F1 | FPR | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D1 URL | 1,603 | 435 | 3,194 | 1,657 | 78.66% | 49.17% | 0.6051 | 11.99% | 76.19% |
| D2 HTML | 1,831 | 658 | 2,971 | 1,429 | 73.56% | 56.17% | 0.6370 | 18.13% | 100% |
| **Selected URL+HTML** | **2,098** | **687** | **2,942** | **1,162** | **75.33%** | **64.36%** | **0.6941** | **18.93%** | **100%** |
| B4 fixed 0.575 (comparator) | 2,492 | 174 | 3,455 | 768 | 93.47% | 76.44% | 0.8410 | 4.79% | 87.60% |

Selected group-aware 95% CIs: precision 72.71–77.80%, full recall
62.19–66.53%, FPR 17.57–20.31%, F1 0.6737–0.7145. Selected PR-AUC 0.7160,
ROC-AUC 0.8042. **Decision: FAIL** — precision, recall and FPR all miss the
objectives. The failure is severe on the paired population as well
(P 75.33%, R 69.26%, FPR 18.44%).

### Acceptance decision

- URL+HTML EMPIRICAL ACCEPTANCE: **FAIL** for the predeclared selected model.
- The previous PEEP-04 detector (B4) met the numerical criteria on both filtered
  populations, but it was **not** the predeclared primary. No post-hoc winner
  selection, promotion or retuning is made.
- A new untouched cohort is required for any subsequently optimized model.

## 4. Generalization and shortcut diagnostics

| Diagnostic | Phish360 test | PhreshPhish final |
|---|---:|---:|
| HTML-text-length AUC (shortcut floor) | 0.9208 | 0.8275 |
| Password-form-count AUC | 0.7952 | 0.4800 |
| URL-length AUC | 0.4465 | 0.6384 |
| Selected model ROC-AUC | 0.9915 | 0.8042 |

On PhreshPhish final, the selected model’s ROC-AUC (0.8042) is **below** the
HTML-length-only AUC (0.8275): the fusion adds no robust ranking value under
cross-dataset shift. Selected false positives include 14/81 legitimate password
pages on Phish360 test and 279/488 on PhreshPhish final. Missing-HTML URL-only
fallback on PhreshPhish is weak (n=582, precision 68.06%, recall 41.06%,
FPR 30.80%). Unseen-brand positive recall is 59.79% on PhreshPhish final.
Monthly selected results (PhreshPhish) are: 2025-09 P 38.51%/R 63.64%;
2025-10 P 76.03%/R 65.18%; 2025-11 P 96.81%/R 62.10%.

Illustrative selected alert burden:

| Prevalence | Phish360 test alerts / 10k | PhreshPhish final alerts / 10k |
|---:|---:|---:|
| 0.1% | 844 | 1,898 |
| 1% | 924 | 1,939 |
| 5% | 1,281 | 2,120 |
| 10% | 1,727 | 2,347 |

These are illustrative, not production-precision claims.

## 5. Product verification

Controlled local fixtures through the existing experimental interface passed:

- Model version: `peep04r-bc-v1:b33b6a62402c158e`.
- URL, HTML and contextual modalities present; visual explicitly `UNAVAILABLE`.
- Evidence reference: 64-hex SHA-256.
- Missing HTML: URL-only fallback used, response explicitly marked.
- PostgreSQL monitoring: one controlled scheduler-triggered cycle completed,
  created an investigation and evidence record, escalation `INITIAL`, OCR/CLIP
  `UNAVAILABLE`; detector version exposed in the workflow context.

No production scoring was activated and no monitoring architecture was changed.

## 6. Remaining limitations and delivery

- Visual acceptance is **DEFERRED**: Phish360 screenshots remain inside the
  encrypted archive; visual population is 0.
- Full multimodal acceptance is **NOT ESTABLISHED**.
- Domain overlap materially reduced the primary populations (2,237/2,771 and
  6,889/10,884); exact-qualified sensitivity results are reported and also fail
  for the selected model.
- Near-duplicate HTML uses 64-bit simhash ≤3; campaign/template overlap is not
  independently annotated.
- The internal holdout was development-exposed and optimistic; it is not
  independent acceptance.

Acceptance runner: `experiments/peep04r_bc/acceptance.py`.
Product check: `experiments/peep04r_bc/product_check.py`.
The acceptance results, protocol, leakage audit and product check are committed
as aggregate manifests. Raw datasets, model weights and test content remain
outside Git. Backend/Frontend/Evaluation CI is verified on the exact final SHA
in the delivery message.
