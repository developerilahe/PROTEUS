# PEEP-04 — Detection optimization

## A. Repository integrity

The rewritten baseline omitted **19 HCD modules, 11 test files, review/progress
routes and frontend verification fields**. These were restored from accepted
HCD5 `7452be7b`. Authentication, tenancy, persistence, migrations and principal
backend safety modules were unchanged in the source comparison. Teammate
frontend changes remain; complete deployed cross-origin equivalence is not claimed.

CP92C detected a real assessment change: owned assets were forced to zero risk
and other qualifying assets received five extra points. **The owner explicitly
approved restoring accepted scoring.** Original frozen hashes remain unchanged.
CP92I passes after relocating—not discarding—the optional teammate provider
dependencies under `deploy/`. The screenshot assertion confused HTTP CORS origins
with drive paths; the corrected guard tests actual Windows path variants.

The separate PEEP-03 correction ledger reconciles abstentions, population versus
decided recall, zero-TP F1/precision, diagnostic denominators and tied-score AP.
Historical reports/results remain intact. HCD5 technical readiness and DIE-10
priority are different policies; the old adapter's fabricated freshness/provenance
does not establish compatibility.

## B. Acquisition

No new datasets, labels, archived HTML or screenshots were acquired. Existing
PhreshPhish v1.0.1 was reused under CC BY 4.0 anti-phishing research terms.
Six ML dependency wheels were recovered from cache and verified against official
PyPI digests. One MIT-licensed CLIP ViT-B/32 family was acquired as checksum-pinned
Xenova ONNX weights; no pickle or remote model code was loaded.

| Resource | Measured |
|---|---:|
| Initial six dependency wheels | 46,610,627 bytes |
| ONNX Runtime wheel + CLIP model | 106,240,631 bytes |
| New installed dependency files | 244,771,002 bytes |
| Research directory at packaging | approximately 123 MB |
| Successful training runs, process CPU | 239.08 seconds |
| Fixed-artifact evaluation, process CPU | 268.16 seconds |
| Spending | $0 |

Later small dependency wheels and metadata add transfer. **Exact total HTTP
attempts/transfer are unavailable** because the initial pip command retained
truncated logs. The ledger exposes this gap rather than inventing consumption.
Failed-run and OCR-child CPU were not fully metered. No free-hosting compatibility
claim is made.

## C. Detector improvements

Implemented URL character TF-IDF logistic regression/linear SVM; contextual static
HTML text TF-IDF logistic regression/linear SVM; and separate structured-feature
gradient-boosting comparators. Features cover title/text, sensitive inputs,
cross-origin forms, redirects, hidden inputs and encoding indicators.

Logistic models won the predefined deployable linear-family comparison.
Three-fold group-disjoint out-of-fold margins train linear fusion. A dedicated
calibration partition fits sigmoid mappings and selects thresholds. Calibration
results are optimistic because threshold selection uses that partition.
Checked JSON inference reproduces exported linear margins within numerical
precision and requires no sklearn production dependency.

## D. Comparative effectiveness

5,780 source records yielded 5,730 valid-URL records; 50 benign records were
excluded. Connected conservative domain, exact-text and simhash groups produce:

| Partition | Positive | Negative | Total |
|---|---:|---:|---:|
| Training | 1,600 | 1,901 | 3,501 |
| Model-selection validation | 391 | 579 | 970 |
| Calibration | 605 | 654 | 1,259 |
| Untouched acceptance | — | — | **Not executed** |

Controlled comparisons below use the **same 928 paired validation records**
(361 positive, 567 negative). Recall is full-population recall for that subset.

| Configuration | Population | Precision | Recall | F1 | FPR | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| D0 corrected PEEP-03 | 928 | 39.44% | 19.67% | 26.25% | 19.22% | 89.33% |
| D1 URL | 928 | 85.34% | 90.30% | 87.75% | 9.88% | 100% |
| D2 HTML | 928 | 87.72% | 83.10% | 85.35% | 7.41% | 100% |
| D3 visual | unavailable | — | — | — | — | — |
| D4 URL+HTML | 928 | 87.02% | 94.74% | 90.72% | 8.99% | 100% |
| D5 URL+visual | unavailable | — | — | — | — | — |
| D6 HTML+visual | unavailable | — | — | — | — | — |
| D7 complete | unavailable | — | — | — | — | — |
| D8 abstaining fusion | 928 | 87.02% | 94.74% | 90.72% | 8.99% | 97.52% |

Across **all 970 validation records**, D4 has TP342/FP51/TN516/FN19,
30 positive and 12 negative abstentions: recall **87.47%**, coverage **95.67%**.
Group-bootstrap D4-minus-D1 F1 improvement: mean **3.15 percentage points**,
95% interval **0.72–6.55 points**. This is internal selection evidence.

A separate, unselected calibration-derived stricter threshold yields validation
**91.83% precision, 83.38% recall, 5.009% FPR**. It does not modify the deployed
experimental bundle and still misses the strict FPR objective.

At 1% illustrative prevalence, primary D4 projects **959 alerts/10,000**:
87 true, 872 false, plus 213 abstentions requiring a separate review policy.
All four requested prevalence scenarios and 1,000/10,000 workloads are recorded.
Of 51 validation false positives, 20 contain password inputs; 39 of 49 undetected
positives lack them.

## E. Visual recognition

Actual Windows local OCR, boundary-aware aliases/common-word rejection, pinned
CLIP CPU embeddings, logo-asset reference matching and conflict-aware visual
combination execute locally. Windows OCR is proprietary, not an open-source
implementation. Letterboxing fixes center-crop loss on isolated wide logos.

Only controlled synthetic engineering evidence is eligible: it is **not**
real-brand accuracy or a benign website population. Independent real-brand
gallery, visual phishing labels and joined screenshot controls remain unqualified.
Embedding latency was 53–58 ms; OCR 269–283 ms; Python/ONNX peak working set
176,934,912 bytes. The model is 89,117,001 bytes.

## F. Product integration

The protected experimental discovery page accepts archived URL/HTML. Backend
flags disable inference by default and prohibit it in production. Outputs separate
classification, model estimate, brand/authorization unknowns, evidence confidence,
priority, missing modalities and evidence hash. Official-domain association never
suppresses potential compromise. Raw submissions/results are request-scoped.

Real authenticated tests verify tenancy, CSRF/origin rejection and HTTP 429.
Firefox renders results and missing-HTML abstention; the sixth request returns 429.
The first browser attempt used the teammate's hosted default proxy and failed
login. It was closed, then repeated successfully with explicit loopback proxy.
No direct Neon connection occurred; **whether that hosted attempt accessed its
database is unknown**. This boundary incident is retained in the manifest.

## G. Final acceptance

**Entry gate FAIL.** Both reserved PhreshPhish shards (10,995 records) and CGO3
acceptance (1,121 records) remain unopened; predictions **0**. The committed
artifact snapshot is not acceptance authorization. No post-acceptance retuning.

## H. Remaining blockers

Precision/FPR at the selected operating point, independently qualified visual
controls, temporal/campaign isolation, broader duplicate audits, infrastructure
adapter provenance and complete acquisition accounting remain unresolved.
Validation was used for model selection; final overlap was not inspected.
No real-world visual, prospective or production effectiveness claim is made.

## I. Delivery

Executable training/evaluation, safe model inference, OCR/embedding tools,
regression/browser checks, six required manifests, correction ledger and
reproduction instructions are delivered. Models/raw data remain outside Git.
Initial full integrity regression: **2,739 passed, 50 skipped, 20 subtests**;
expanded run: **2,763 passed, 50 skipped**, one runtime/research import-boundary
failure. Moving runtime inference into `core/experimental` fixed it; all **23**
targeted boundary/API/runtime tests passed. Evaluation: **222 passed**.
Frontend: **154 passed, 2 live-proxy skips**, lint/build passed; pip check passed.
Implementation SHA `9d2421f2f3aa4503abaf7aee1c3fd42c623321d2` passed
[Backend](https://github.com/developerilahe/PROTEUS/actions/runs/47127909719),
[Frontend](https://github.com/developerilahe/PROTEUS/actions/runs/47127910340) and
[Evaluation](https://github.com/developerilahe/PROTEUS/actions/runs/47127909976).
Documentation-closeout SHA verification is reported in the owner delivery.

Production scoring changed **only through the explicitly authorized restoration**.
Experimental policy promotion: **NO**. Deployment: **NO**. Suspicious-site
inspection/live intelligence/external AI inference: **0**. PEEP-05: **not started**.
