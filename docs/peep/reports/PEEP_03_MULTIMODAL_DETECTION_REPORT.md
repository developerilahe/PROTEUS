# PEEP-03 — Multimodal Threat Detection and Empirical Effectiveness Evaluation

**Status: ENGINEERING ACCEPTANCE PASS; EMPIRICAL EFFECTIVENESS BASELINE ESTABLISHED (BELOW ALL PEEP-04 OBJECTIVES).**
Baseline SHA `7452be7bbe174ffe1e169b3bc368bfa841c7b428`; preflight HEAD matches, branch `main`, remote synced 0/0, working tree clean except the three preserved untracked local artifacts; Backend, Frontend and Evaluation CI all green on the baseline SHA. No promotion, deployment, shared Neon, new acquisition, live intelligence, external AI, active inspection or production scoring change.

## 1. PEEP-02 closure and governance

PEEP-02 ENGINEERING is **CLOSED WITH LIMITATIONS**; PEEP-02 empirical discovery effectiveness is **PENDING INDEPENDENT PROSPECTIVE VALIDATION**; HCD5 is **DELIVERED**; PEEP-03 is **IN PROGRESS**. The roadmap, progress register, decision log and blocker register were updated accordingly; G3-B/G3-C/G4 definitions and unpassed status, the 261-item blinded workflow, historical reports and restricted local artifacts are preserved.

## 2. PEEP-03A — actual detector audit

Fifteen capabilities were inspected in source and classified as implemented, partially implemented, display-only or unavailable. No UI field was counted as a detector. Real, offline-capable implementations exist for lexical/confusable matching, URL structure, static-HTML form/destination analysis, perceptual hashing, evidence confidence, relationships, the legacy scorer and the DIE-10 shadow engine. Website inspection is genuinely implemented but **network-only** and excluded from dataset evaluation. There is **no** "suspicious content" detector, **no** image brand-identification, **no** logo detection in the analyzer and **no** runtime behavior from archived HTML. Production visual evidence is presentation-only (no bytes passed). `peep03_detection_capabilities.json` records exact paths, functions, inputs, outputs, execution paths, evidence requirements, limitations and offline status for every capability, with zero missing source paths.

## 3. Benchmark integrity and eligibility

Ten safe resources were hash-verified (10/10). The 10,995 sealed final-test records and the 1,121 CGO3 acceptance records were **stat-only — zero opened, zero predictions**. PEEP-01 original membership is unrecoverable without the sealed files; the documented internal replacement split `peep03-internal-v1` (seed 42, group-aware by registrable domain, 20% validation, from train-001 only) is used and its limitations disclosed: validation is not an untouched acceptance set and final-test non-overlap is not independently reverified. CGO3 membership is fully recoverable. PhishingEval has publisher brand targets but no benign class, no per-image URL join, and 28 byte-duplicate images were excluded group-aware. Train/diagnostic host overlap is 83 (disclosed). No synthetic examples substituted for empirical data.

## 4. Distinct tasks and frozen design

Tasks A–F are evaluated separately. Brand profiles are the 30 official-source profiles with no target-derived aliases; the dataset `target` column is never a detector input. Experimental classification mappings (thresholds 70 lexical, 0.80 visual) were frozen before execution and are reported as experimental, never as production behavior. Native legacy and DIE-10 policies have no legitimate binary phishing decision, so their classification metrics are **NOT COMPUTABLE**.

## 5. Empirical results

Actual lexical, URL-structure, static-HTML, perceptual-hash and DIE-10 components were executed offline on identical compatible populations (development 4,711; validation 1,019; diagnostic 993 — 50 train rows and 7 diagnostic rows without a host were excluded and disclosed). All M0/M1/M2/M4 scores are explicit-denominator; no nonzero priority or resemblance was mapped to maliciousness in production semantics. Visual brand identification is reported separately from phishing classification. Missing-evidence variants abstain 800/800. HCD5 compatibility is descriptive only.

---

# FINAL OWNER-FACING REPORT (≤1,000 words excluding tables)

## A. Benchmark eligibility

| Dataset | Eligible positives | Eligible negatives | Supported modalities | Limitations |
|---|---:|---:|---|---|
| PhreshPhish train-001 (internal dev/val) | 2,207 dev + 389 val | 2,504 dev + 630 val | lexical, URL, static HTML | original PEEP-01 split unrecoverable; not untouched acceptance |
| PhreshPhish test-000 diagnostic | 406 | 587 | lexical, URL, static HTML | 83 hosts overlap train; diagnostic only |
| CGO3 development | 3,578 | 3,013 | lexical, brand | publisher labels; final-test isolation not re-verified |
| CGO3 validation | 41 | 978 | lexical, brand | highly imbalanced; not untouched acceptance |
| PhishingEval visual | 277 target brands (3,459 images) | 0 (no benign class) | perceptual hash, brand ID | directory names are not verified phishing labels; no per-image URL join; 28 duplicates excluded |
| HCD5 technical cohort | 0 labelled positives | 0 labelled negatives | registration, DNS, mail, DIE-10 | no independent phishing ground truth |
| Sealed final test | 4,978 (SEALED) | 6,017 (SEALED) | none accessed | 10,995 records stat-only; 0 predictions |
| CGO3 acceptance | 100 (SEALED) | 1,021 (SEALED) | none accessed | stat-only |

## B. Actual detection capability matrix

| Detector | Implemented | Actually executed | Empirically evaluated | Limitation |
|---|---|---|---|---|
| Lexical/confusable/resemblance | Yes | Yes | Yes | independent brand set only; threshold experimental |
| URL structure | Yes | Yes | Yes | lexical signals only offline (risky TLD 634, lures 615, deep subdomain 332) |
| Static HTML forms/destinations | Partial | Yes | Yes | counts are not proof of harvesting; no "suspicious content" detector |
| Perceptual hashing | Partial | Yes | Yes | logo/OCR unavailable; no image brand identification |
| Website inspection | Yes | No | No | network-only; excluded from dataset work |
| Threat/infrastructure/mail/confidence | Yes | Offline seams only | Descriptive | no independent labels on phishing samples |
| Legacy authoritative | Yes | Yes | Native classification NOT COMPUTABLE | flag-everything without evidence (prior FPR 1.0) |
| DIE-10 unified | Yes (shadow) | Yes | Native classification NOT COMPUTABLE | uncalibrated ordinal dimensions; never promoted |

## C. Comparative detection results

Development (n=4,711; 2,207 phish / 2,504 benign):

| Config | Population | Precision | Recall | F1 | FPR | Abstention |
|---|---:|---:|---:|---:|---:|---:|
| M0 | 4,711 | 0.330 | 0.343 | 0.336 | 0.615 | 0 |
| M1 | 4,711 | 0.742 | 0.106 | 0.185 | 0.032 | 0 |
| M2 | 4,711 | 0.531 | 0.288 | 0.373 | 0.173 | 803 |
| M4 | 4,711 | 0.570 | 0.385 | 0.459 | 0.204 | 734 |
| M7 | 4,711 | NOT COMPUTABLE | — | — | — | descriptive only |
| M8 | 4,711 | NOT COMPUTABLE | — | — | — | descriptive only |

Internal validation (n=1,019; 389 phish / 630 benign):

| Config | Population | Precision | Recall | F1 | FPR | Abstention |
|---|---:|---:|---:|---:|---:|---:|
| M0 | 1,019 | 0.220 | 0.285 | 0.249 | 0.624 | 0 |
| M1 | 1,019 | N/A (0 TP) | 0.000 | N/A | 0.041 | 0 |
| M2 | 1,019 | 0.463 | 0.263 | 0.335 | 0.165 | 142 |
| M4 | 1,019 | 0.403 | 0.263 | 0.318 | 0.211 | 141 |
| M3/M5/M6 | — | UNAVAILABLE | — | — | — | no joined labelled population |
| M7/M8 | 1,019 | NOT COMPUTABLE | — | — | — | no binary decision |

Continuous scores: M1 ROC-AUC 0.605 dev / 0.416 validation; M4 0.624 dev / 0.460 validation; PR-AUC 0.591/0.326 and 0.588/0.363. The validation collapse shows the frozen threshold does not transfer. Diagnostic: M4 precision 0.379, recall 0.213, FPR 0.175. These are experimental mappings, not production precision.

## D. Visual detection results

Perceptual-hash brand identification on 1,567 byte-deduplicated PhishingEval images across 277 frozen archive-derived reference brands: top-1 accuracy **3.6%**, top-3 **5.2%**, 1,388 unknown-rejected at the frozen 0.80 threshold, 155 incorrect brand matches. Legitimate-reference false matches are NOT MEASURABLE (archive has no verified benign class). Phishing classification on visual assets is NOT COMPUTABLE. The naive archive gallery is an explicit limitation, not a production visual detector result.

## E. Error analysis

M4 development: 477 false positives, 1,575 false negatives. Largest categories: benign pages with credential/login forms; phishing pages without credential forms; high lexical resemblance on unrelated or common-word brands; blocked/missing archived HTML; target brand absent from the frozen 30-profile set. Phishing samples have slightly higher mean lexical score (40.8 vs 33.9) and URL-structure score (5.4 vs 2.6), and credential-form rate 20.6% vs 16.1% — signals are weak individually. Authorization/compromise remains UNKNOWN. **Primary bottleneck:** no joined, independently labelled multimodal population and weak standalone discrimination — not a threshold-tuning problem.

## F. HCD5 compatibility

All 600 HCD5 verification records were fed to the real DIE-10 engine: threat dimension = 396 `NO_ADVERSE_EVIDENCE_OBSERVED`, 204 `INSUFFICIENT_EVIDENCE`; priority = 600 `ROUTINE`; 32 investigation-ready preserved. `NO_ADVERSE_EVIDENCE_OBSERVED` is explicitly **not** a benign verdict. No phishing accuracy claimed, no unreported candidate treated as benign, no new live requests.

## G. PEEP-04 priorities (ranked, not executed)

1. Build a joined, independently labelled lexical+HTML+visual population with verified benign imagery; this is the binding bottleneck.
2. Add real image brand-identification and logo/favicon extraction; the 3.6% top-1 visual baseline cannot support brand tasks.
3. Add a genuine suspicious-content detector (none exists today).
4. Calibrate experimental mappings on development only, then validate once on untouched data.
5. Improve HTML signal specificity to reduce 477 false positives from login forms on legitimate pages.
6. Preserve abstention, target-leakage and final-test controls in every future run.

## H. Delivery

Implemented `scripts/eval/peep03_audit.py`, `peep03_capabilities.py`, `peep03_evaluate.py`, `peep03_error_report.py`, `tests/test_peep03_evaluation.py`; wrote four manifests (`peep03_benchmark_eligibility.json`, `peep03_detection_capabilities.json`, `peep03_evaluation_results.json`, `peep03_error_analysis.json`); updated roadmap, register, decision log, blocker register and dataset registry. Commands: the four `scripts/eval/peep03_*.py` runners in order, then `pytest tests/test_peep03_evaluation.py -q` (**12 passed**), then `pytest tests/ -q` (**2,444 passed, 543 skipped, 46 subtests passed, 2 failed**), `npm run build` and `npm run lint` (`tsc --noEmit`, clean). The 2 full-suite failures (`test_die09c_temporal`, `test_die12_die11_followup::test_artifact_contract`) are **pre-existing at baseline**: committed DIE-09c/DIE-12 artifacts record stale harness hashes versus the unchanged DIE-12 harness; they reproduce in isolation and are unrelated to PEEP-03. Full-suite runs mutate tracked DIE-07…DIE-14 artifacts as a side effect; those files were restored, not committed. Performance (median, 5 runs after warm-up): lexical 4.9 ms, HTML 5.5 ms, legacy 0.3 ms, visual phash 63.8 ms, combined 10.9 ms; peak memory measured, deterministic repeat PASS. Illustrative alert burden at 1% prevalence: ~2,110 alerts/10,000 with ~2,084 false alerts (not production precision). No raw HTML/screenshots/credentials committed.

**Confirmations:** PEEP-02 ENGINEERING CLOSED WITH LIMITATIONS: **YES** · DETECTION IMPLEMENTATION AUDITED: **YES (15 capabilities)** · LEXICAL DETECTOR EXECUTED: **YES** · STATIC HTML DETECTOR EXECUTED: **YES** · VISUAL DETECTOR EXECUTED: **YES (perceptual hash only)** · MULTIMODAL ASSESSMENT EXECUTED: **YES (DIE-10 on HCD5; M5/M6 UNAVAILABLE)** · BENCHMARK LEAKAGE AUDITED: **YES** · GROUND-TRUTH TARGET LEAKAGE: **NONE (target never a detector input)** · FINAL TEST ACCESS: **NO** · FINAL TEST PREDICTIONS: **0** · NEW DATASET ACQUISITIONS: **0** · LIVE INTELLIGENCE REQUESTS: **0** · ACTIVE WEBSITE INSPECTIONS: **0** · EXTERNAL AI REQUESTS: **0** · FINANCIAL EXPENDITURE: **$0** · SHARED NEON ACCESSED: **NO** · PRODUCTION GENERATOR CHANGED: **NO** · PRODUCTION SCORING CHANGED: **NO** · UNIFIED POLICY PROMOTED: **NO** · GITHUB PUSH: **see delivery receipt** · EXACT-SHA CI: **see delivery receipt** · DEPLOYMENT: **NO** · EMPIRICAL DETECTION EFFECTIVENESS: **measured baseline; below all PEEP-04 objectives; no favorable fabrication**.
