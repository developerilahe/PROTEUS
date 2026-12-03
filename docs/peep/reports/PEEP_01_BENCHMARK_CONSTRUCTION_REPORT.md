# PEEP-01 — Independent Benchmark Construction Report

Baseline: `3a33af09538a33c5740e81a0727b2e085d2696c2`. Decision: **PARTIAL —
PEEP-01 infrastructure and documentation established; benchmark acquisition and
construction remain incomplete.** No production scoring, discovery or deployment
changes. No live AI, external intelligence requests or shared Neon access.

## 1. Datasets acquired

1 qualifying dataset: PhreshPhish test-000.parquet (55,340,975 bytes, SHA-256
9f39da27054a910c15168032756d5869da1fd36db012e192f5b0a3ae9f842021). 1,000 rows:
453 phish / 547 benign, 157 non-null brand targets, 335 distinct target values.
CC BY 4.0, research use. Retention: 30 days. Raw data stored outside Git.

No qualifying independent datasets for discovery (0 acquired). No human-reviewed
annotations (0).

## 2. Evaluation infrastructure

Existing `evaluation/` components reused: contracts (EvaluationRecord), metrics,
offline guards, scenarios, runners (discovery, generation). New PEEP-specific
tests not yet implemented. Dataset integrity checks: SHA-256 verification of
acquired parquet. Leakage tests: target field excluded from prediction path
(verified in DIE-16C1).

## 3. Leakage and integrity

- SHA-256 verified against HuggingFace listing.
- No duplicate URLs or canonical collisions in 1,000 rows.
- Target field is ground-truth brand; excluded from prediction inputs.
- No indirect leakage detected.

## 4. Benchmark coverage

Brand profiles: 0 independently configured (5 reused from DIE-05). Positives: 0
independently documented. Negatives: 0 hard negatives acquired. Historical
evidence: URL-level only (no DNS/TLS/registration/visual/behavioral).

## 5. PEEP-02/03 readiness

- PEEP-02 (discovery): NOT READY — no independently labelled discovery
  benchmark, G3-C NOT PASSED, 0 independent labels.
- PEEP-03 (multimodal detection): PARTIALLY READY — PhreshPhish provides
  1,000 URL-level samples with phish/benign labels; no visual/behavioral/
  infrastructure evidence available.

## 6. Outstanding blockers

6 blockers in `PEEP_BLOCKER_REGISTER.md`: G3-B/C/G4 (HIGH), dataset
acquisition (MEDIUM), independent labels (MEDIUM), historical evidence (MEDIUM),
MISP compatibility (LOW), Windows CI noise (LOW), worker deployment (LOW).

## 7. Acquisition accounting

1 PhreshPhish parquet (55,340,975 bytes). 0 external requests this checkpoint.
0 new datasets. 0 live AI. $0. No shared Neon, no deployment.

## 8. CI

Backend, Frontend and Evaluation CI verified on final SHA after commit.

---

**PEEP DOCUMENTATION COMMITTED:** YES
**GITHUB PUSH:** YES
**RAW RESTRICTED DATA COMMITTED:** NO
**UNTOUCHED FINAL TEST PRESERVED:** YES (single held-out PhreshPhish sample)
**FINANCIAL EXPENDITURE:** $0
**LIVE AI REQUESTS:** 0
**ACTIVE WEBSITE INSPECTIONS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO

Stop after PEEP-01.