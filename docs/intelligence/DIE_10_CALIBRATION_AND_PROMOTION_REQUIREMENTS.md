# DIE-10 — Calibration and Promotion Requirements

**Status:** requirements only. DIE-10 is an uncalibrated, shadow/experimental assessment. This document creates no weight, threshold, probability, calibration result, gate pass or promotion. **Date:** 2026-11-30.

## 1. What is deliberately blocked

The DIE-10 engine emits **deterministic ordinal triage labels** (brand relevance, threat assessment, evidence confidence, investigation priority, potential impacts, ownership context). It emits no probability, no probability surrogate and no numeric risk score. Independent threat labels are unavailable (0 completed labels / 20–30 required held-out brands). Consequently:

| Metric | Status | Reason |
|---|---|---|
| Precision | **UNKNOWN** (never 0) | 0 independent positive/negative labels; denominator not established. |
| Recall | **UNKNOWN** (never 0) | 0 labelled positives; generated candidates and matcher relevance are not labels. |
| PR curve / PR-AUC | **UNDEFINED** | Requires labels and a continuous score or probability; the engine produces neither. |
| Brier score | **UNDEFINED** | Requires genuine probabilities and binary outcomes; no probability is emitted. |
| Expected Calibration Error (ECE) | **UNDEFINED** | Requires probabilities binned against observed label frequencies; no probabilities and no labels. |
| ROC-AUC / F1 / accuracy | **UNDEFINED** | Require labels plus a score; neither condition holds. |
| False-high-alerts/brand/day | **NOT MEASURED** | Requires production-time labelled exposure; controlled fixtures are not a population. |
| Cost per labelled true positive | **UNKNOWN** | Requires labels and a cost model; both absent. |

`NO_THREAT_VERDICT`, reputation `no-match`, timeout and `UNAVAILABLE` are **not** benign labels and must never be counted as negatives. Reporting `0` for any blocked metric would fabricate a measurement.

## 2. What controlled benchmarks do establish

The controlled benchmark (`scripts/eval/die10_benchmark.py`, artifacts under `docs/intelligence/benchmarks/artifacts/die10_*.json`) measures **policy compliance and honest failure behaviour on synthetic cases**: eligible/excluded evidence accounting, forbidden-inference rejection, deterministic replay, ablation/mutation outcomes and local-only performance. These are consistency checks, not accuracy estimates. A controlled case passing does not imply a real phishing site was detected or that an analyst was protected.

The real application/browser E2E (`tests/test_die10_browser_e2e.py`) establishes that the API and UI preserve provenance, policy version and calibration status, that the shadow envelope is produced from actually collected evidence, that legacy classification is unchanged, that retrieval/export/refresh behave, and that tenant boundaries hold. It does not establish empirical detection quality.

## 3. Explicit promotion conditions

No condition below is met by DIE-10. Promotion requires **all** of the following, evidenced in artifacts and signed by the owner:

1. **Independent labels.** A completed, blinded annotation set over 20–30 held-out brands with annotator identity, adjudication rule, positive/negative population and ground-truth timestamps. Matcher relevance, generated permutations and `NO_THREAT_VERDICT` are ineligible.
2. **Credible benchmark population.** Frozen manifest, brand/campaign-grouped splits, explicit denominators, leakage checks and a negative population. `die02`/`die05C` blocked label partitions are not reused as if populated.
3. **Equal-budget comparison.** Legacy versus unified evaluated on the same evidence budget and same entity set, with measured disagreements and an explanation of every unexplained disagreement before any change to authoritative classification.
4. **Ownership safety.** Zero verified-owned/authorized domains auto-flagged; zero false suppressions of independent compromise; reserved sibling TLDs ineligible. Evidence: G2 invariants plus the controlled ownership step in the browser E2E.
5. **Tenant and sink safety.** All derived, report, export, AI and display sinks enforce provenance (`INCOMPLETE_LINEAGE` / `TENANT_MISMATCH` denied); foreign-tenant access denied; no cross-tenant fallback.
6. **Freshness and lineage completeness.** Every admitted observation carries source, outcome, collection/proteus times, method version and data-use restrictions; stale/expired/denied/unsupported kinds remain first-class and are never cleaned into benign values.
7. **Durability and concurrency.** Replica / multi-worker and host-loss behaviour currently NOT MEASURED; must be evidenced before any production claim.
8. **Calibration method (only if probabilities are later introduced).** A named, owner-approved probability model with calibration protocol may make Brier/ECE computable. Until genuine probabilities exist, those metrics remain UNDEFINED and no threshold may be justified by them.
9. **Owner gate decision.** G3-B (licensed discovery), G3-C (independent labels + incremental coverage) and G4 (equal-budget lineage/idempotency) remain NOT PASSED; DIE-06 production promotion remains DEFERRED. Shadow output does not bypass a gate.

## 4. What DIE-10 does not change

No scoring weight, threshold, tier, confidence delta, threat probability, alert, campaign, connector, deployment or provider activation is created by DIE-10. The provisional weights of the existing evidence-aware assessment are untouched. The envelope is `SHADOW_EXPERIMENTAL` and the legacy score/tier/takedown rules remain authoritative.
