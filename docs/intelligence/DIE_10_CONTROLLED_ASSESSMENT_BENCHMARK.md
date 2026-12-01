# DIE-10 — Controlled Assessment Benchmark

**Status:** controlled synthetic/policy-compliance benchmark, **UNCALIBRATED**. It establishes honest, deterministic behaviour on frozen fixtures; it is **not** empirical phishing detection accuracy. **Date:** 2026-11-30.

## 1. Scope and authority

Harness: `scripts/eval/die10_benchmark.py`. Artifacts (authoritative for numbers, markdown is a summary): `die10_frozen_policy.json`, `die10_controlled_cases.json`, `die10_legacy_vs_unified.json`, `die10_ablations.json`, `die10_mutations.json`, `die10_performance.json` under `docs/intelligence/benchmarks/artifacts/`.

- Benchmark version `die10-controlled-benchmark-v1`; policy version `die10-unified-assessment-policy-v1`; legacy comparator `die10-legacy-policy-v1`.
- Frozen policy SHA-256 `2f93284d748e47ddfece69d5ff421bb46e5e7247500a8a5f44a41f2d82e71afc`; execution SHA-256 `b084a08a57c778ac4683886981e9c673c7943b39b274054bc1a97aea6b035b30`.
- **Benchmark comparator is a frozen reference policy, not the live engine.** The live `core.assessment.UnifiedAssessmentEngine` is present (`AVAILABLE_ADAPTER_NOT_COUPLED`, engine SHA `26e4057b…`) but the cross-check is `NOT_RUN`. Therefore controlled benchmark outcomes must not be represented as a measurement of the shipped engine's accuracy.
- No live provider request, no Neon, no deployment, no human label, no new weight/threshold/probability.

## 2. Frozen cases and denominators

| Item | Measured value | Denominator |
|---|---|---|
| Frozen controlled cases | **96** (8 `POLICY_INVARIANT`, 88 `SYNTHETIC_CONTROLLED`) | all frozen cases excluding mutation-derived cases |
| Hard-negative cases | **68** | frozen cases labelled hard-negative by fixture design |
| Partitions | development 38 / held-out 44 / validation 14 | frozen case set |
| Leakage check | `pass = true`; 0 brands, campaigns, connected groups or duplicate entities across partitions; 0 unknown-grouping records | frozen grouping policy `die03-leakage-policy-v1` |
| Label-dependent metrics | `precision = UNKNOWN`, `recall = UNKNOWN` (`independent_labels_blocked`); PR curve, Brier and ECE **UNDEFINED** | no independent labels, no probabilities |

The held-out partition is held out **within synthetic fixtures**. It is not an independently labelled real-brand holdout and cannot support a detection-accuracy claim.

## 3. Legacy vs unified comparison (identical frozen evidence)

| Item | Measured value | Denominator |
|---|---|---|
| Eligible cases | **84 / 96** | cases passing the frozen safety gate before policy comparison |
| Identical frozen evidence | `true` | both policies evaluated on the same case payloads |
| Material dimensions compared | candidate_eligible, tier, priority, finding_emitted, conclusion, suppressed, abstained, ownership_effective, exclusions | frozen rule catalogue |
| Material disagreements | **84 cases** | distinct cases with any material dimension difference |
| Unexplained disagreements | **0** | disagreement guard requires zero unexplained differences; `pass = true` |
| Explanation source | frozen rule catalogue only; no post-hoc reasoning | same |
| Engine cross-check | **NOT_RUN** (`AVAILABLE_ADAPTER_NOT_COUPLED`) | live engine not coupled to frozen comparator |

The large disagreement count is expected: the unified policy abstains where the legacy policy emits a candidate on lexical evidence alone. It demonstrates a policy difference, **not** which policy is more accurate.

## 4. Ablations (family removal, identical budgets)

| Arm | Families enabled | Candidate-eligible | Abstention | Hard-negative escalation |
|---|---|---|---|---|
| `R0_LEGACY` | none (legacy comparator) | 84 | 0 / 96 | **56 / 64** |
| `R1_LEXICAL` | lexical | 74 | 74 / 96 | 0 / 64 |
| `R2_NATIVE_INFRA` | + native infra | 74 | 66 / 96 | 0 / 64 |
| `R3_VISUAL` | + visual | 74 | 66 / 96 | 0 / 64 |
| `R4_BEHAVIORAL` | + behavioral | 74 | 66 / 96 | 0 / 64 |
| `R5_TEMPORAL` | + temporal | 74 | 66 / 96 | 0 / 64 |
| `R6_FULL_UNIFIED` | + independent/reputation | 74 | **60 / 96** | 0 / 64 |

Interpretation: the legacy comparator escalates 56/64 hard negatives; unified arms abstain instead. Adding evidence families changes abstention (66 → 60 of 96) but produces **0 hard-negative escalations** in every unified arm. Incremental "useful conclusion" values are `UNKNOWN` (label-dependent; 0 independent labels). These are policy behaviours on synthetic hard negatives, not measured false-positive rates on real traffic.

## 5. Mutation testing

- **14 / 14 mutations passed**; **29 / 29 asserted invariants held**.
- Mutations exercise safety gates (verified-owned never auto-flagged, reserved sibling ineligible, tenant match, unattributed provider denial, timeout-not-removal, unsupported temporal rejection, no fabricated visual values, no new weight/threshold) and lineage/eligibility constraints.
- Mutation success means the frozen policy fails closed under controlled tampering. It does not validate a detector.

## 6. Stability and performance (local, in-process only)

- Determinism: 2 identical replay runs, **byte-identical** output.
- Stability: **96 / 96** frozen cases produced the same conclusion on replay.
- Error rate: **0 / 501** scheduled operations.
- Scenarios measured in-process with synthetic fixtures only: single candidate (1 evaluation, ~0.0001 s wall), eight candidates (~0.0005 s), 250 candidates (~0.031 s CPU reported), with explicit payload bytes and peak memory per scenario. Correlation overhead measured on identical evaluations: ~0.0015 s correlated vs ~0.0017 s uncorrelated (difference within noise; correlation is a grouping pass, not a score).
- **Production latency, contention, replica and multi-worker behaviour: NOT MEASURED.** No extrapolation performed.

## 7. Boundary

Controlled policy compliance (abstention, invariant holding, deterministic replay) is **not** empirical precision, recall or calibration. With 0 independent threat labels, precision and recall are UNKNOWN — never 0 — and PR curves, Brier score and ECE are undefined because no genuine probabilities or binary outcomes exist. See `DIE_10_CALIBRATION_AND_PROMOTION_REQUIREMENTS.md` for promotion conditions.
