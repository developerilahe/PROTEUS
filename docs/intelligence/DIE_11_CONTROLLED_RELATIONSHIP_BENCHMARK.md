# DIE-11 — Controlled Relationship Benchmark

**Status:** controlled synthetic/policy-compliance benchmark, **UNCALIBRATED**. It establishes honest, deterministic relationship behaviour on frozen fixtures; it is **not** empirical campaign detection accuracy, attacker attribution or a common-control probability. **Date:** 2026-11-30.

## 1. Scope and authority

Harness: `scripts/eval/die11_benchmark.py`. Authoritative artifacts (markdown is a summary): `docs/intelligence/benchmarks/artifacts/die11_controlled_cases.json`, `die11_c0_c6_comparison.json`, `die11_hard_negatives.json`, `die11_hub_weak_bridge.json`, `die11_cluster_stability.json`, `die11_performance.json`.

- Benchmark version `die11-controlled-relationships-v1`; policy version `die11-relationship-policy-v1`; comparator `die11-legacy-relationship-policy-v1`.
- Final re-read hashes (artifact-authoritative): cases SHA-256 `6d9e9a5e…`, config SHA-256 `0f11c1d1…`, execution SHA-256 `156fe787…`, implementation SHA-256 `109bdd03…` (full values in each artifact `hashes` object).
- **The comparator is a frozen reference policy, not the shipped engine.** `assessment_backend.backend_status = AVAILABLE_ADAPTER_NOT_COUPLED`, `cross_check = NOT_RUN`. Seven authored-seam backend invariants were exercised (`7/7 PASS`: cross-tenant denial, restricted-evidence denial, stale replay, missing lineage, distinctive-infra vs asset-support-only, authored hub detection, no all-pairs), but no end-to-end engine-vs-benchmark equivalence is claimed.
- Execution contract: `network = FORBIDDEN`, `provider_calls = 0`, `new_collection = 0`, `all_pairs_explosion = FORBIDDEN`, `scoring_promotion = FORBIDDEN`.

## 2. Frozen cases and denominators

| Item | Measured value | Denominator |
|---|---|---|
| Frozen controlled cases | **92** | all frozen controlled relationship cases |
| Case kinds | 56 `HARD_NEGATIVE`, 20 `POSITIVE`, 16 `STRUCTURAL` | 92 frozen cases |
| Partitions | development 50 / heldout 17 / validation 25 | 92 frozen cases |
| Leakage check | `pass = true`; 0 brands, campaigns, connected groups or duplicate entities across partitions; 0 unknown-grouping records | grouping policy `die03-leakage-policy-v1`, `family_id` is the split unit |
| Expected supported / forbidden pairs | 34 / 86 | frozen expectation catalogue |
| Empirical precision / recall | `UNKNOWN` (`independent_labels_blocked`) | 0 independent threat labels; never 0 |
| Calibration | `BLOCKED`; 0 new weights/thresholds/probabilities; `scoring_promotion = FORBIDDEN` | no labels, no probabilities |

The held-out/validation partitions are **within synthetic fixtures** and contain no independently labelled real brands. "Controlled precision/recall" below use explicit controlled pair denominators only and must not be reported as threat-detection metrics.

## 3. C0–C6 comparison (identical frozen evidence)

Arms: **C0_LEGACY**, **C1_TYPED_INFRA**, **C2_HUB_SAFEGUARDS**, **C3_CERT_REGISTRATION**, **C4_VISUAL_BEHAVIORAL**, **C5_TEMPORAL**, **C6_CORROBORATION_OWNERSHIP** (additive safeguards applied in that order).

| Arm | Controlled precision (supported / emitted) | Controlled recall | Cluster merges | Duplicate edges | Temporal-incompatible edges | Stability | Traceability | Safety failures |
|---|---|---|---|---|---|---|---|---|
| C0_LEGACY | 34/86 = 0.3953 | 34/34 = 1.0 | 98 | 22/86 | 4/86 | 92/92 | 258/258 | 0 |
| C1_TYPED_INFRA | 34/84 = 0.4048 | 34/34 = 1.0 | 94 | 22/84 | 4/84 | 92/92 | 256/256 | 0 |
| C2_HUB_SAFEGUARDS | 34/42 = 0.8095 | 34/34 = 1.0 | 16 | 22/42 | 4/42 | 92/92 | 254/254 | 0 |
| C3_CERT_REGISTRATION | 34/42 = 0.8095 | 34/34 = 1.0 | 16 | 22/42 | 4/42 | 92/92 | 254/254 | 0 |
| C4_VISUAL_BEHAVIORAL | 34/42 = 0.8095 | 34/34 = 1.0 | 16 | 22/42 | 4/42 | 92/92 | 254/254 | 0 |
| C5_TEMPORAL | 34/38 = 0.8947 | 34/34 = 1.0 | 8 | 22/38 | 0/38 | 92/92 | 254/254 | 0 |
| C6_CORROBORATION_OWNERSHIP | **34/34 = 1.0** | 34/34 = 1.0 | **0** | **0/34** | **0/34** | 92/92 | 232/232 | 0 |

Interpretation: the precision rise is driven by **suppression of unsupported emitted pairs** (denominator 86 → 34), not by discovering more supported pairs (numerator stays 34). Cluster merges fall 98 → 0 and all duplicate/temporal errors are removed at C6. Stability is 92/92 on every arm; traceability is complete on every arm. This is policy behaviour on synthetic fixtures, **not** a measured real-world false-positive rate or campaign detection rate.

Legacy-vs-full comparison: **52 material C0/C6 disagreements / 52 cases**, **0 unexplained**, with explanations from the frozen rule catalogue only. Safety invariants: **552 / 552 pass**, `safety_guard.pass = true`, `disagreement_guard.pass = true`, `safety_invariant_failures = []`.

## 4. Hard negatives, hubs and weak bridges

| Item | Measured value | Denominator |
|---|---|---|
| Hard-negative cases | **56** (14 scenarios × 4 cases) | all frozen hard-negative cases |
| C6 unsupported hard-negative relations | **0** (`guard.pass = true`) | all frozen expected forbidden pairs (86) |
| Hub cases | **38** | all frozen hub-inflation structural cases |
| Weak-bridge cases | **2** | all frozen weak-bridge structural cases |
| C6 hub edges / weak-bridge merges | **0 / 0** (`guard.pass = true`) | 38 hub + 2 weak-bridge cases |

Hard-negative scenarios: `CDN_HUB`, `ASN_HUB`, `COMMON_NAMESERVER`, `COMMON_HOSTING`, `WILDCARD_SAN`, `GENERIC_FAVICON`, `GENERIC_TEMPLATE`, `APPROVED_IDP`, `PAYMENT_PROCESSOR`, `CROSS_TENANT`, `RESTRICTED_EVIDENCE`, `TEMPORAL_INCOMPATIBLE`, `OWNERSHIP_RESEMBLANCE`, `STALE_REPLAYED`. At C0, CDN/ASN/nameserver/hosting/SAN/favicon/template/IdP/payment/temporal scenarios each emit 4 edges; at C6 all emit 0; cross-tenant, restricted-evidence, ownership-resemblance and stale-replay scenarios emit 0 on both arms. The benchmark authors a hub degree threshold of 8; engine structural thresholds are `HUB_DEGREE_THRESHOLD = 6` / `HUB_PREVALENCE_THRESHOLD = 6`.

## 5. Performance (local, in-process only)

- Sizes: 100 / 1,000 / 10,000 entities × 4 profiles (`low_degree`, `high_degree`, `multi_tenant`, `historical_versions`) = **12 scenarios**; **0 / 12 errors**.
- Representative per-scenario wall times: 100 entities ~0.010–0.023 s; 1,000 entities ~0.11–0.27 s; 10,000 entities ~2.90–13.68 s (slowest: 10,000 historical versions, ~13.68 s, peak memory ~65.8 MB, 16,667 edges).
- Incremental recluster after one update: ~0.0002 s at 100 entities, ~0.047 s at 10,000.
- Determinism: **2 replay runs, byte-identical**; edges derive from an inverted resource index, never an entity cross product.
- Local PostgreSQL identity (`die07b-disposable-marker`, database `proteus`, non-Neon) recorded a database size ~35.2 MB and one measured query latency ~0.00052 s; this is a controlled measurement, not production contention.
- **Production latency, replica/multi-worker behaviour, host loss and volume replacement: NOT MEASURED. No extrapolation performed.**

## 6. Boundary

Controlled policy compliance (abstention/suppression, invariant holding, deterministic replay, bounded graph traversal) is **not** empirical precision, recall, calibration or campaign attribution. With 0 independent threat labels, empirical precision and recall are UNKNOWN — never 0 — and PR curves, Brier score and ECE are undefined because no genuine probabilities or binary outcomes exist. No common-control probability, attacker attribution, campaign detection rate, new weight or policy promotion is produced. See `DIE_11_RELATIONSHIP_SECURITY_AND_ATTRIBUTION_BOUNDARIES.md` and `docs/validation/DIE_11_IMPLEMENTATION_REPORT.md`.
