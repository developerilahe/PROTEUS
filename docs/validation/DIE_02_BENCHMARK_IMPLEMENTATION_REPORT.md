# DIE-02 — Benchmark Implementation Report

## 1. Scope and decisions

**Benchmark infrastructure decision: PASS WITH LIMITATIONS.** A functioning, versioned, offline evaluation framework exists with ten suites, deterministic partitions, explicit denominators, leakage controls, historical reproduction and a budget-aware baseline. **G0 scientific evaluation decision: scope-specific** — historical/regeneration metrics reproduced; maliciousness precision, independent discovery effectiveness and real-world temporal effectiveness remain BLOCKED. **Product effectiveness verdict: NOT DEMONSTRATED.**

Baseline SHA `8618fcc37b233a6475e05dfc2132dec42cec4dcc`. No production detection code, ranking, scoring, budgets, ownership behavior, provider integration, schema, frontend business logic or deployment configuration was changed by DIE-02. A concurrent teammate UI/asset commit (`05a454f5`) was merged normally; its DomainManagement/briefing/Proteus scene changes were preserved and all validations re-run on the merged tree.

## 2. DIE-01 reconciliation performed

- `DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md`: added a reconciliation note distinguishing initial BLOCKED reproduction from final successful offline reproduction; resolved 410 vs 411 by the one `github.com` benign-overlap exclusion.
- `DIE_01_CAPABILITY_MATRIX.md`: corrected `shop.az → shop.az` as PSL-correct, replaced the wrong-eTLD+1 claim with the real multi-label/private-suffix limitation; acknowledged CP9.2I Gate A-R isolated PostgreSQL/RLS/concurrency and browser E2E PASS.
- `DIE_01_CORE_INTELLIGENCE_AUDIT.md`: separated synthetic display fields, fixture values, missing live fields and observed-but-discarded values.
- `DIE_01_GAP_REGISTER.md`: updated DIE-GAP-016/100/118 and documented shared root causes so 131 IDs are not treated as 131 independent defects.

## 3. Files created

- `evaluation/contracts.py`, `metrics.py`, `splits.py`, `offline.py`, `datasets.py`, `cli.py`, `scenarios.py`.
- `evaluation/adapters/baseline.py`; `evaluation/replay.py`.
- Suites: `evaluation/runners/{generation,discovery,association,evidence,classification,ranking,ownership,pipeline,efficiency,temporal}.py` (B1–B10).
- Tests: `tests/evaluation/{__init__,test_metrics,test_splits,test_datasets,test_baseline,test_rank49,test_synthetic_suites}.py`.
- CI: `.github/workflows/evaluation-ci.yml` (fast, offline, no secrets/datasets).
- `tests/evaluation/conftest.py`: autouse fixture clears CI-wide DB/NEON variables for evaluation tests only, so the offline guard is exercised rather than weakened. The first backend CI run failed 12 evaluation tests because the backend job exports database variables; local simulation of the full CI environment now gives 80 passed.
- Scripts: `scripts/audit/die02_baseline.py`.
- Docs: `docs/intelligence/DIE_02_BENCHMARK_SPECIFICATION.md`, `DIE_02_DATASET_REGISTRY_AND_ACQUISITION_PLAN.md`, `DIE_02_EVALUATION_INTEGRITY_POLICY.md`, `DIE_02_BASELINE_RESULTS.md`, this report; updated `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`.
- Artifacts under `docs/intelligence/benchmarks/artifacts/`: frozen manifests, historical reproduction, rank-49 trace, synthetic records, all-suite results. No raw restricted dataset was copied into Git.

## 4. Architecture decisions

- Production algorithms are wrapped, not duplicated: `BaselineAdapter` delegates to `core.permutations.generate`, `core.normalize`, `core.discovery.similarity`, `core.discovery.deduplication`, `VerificationScheduler`, `core.scoring.analyze_candidate` and `core.verification`. Caps are AST-read from source and asserted in tests.
- Evaluation labels use separate vocabularies from production enums, preventing accidental production changes.
- Every metric returns `MetricResult(value, numerator, denominator, undefined_reason)`; undefined precision stays undefined.
- Deterministic salted group splits with leakage reports; historical datasets are permanently development/regression data, never fresh held-out sets.
- `offline_boundary()` blocks sockets and rejects `NEON_*`/database configuration; the CLI enforces it for all suite runs.
- B8 declares `production_equivalent=False` and lists four adapter differences (no provider collection, ownership inventory not consulted, persistence modeled, offline facts unavailable).
- Synthetic scenarios report known baseline defects without weakening assertions.

## 5. Commands actually executed

- `python -m evaluation.cli list`, `validate --manifest ...`, `run --suite B1 --records ... --offline`, `run --all ... --offline`, `report`, `compare` — all exited 0; unknown suite exits 2 with a clean error.
- `python scripts/audit/die02_baseline.py --cp92a-data ... --cp92c-data ... --out ...` — historical reproduction artifact written; hashes matched committed manifests.
- `python -m pytest -p no:cacheprovider -q tests/evaluation --tb=short` — **80 passed**.
- Full backend suite (offline Mode A) — **915 passed, 432 skipped, 8 subtests passed**.
- Frontend tests 105 passed / 0 failed / 2 skipped; TypeScript lint exit 0; production build exit 0.

## 6. Security review

No shared Neon access; no `.env` credential inheritance; no live DNS/HTTP provider calls; no account/purchase/subscription; no deployment. Offline negative tests verify socket blocking and `NEON_*` rejection. Dataset manifests reject credential keys and DSNs. `db_safety.py` was not weakened. CI has no secrets/services and does not fail because restricted datasets are absent.

## 7. Limitations

Maliciousness precision/recall blocked (no reputation plus inspected-behavior labels); independent discovery blocked; B7 baseline fails because production ownership is unwired; B8 is not production-equivalent; real temporal lead time and false alerts/brand/day require timestamped monitoring populations; 80%+ of current suites are validated on synthetic or historical development data only. Dataset licensing for commercial ingestion is unresolved (see registry).

## 8. G0 decision

Infrastructure PASS WITH LIMITATIONS; scientific evaluation PASS for historical regeneration/funnel metrics only; BLOCKED for independent discovery, maliciousness accuracy and real-world temporal claims. DIE-03 may begin after owner review; no production improvement may be promoted on synthetic suite results alone.
