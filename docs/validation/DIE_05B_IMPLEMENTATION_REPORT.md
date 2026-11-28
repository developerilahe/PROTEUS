# DIE-05B — Stage 1 Implementation Report

**Status:** documentation only; no code, test, CI, provider, dataset, network or Neon change was made by this document. It records the repository state observed on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. A concurrent implementation agent is editing code; **final SHA, test counts, benchmark artifacts and G3 decisions are PENDING**. No real-world discovery effectiveness is claimed.

## 1. SHA / state

| Item | Verified value |
|---|---|
| Initial SHA (DIE-04 wiring baseline) | `e32f720c019bdd5eac931f70b4b96ea9b166913d` (`DIE_05A_IMPLEMENTATION_REPORT.md:3`) |
| DIE-05A commit / observed `HEAD` | `9d19b20f8683e199c725370d280b9b01d0fc4043` — "feat: add offline independent domain discovery experiments" (2026-11-29 01:24:02 +0400) |
| DIE-05B final SHA | **PENDING** — working tree had uncommitted DIE-05B edits at documentation time |
| DIE-05B authored docs | this report plus the four `docs/intelligence/DIE_05B_*.md` files; acquisition package and gap/roadmap status updated |

## 2. Files observed in the working tree (not owned by this document)

- Untracked new modules: `experiments/discovery/prefilter.py`, `experiments/discovery/corpus.py`, `experiments/discovery/adapters/nrd_sample.py`, `tests/discovery/fixtures/nrd_sample.json`, `tests/discovery/test_streaming_nrd.py`; later in the session `tests/discovery/test_benchmark.py` and `tests/discovery/test_matching_optimization.py` also appeared (working tree changing during documentation).
- Modified: `experiments/discovery/{adapters/__init__,brand_matching,contracts,normalization,replay,source_registry,attribution,metrics,runner}.py`; `app.py`, `domain_ownership/integration.py`, `tests/test_inspection_scheduling.py`, `tests/test_ownership_integration.py`.
- Benchmark artifact `docs/intelligence/benchmarks/artifacts/die05b_streaming_metrics.json` referenced by `test_streaming_nrd.py:44` was **not present** at verification; artifact generation/results are **PENDING**.
- Ownership of code corrections and DIE-05A document corrections belongs to the implementing agent and agent A respectively; this report does not modify those files.

## 3. Corrections recorded

- **Identity:** `normalization.py` adds `DERIVED_IDENTITY_FIELDS`, `IdentityConflictError`, `reconcile_source_identity()`; source-supplied derived fields are rejected on conflict and retained separately (`source_supplied`). `contracts.py` adds observation-level `observation_eligibility_reasons()` with identity/scope/future/stale/licence rejection reasons, `independently_observed_in(mode)`, `is_historical`/`is_reported`, `discovery_classification()` with `novelty_scope=supplied-prior-set-only`, and `threat_verdict=NO_THREAT_VERDICT` (`is_malicious` compatibility alias only). Details: `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md §1`.
- **NRD semantics:** `nrd_sample.py` uses a local `NEW_REGISTRATION` type, never relabels NRD as NOD/NOH, never derives registration/first-seen/activation time from snapshot or download time, discards personal WHOIS fields, and fails closed in `real` mode without explicit license authorization. Registry entry `nrd_sample` is `offline_only=True`, `license_status="UNRESOLVED"`.
- **Benchmark attribution / metric semantics:** inherited from `die05a_benchmark_metadata.json`; no v1/v2 relabelling, no cross-metric inference, all denominators explicit (`DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md §2–3`).
- **DIE-05A document identity:** authoring-time snapshots superseded by appended "Final implementation status"; corrections owned by agent A.

## 4. Optimizations recorded

- `prefilter.py`: `freeze_brands()` / frozen versioned SHA-256 brand index (≤32 cached), `FrozenAsset` pre-normalization, `candidate_indices()` sound-superset prefilter (exact M1/skeleton M3/asset indexes plus sound length and multiset bounds for M2), no unsound prefix/n-gram pruning.
- `brand_matching.py`: `MATCHING_VERSION=die05b-matching-v1` and algorithm fingerprint; exhaustive `match_reference`/`explain` retained; optimized `match` shares component/selection code.
- `adapters/__init__.py`: bounded streaming ingestion with `StreamLimits` (10,000 records/batch, 4 MiB batch, 256 KiB record, 1,000,000 total records, 512 MiB total in/out, 600 s, 250 candidates), NDJSON batch flush, SHA-256 checkpoints with prefix verification, resume, cancellation, default-deny archive policy, explicit `COMPLETE/INCOMPLETE/CANCELLED/FAILED`, `silently_truncated=False` invariant.
- `corpus.py`: frozen synthetic adversarial corpus (`die05b-corpus-v1`) with reserved suffixes only.
- Baseline, profiling, A/B equivalence and limits: `DIE_05B_DISCOVERY_PERFORMANCE_REPORT.md`.

## 5. Benchmarks

Reproduced synthetic baseline from `die05a_scaling_metrics.json`: 10,000 records × 16 brands = **166.1057 s**, 60.2 rec/s, 20,756,199 B traced peak, 2,294,575 B input; 100,000 records blocked by `MAX_RECORDS=10000`. Read-only profiling (2026-11-29) attributed 14.335 s of a 16.960 s cProfile run to repeated `_brand_terms`; tracemalloc A/B showed 15.7936 s traced vs 2.8011 s untraced on 1k×16. In-memory hoist diagnostic: identical scores, 2.4438 s → 0.3965 s (6.16×) untraced. **Final DIE-05B benchmark values and `match` vs `match_reference` equivalence: PENDING.**

## 6. Tests and CI

- DIE-05A recorded results (`DIE_05A_IMPLEMENTATION_REPORT.md:27`): backend offline 1,212 passed / 432 skipped / 8 subtests; discovery 70 passed; evaluation 110 passed; frontend 105 passed / 0 failed / 2 skipped, lint 0, build 0; D0/D1/D2 12/12 steps and 11/11 mutations rejected.
- DIE-05B test suite in progress: `tests/discovery/test_streaming_nrd.py` contains 12 tests (NRD field/PII semantics, licence gating, registry status, cross-batch dedup, checkpoint resume, cancellation/limits, byte limits, malformed input, archive policy, 100k streaming, 1M streaming, streaming metrics artifact). **Results PENDING**; the referenced streaming metrics artifact was absent at verification.
- **CI:** no CI workflow change made or authorized by this document; existing CI preserved. Final DIE-05B CI outcome: **PENDING**.

## 7. Limitations

Experimental only; synthetic controlled data; no provider activation, download, live scan, dataset, Neon or production integration; instrumented timings are environment-specific; instrumentation overhead (~5.6× for tracemalloc on 1k×16) makes naive before/after comparisons invalid; identity/eligibility corrections require final test validation; ownership evidence remains pure-helper/mocked-session, not DB-backed; no owner-signed inventory, no independent labels, no licensed source.

## 8. Stage decisions

- **Stage 1 (experimental engine, performance, integrity, streaming/NRD readiness):** implementation in progress; acceptance **PENDING** final SHA, full suite, equivalence, mutation and benchmark artifact. No G3-A/G3-B pass is asserted.
- **Stage 2 (owner-authorized source acquisition):** **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED.** Staged recommendation: free WhoisFreaks daily NRD sample pilot first ($0, one ≤10k snapshot), ICANN CZDS secondary only after scalability is assessed (`DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md`, `DIE_05B_REAL_OBSERVATION_RESULTS.md`).
- **Stage 3 (comparative real-data evaluation and source selection, G3-C):** **NOT STARTED**; requires independent labels and licensed data. DIE-06 production architecture (G4) remains deferred. Production discovery gaps are **not closed** (`DIE_01_GAP_REGISTER.md`).


## Final results and decisions

Implementation SHA: `9b8485093fabaec59758052ba1477e64182bfade`. Benchmark re-execution artifact: `die05b_die05a_reexecution_9b8485093fabaec59758052ba1477e64182bfade.json`. Backend offline suite 1,212 passed, 432 skipped, 8 subtests; discovery 139 passed, 1 skipped; evaluation 110 passed; backend with verified disposable PostgreSQL 100 targeted ownership/browser tests passed; frontend 105 passed / 0 failed / 2 skipped, lint 0, build 0. Stage 1 engineering readiness: PASS WITH LIMITATIONS (1M streaming incomplete; no real data). Stage 2 real observation pilot: BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED. Empirical discovery effectiveness: NOT DEMONSTRATED. Product effectiveness: NOT DEMONSTRATED.

