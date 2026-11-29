# DIE-05B — Stage 1 Implementation Report

**Status:** documentation / artifact metadata only; no code, test, CI, provider, dataset, network, live request or Neon change was made by this document. It records the repository state observed on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. Stage 2 corrections below reconcile already-recorded results (§5, §8) against committed artifacts; they change no measurement. No real-world discovery effectiveness is claimed.

## 1. SHA / state

| Item | Verified value |
|---|---|
| Initial SHA (DIE-04 wiring baseline) | `e32f720c019bdd5eac931f70b4b96ea9b166913d` (`DIE_05A_IMPLEMENTATION_REPORT.md:3`) |
| DIE-05A commit / observed `HEAD` | `9d19b20f8683e199c725370d280b9b01d0fc4043` — "feat: add offline independent domain discovery experiments" (2026-11-29 01:24:02 +0400) |
| DIE-05B final SHA | `6526d1fb373019d99c71358bf6b5f86021573a35` (current `HEAD`, 2026-11-29T05:43:42Z) — supersedes the authoring-time PENDING marker |
| DIE-05B authored docs | this report plus the four `docs/intelligence/DIE_05B_*.md` files; acquisition package and gap/roadmap status updated |
| DIE-05A re-execution SHA | `9b8485093fabaec59758052ba1477e64182bfade` — artifact generated from this clean commit, **not** from `6526d1fb` |
| Earlier implementation SHA | `4e823e40620176e8cb5adf222de65c4616f1c0ac` — origin of `die05b_matching_equivalence.json` / `die05b_streaming_metrics.json` / the strategy artifact; normalization commits `eb7fcae4` and `6526d1fb` followed |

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

Reproduced synthetic baseline from `die05a_scaling_metrics.json`: 10,000 records × 16 brands = **166.1057 s**, 60.2 rec/s, 20,756,199 B traced peak, 2,294,575 B input; 100,000 records blocked by `MAX_RECORDS=10000`. Read-only profiling (2026-11-29) attributed 14.335 s of a 16.960 s cProfile run to repeated `_brand_terms`; tracemalloc A/B showed 15.7936 s traced vs 2.8011 s untraced on 1k×16. In-memory hoist diagnostic: identical scores, 2.4438 s → 0.3965 s (6.16×) untraced.

**Corrected final benchmark accounting (Stage 2):**

- **Matching workload = 2,000 records × 16 brands, not 10,000.** `die05b_matching_equivalence.json` `after`: wall **12.8335 s**, CPU 10.6406 s, `match()` stage 1.8756 s, **155.8 rec/s**, 10,263,094 B peak. Its like-for-like `before.2000` row: 45.3238 s, `match()` 35.0657 s, 44.1 rec/s (18.7× / 3.53×). The **166.1057 s / 60.2 rec/s** DIE-05A figure is the 10,000 × 16 instrumented full multi-brand matching baseline; the separate `before.10000` diagnostic is 213.9799 s / 46.7 rec/s. No optimized 10,000-record matching run exists. Equivalence: 400/400 identical across M1–M4, zero prefilter false negatives.
- **Throughputs are different pipelines.** Streaming ingestion: 1k 958.7, 10k 1,524.1, **100k 1,095.5 rec/s** (`die05b_streaming_metrics.json`). Full multi-brand matching: **155.8 rec/s** at 2,000 records. Do not interchange them.
- **Partial 1M:** `observations_written=424264`, `runtime_seconds=427.3107`. Processed rate = **424,264 / 427.3107 ≈ 993 rec/s**. The artifact's `records_per_second=2340.2` is 1,000,000 **requested** / elapsed and is not processed throughput. Status **INCOMPLETE** (`output_bytes` truncation, `complete=false`, `source_complete=false`, `silently_truncated=false`); **no extrapolation** — only the 100k row is complete.
- **Storage amplification:** 100k input 15,888,891 B (15.89 MB) → NDJSON output 127,266,670 B (127.27 MB), **~8.01×**.
- **Attribution:** final implementation `6526d1fb…`; DIE-05A re-execution from clean `9b848509…`; matching/streaming artifacts carried forward unchanged from `4e823e40…`; strategy artifact regenerated/normalized at `eb7fcae4` / `6526d1fb`. Full hashes/timestamps: `docs/intelligence/benchmarks/artifacts/die05b_benchmark_metadata.json`.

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

Final implementation SHA: `6526d1fb373019d99c71358bf6b5f86021573a35`. The DIE-05A re-execution artifact `die05b_die05a_reexecution_9b8485093fabaec59758052ba1477e64182bfade.json` was generated from clean SHA `9b8485093fabaec59758052ba1477e64182bfade` and is **not** an execution against `6526d1fb`. Backend offline suite 1,212 passed, 432 skipped, 8 subtests; discovery 139 passed, 1 skipped; evaluation 110 passed; backend with verified disposable PostgreSQL 100 targeted ownership/browser tests passed; frontend 105 passed / 0 failed / 2 skipped, lint 0, build 0. Stage 1 engineering readiness: PASS WITH LIMITATIONS (1M streaming incomplete at ~993 rec/s processed; no real data). Stage 2 real observation pilot: BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED. Empirical discovery effectiveness: NOT DEMONSTRATED. Product effectiveness: NOT DEMONSTRATED.

Stage 2 reporting corrections (no measurement changes): generation-only D0 has **zero independent observations and no hidden source** (`observed_pool=0`, `by_source={}`); its `observed_entities=18` is frozen-reference overlap. The recorded 2,001 generated entities are the six-brand deduplicated union under a **per-brand** 2,000 cap (read-only re-execution: `[326, 303, 330, 330, 349, 373]` per brand, 10 cross-brand duplicates), with retention separately capped at 250. `NO_THREAT_VERDICT` means **absence of threat classification, not benignness**. Discovered names remain eligible for hard-negative sampling and false-positive burden measurement; the exclusion clause at `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md:55` is superseded and must be removed by its owner (agent A). Details: `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md` and `die05b_benchmark_metadata.json`.

