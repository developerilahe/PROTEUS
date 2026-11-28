# DIE-05B — Discovery Engine Performance Report (Stage 1)

**Status:** documentation only. No code, test, CI, provider account, download, network collection, Neon access or production integration was performed by this document. All figures below are either (a) read from committed artifacts, (b) read from the working tree on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`, or (c) from the two read-only diagnostics recorded in §2–§4. Concurrent implementation work is active: final post-optimization benchmark and test results are **PENDING**. Nothing here claims real-world discovery effectiveness or internet-scale capacity.

**Governing boundary:** DIE-05 remains **E only** under Gate G3 (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`). Production caps are unchanged: 2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations.

## 1. Reproduced baseline

Source: `docs/intelligence/benchmarks/artifacts/die05a_scaling_metrics.json` (committed at `9d19b20f8683e199c725370d280b9b01d0fc4043`; `result_kind=synthetic_controlled`, `offline=true`). Script: `scripts/audit/die05a_scaling.py:41-64` (parse → normalize → `brand_matching.match(..., "M4")` with `tracemalloc` active).

| Records | Brands | Runtime (s) | Records/s | Peak traced bytes | Input bytes | Brand matches |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 1 | 2.2585 | 442.8 | 8,451,738 | 227,458 | 1,000 |
| 1,000 | 16 | 15.5253 | 64.4 | 1,979,090 | 227,458 | 0 |
| 1,000 | 64 | 58.4720 | 17.1 | 2,032,541 | 227,458 | 0 |
| 10,000 | 1 | 28.3183 | 353.1 | 20,994,583 | 2,294,575 | 10,000 |
| **10,000** | **16** | **166.1057** | **60.2** | **20,756,199** | **2,294,575** | **0** |
| 100,000 | 16 | **BLOCKED** | — | — | — | — |

The requested baseline is the last measured row: **10,000 records × 16 brands = 166.1 s (~60 records/s, 20.8 MB peak, 2.29 MB input)**, matching `DIE_05A_IMPLEMENTATION_REPORT.md:27`. 100,000 records were not executed: the legacy adapter enforces `MAX_RECORDS=10000` / `MAX_SNAPSHOT_BYTES` and must not be silently truncated as complete (`die05a_scaling_metrics.json:72-74`).

Two interpretation caveats: (1) all timings are **tracemalloc-instrumented wall time**, not uninstrumented throughput (§2); (2) the 16- and 64-brand rows are *non-matching* workloads (fixture names `acmebank-*` vs brand tokens `brand0…`), so they measure exhaustive all-brand scanning with no similarity hits; a match-heavy workload may cost more.

## 2. Profiling evidence (read-only diagnostics, 2026-11-29)

**cProfile**, 1,000 records × 16 brands, full parse+normalize+match path, `PYTHONDONTWRITEBYTECODE=1`, Python 3.14: wall 17.2961 s; `cProfile` 32,828,144 calls / 16.960 s cumulative. Top cumulative frames:

| Calls | Cumulative (s) | Frame |
|---:|---:|---|
| 35,000 | 15.657 | `core/identity.py:541 parse_domain_identity` |
| 16,000 | 14.335 | `experiments/discovery/brand_matching.py:146 _brand_terms` (pre-optimization file state) |
| 73,000 | 9.052 | `core/identity.py:442 _idna_pair` |
| 242,861 | 6.764 | `idna/core.py:558 ulabel` |
| 243,354 | 5.862 | `idna/core.py:442 check_label` |
| 35,000 | 2.327 | `core/identity.py:405 confusable_skeleton` |
| 70,000 | 1.290 | `core/identity.py:272 _psl_lookup` |
| 1 | 1.124 | `adapters/passive_dns.py:73 parse_snapshot` |
| 1,000 | 0.875 | `normalization.py:178 normalize_observation` |
| 16,000 | 0.770 | `brand_matching.py:192 _components` |

**Instrumentation A/B** on the same 1,000 × 16 workload: full pipeline **2.8011 s without `tracemalloc`** vs **15.7936 s with `tracemalloc`** (peak 2,119,135 B). The committed artifact's 15.5253 s is consistent with the traced run; the ~5.6× gap is instrumentation overhead, not code speed. Profiling adds further overhead. Before/after comparisons must use identical instrumentation and machine state.

## 3. Bottlenecks and optimization decisions

**Bottleneck 1 — brand-derived identity work repeated per record.** Pre-optimization `_evaluate` called `_brand_terms(profile)` inside the per-observation × per-brand loop (16,000 calls for 1,000 × 16), each re-running IDNA/UTS#46 parsing, confusable skeletons, name tokenization and asset normalization. Cost scales as O(records × brands) even when no brand can match.

**Bottleneck 2 — no candidate narrowing.** Every record was scored against every brand; M2 called `similarity_ratio` for all lexical terms; `match` built a full per-brand `details` structure.

**Bottleneck 3 — whole-snapshot materialization.** `parse_snapshot` built lists of all observations/records in memory; the legacy 10,000-record cap blocked larger inputs.

**Decisions (working-tree implementation, PENDING final validation):**
- `experiments/discovery/prefilter.py`: `freeze_brands()` computes every brand-derived value once under a versioned SHA-256 fingerprint (`die05b-frozen-v1`, cache ≤32 `BrandIndex` entries); `FrozenAsset` pre-normalizes exclusions/approved assets; `candidate_indices()` is a **sound superset** filter using exact M1 token/domain indexes, M3 skeleton indexes, asset indexes, an M2 length window and character-multiset lower bounds for Damerau–Levenshtein, plus a per-record similarity cache. Prefix/suffix and n-gram pruning are explicitly rejected as unsound (false-negative risk). `BrandProfile.metadata` is excluded from the fingerprint because the matcher never reads it.
- `experiments/discovery/brand_matching.py`: `MATCHING_VERSION = die05b-matching-v1` with an algorithm fingerprint; exhaustive `match_reference`/`explain` preserved; optimized `match` shares the same component/selection code, so only prefilter soundness can affect equivalence.
- `experiments/discovery/adapters/__init__.py`: `StreamLimits`/`StreamAccountant`/`StreamCursor`/`StreamReport` add bounded JSON-array streaming with per-batch limits distinct from whole-experiment limits, NDJSON flushing, SHA-256 prefix checkpoints, resume, cancellation, default-deny archive policy (flat `.json/.jsonl/.ndjson` members only) and explicit `COMPLETE/INCOMPLETE/CANCELLED/FAILED` status. Limits include 10,000 records/batch, 4 MiB batch, 256 KiB record, 1,000,000 total records, 512 MiB total input/output, 600 s runtime and 250 candidates. Partial work is never reported complete; no silent truncation.
- Production caps, budgets and safety gates are untouched.

## 4. Equivalence evidence

A read-only diagnostic hoisted brand-term derivation in memory (16 cached entries) over the same 1,000-record × 16-brand snapshot: score maps were **identical** (`EQUIVALENT True`) and match-only wall time fell from **2.4438 s to 0.3965 s (6.16×)**. This supports the freeze decision but is **not** the committed implementation.

**Final equivalence — PENDING:** `match` vs `match_reference` over all controlled records/brands/strategies, mutation suite and frozen manifests must pass before any optimization is accepted. The exhaustive path is retained specifically for this check.

## 5. Scaling and memory

Baseline scaling is roughly linear in records × brands (1k/16 → 15.5 s; 10k/16 → 166.1 s; 1k/64 → 58.5 s), dominated by §3 bottleneck 1. Baseline traced peaks were ~2.0 MB at 1k and ~20.8 MB at 10k; input was 227 kB / 2.29 MB. The pilot snapshot size (≤10,000 records) is comparable to the baseline's 10k row, but the pilot proposes 20–30 brands (not 16), so runtime is **PENDING** and must be measured under the frozen protocol.

The streaming path permits explicitly configured runs up to 1,000,000 records / 512 MiB with memory bounded by batch size rather than input size, but no 100k/1M execution has been recorded. **PENDING:** measured 100k/1M runtime, peak memory, batch counts, checkpoint/resume behavior and candidate-drop accounting.

## 6. Limits and verdict

- Synthetic controlled local records only; **not** internet-scale capacity evidence (`die05a_scaling_metrics.json:5`).
- Instrumented timings are environment-specific; no cross-machine before/after claim.
- No real source data, labels, provider latency or cost measured; pilot is blocked on owner authorization (`DIE_05B_REAL_OBSERVATION_RESULTS.md`).
- Optimization is experimental and additive; no production detection change and no effectiveness claim.
- **Stage 1 verdict: design and diagnostic evidence support the optimization; acceptance is PENDING final equivalence, mutation, benchmark and CI results.** Final SHA, test counts and artifacts: `DIE_05B_IMPLEMENTATION_REPORT.md`.


## Final measured results (DIE-05B Stage 1)

- Bottleneck: brand representation recomputation (`_brand_terms` 25.28 s / 27.6 s profiled; 32,000 calls) and repeated IDNA/confusable processing, not similarity (1.54 s).
- Optimization: frozen, hashed brand representations plus sound indexed prefilter; exhaustive reference retained.
- Comparable workload: `match()` 35.07 s → 1.88 s (18.7×); wall 45.32 s → 12.83 s (3.53×); throughput 44.1 → 155.8 records/s; peak memory ~10 MB; no matching loss (400/400 identical across M1–M4).
- Streaming: 1k 958.7 rec/s, 10k 1,524.1 rec/s, 100k 1,095.5 rec/s (17.7 MB peak, 50 batches, complete/source-complete, zero truncations). 1M run stopped at 427.3 s after 424,264 records and is explicitly INCOMPLETE; no extrapolation claimed.
- Artifacts: `die05b_matching_equivalence.json`, `die05b_streaming_metrics.json`, `die05b_strategy_metrics.json`.

