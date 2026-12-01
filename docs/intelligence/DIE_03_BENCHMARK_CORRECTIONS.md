# DIE-03 — Benchmark Corrections (metric v2)

This document records **evaluation-only** corrections to the DIE-02 benchmark.
Production detection, scoring, ranking, provider adapters and datasets are not
changed. All historical DIE-02 artifacts remain frozen and unmodified. No
network, database (Neon), live scan or new dataset was used.

## 1. MRR: preserve legacy v1, replace the effectiveness claim

- `mrr_v1_legacy` reproduces the historical value **0.0204**: the sum of
  reciprocal ranks of *retrieved hits only* (a single hit at rank 49 gives
  1/49). It is a historical artifact, not an effectiveness claim.
- `mrr_v2_query_level` uses the **query** as the unit. The unit is an eligible
  brand/positive query. Only the **first** relevant result of a query
  contributes `1/rank`; a query with no retrieved relevant entity contributes
  **0** (it is not dropped and it is not undefined). The macro denominator is
  **all eligible queries**. An empty eligible set is undefined
  (`no_eligible_queries`).
  - Exact check: two queries, hits at rank 49 and none → `(1/49 + 0)/2`.
  - No hits at all → `0.0`, not undefined.
- Per-positive rank statistics are reported separately as `hit_rank_stats`
  (retrieved/unretrieved counts, min/max/mean first rank), so they cannot be
  conflated with the query-level mean.

## 2. Explicit denominators and denominator policies

- **Classified-only recall** (`recall_classified_v2`): denominator is positives
  that reached a classification decision (`tp + fn`).
- **End-to-end recall** (`recall_end_to_end_v2`): denominator is **all eligible
  positives**, including abstained, unclassified and end-to-end losses. The two
  are reported side by side and never substituted for one another.
- `counts_v2` and `precision_labelled_v2` exclude unlabelled candidates from
  FP and TN; their count is reported as `unlabelled_decided`, never folded into
  the denominator.
- `precision_at_k_v2` **requires** a declared denominator policy:
  `requested_k` (unreturned slots count as non-relevant) or `returned`
  (denominator is the number actually returned, capped at K). When fewer than K
  results are returned, `returned_count` and `shortfall` are emitted explicitly.
- Macro and micro aggregation are explicit fields (`aggregation`, `unit`,
  `denominator_policy`) in `MetricResultV2`. Undefined results keep `value=None`
  with a reason; no zero is silently invented.

## 3. B4 — real adapter mapping under controlled responses

`evaluation/runners/evidence.py::run_v2` executes the **real production**
mapping functions `core.intelligence.evidence.make_observation`,
`core.intelligence.freshness.classify_freshness` and (where available)
`core.intelligence.evidence.correlate`. Loading is defensive: the adapter label
records `production:core.intelligence` or labels an unavailable/degraded state
if another agent is concurrently evolving those modules (e.g. `correlate`
falls back to a deterministic comparison of two real adapter observations and
is labelled accordingly). No live provider is contacted (`provider_calls = 0`).

Thirteen controlled provider responses cover: positive, explicit negative,
timeout, outage, rate limit, unsupported, not attempted, historical, stale,
conflicting, fixture, synthetic display and observed-but-discarded. Expected
values are **independent fixture assertions** hard-coded in
`CONTROLLED_PROVIDER_CASES`, never copied from adapter output. Three deliberate
mapping-error mutations (timeout→success, negative→success, stale→current) are
injected and must be detected; all three are. Result: semantic correctness
13/13, mutation detection 3/3.

## 4. B8 reconciliation (this document only)

The frozen artifact `synthetic_all_suites.json` was reconciled against its
actual contents; it was **not** edited. The synthetic end-to-end run had:

| Quantity | Corrected value |
|---|---|
| Generated candidates | 496 |
| Budget-exhausted | 480 |
| Selected without observations | 16 (496 − 480) |
| Findings emitted | 0 |
| Documented adapter differences | **7** (counted from the artifact's `differences` list) |

The earlier DIE-02 baseline table stated 4 adapter differences; the actual
artifact lists 7. The historical document is left untouched; the corrected
count is published here only.

## 5. Temporal policy — six distinct timestamps

`observation_ts`, `observation_available_ts`, `decision_ts`, `abuse_ts`,
`label_observation_ts`, `label_available_ts` and `adjudication_ts` are separate
fields. A decision may use only observations that were **available by the
decision time**; a later observation cannot enter an earlier decision. A label
that becomes available after the decision may still be used for **retrospective
evaluation** (bounded by `evaluate_as_of`), never as a decision input.
`temporal_leakage_report` exposes the ordering booleans; controlled case
`DIE03-TEMP-053` verifies that a future observation is excluded while the later
label remains retrospectively usable.

## 6. Campaign leakage enforcement

`leakage_report` now rejects campaign overlap in addition to canonical
duplicates and brand overlap. `leakage_report_v2` adds: explicit narrow
exception policies (unknown exception keys are rejected), reporting of unknown
grouping, and rejection of any connected component — records joined by shared
canonical identity, brand **or** campaign — that spans partitions. Deterministic
`assign_partition` behaviour is unchanged.

## 7. Statistics and licensing

- **Binary proportions** (e.g. 7/8 correct cases) are proportions with a
  numerator and denominator; Wilson intervals apply **only** to these.
- **Event counts per brand-day** (e.g. findings per brand-day) are counts, not
  proportions; they use count/pool denominators and clustered bootstrap, never
  Wilson.
- **Clustered observations** from one campaign/brand are not independent
  trials; the effective unit is the cluster, reported via macro or cluster
  bootstrap.
- Results here are **exploratory** (controlled fixtures, offline adapters),
  not **acceptance-grade** evidence of detection effectiveness.
- GPL-3.0 does **not** inherently prohibit commercial use; distribution and
  derivative obligations are separate questions. Dataset rights are separate
  from code licence. "CC BY 4.0 + research-only" contains a tension (research
  restriction vs. CC's open terms) that **needs clarification** and remains
  unresolved; no terms are inferred beyond what is documented. Nothing was
  acquired for this work.

## 8. Artifact

`docs/intelligence/benchmarks/artifacts/die03_metric_v2_results.json` is a new
versioned artifact summarising the corrected metrics. DIE-02 artifacts are
unchanged.

## 9. Failure modes checked / not checked

Checked: empty eligible query set, no-hit queries, fewer-than-K results,
unlabelled candidates, zero denominators, campaign-only leakage, transitive
group leakage, adapter mapping mutations, future observation vs. later label.
Not checked: live provider behaviour, production detection outcomes, real
dataset licensing (no acquisition), concurrency of the real scheduler.
