# DIE-05B — Experiment Integrity Report (Stage 1)

**Status:** documentation only. No code, test, CI, provider, dataset, network or Neon action was performed by this document. Claims are limited to artifacts and working-tree reads on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. DIE-05B Stage 1 is **in progress with concurrent edits**; anything requiring final results is **PENDING**. No real-world discovery effectiveness is claimed.

## 1. Identity correction (inherited and Stage 1 changes)

- **Inherited correction, not owned here.** DIE-05A authoring-time documents recorded "no experiment executed" / three-file snapshots; their appended "Final implementation status" sections supersede those snapshots. DIE-05A corrections are owned by agent A; this report does not edit those files. DIE-05B cites the **final** state: 16 modules under `experiments/discovery/`, `tests/discovery` suite, controlled D0/D1/D2 payload (`die05a_discovery_metrics.json`), while treating authoring-time PENDING markers as historical.
- **Derived identity fields are never trusted from a source.** Working-tree `experiments/discovery/normalization.py` adds `DERIVED_IDENTITY_FIELDS`, `IdentityConflictError` and `reconcile_source_identity()`: `canonical_hostname`, `registrable_domain`, `private_registrable_domain` and `public_suffix` are derived by `core.identity`; original source values survive only in `source_supplied`; a conflicting supplied value raises `IDENTITY_FIELD_CONFLICT`, an authoritative rejection raises `IDENTITY_VALIDATION_FAILED`, and private-PSL-as-ICANN-registrable raises `PRIVATE_SUFFIX_SCOPE_CONFLICT`.
- **Eligibility is observation-level, not a union of origin flags.** Working-tree `contracts.py::observation_eligibility_reasons()` rejects `NON_INDEPENDENT_ORIGIN`, `NON_SUCCESS_OUTCOME`, `NON_POSITIVE_OBSERVATION`, `NON_POSITIVE_PROVENANCE`, `GROUND_TRUTH_SEED_COUNTED`, `IDENTITY_VALIDATION_FAILED`, `IDENTITY_FIELD_CONFLICT`, `SCOPE_NOT_DOMAIN`, `FUTURE_OBSERVATION`, `STALE_OBSERVATION`, `NO_TRACEABLE_SOURCE`, `NO_TRACEABLE_SOURCE_RECORD`, and — in `real` mode — `LICENSE_NOT_AUTHORIZED`. `DiscoveryCandidate.independently_observed_in(mode)` replaces the old origin-union flag as the eligibility decision; the old flag was explicitly a caveat in `DIE_05A_EXPERIMENTAL_DISCOVERY_ARCHITECTURE.md:30`.
- **Verdict separation.** `DiscoveryCandidate.threat_verdict = NO_THREAT_VERDICT`; `is_malicious` is retained only as a compatibility alias that never becomes `True`. `discovery_classification()` separates observed / reported / historical / absent-from-generation / newly-introduced and labels novelty as `supplied-prior-set-only; no global novelty claim`.
- **PENDING:** final `reconcile_source_identity` wiring into all adapters/replay, and its test outcomes.

## 2. Benchmark attribution

`docs/intelligence/benchmarks/artifacts/die05a_benchmark_metadata.json` is authoritative for attribution: `repo_sha=e32f720c019bdd5eac931f70b4b96ea9b166913d`, generated 2026-11-28T20:50:24Z, `generated_by` = attribution/metadata only, **no suite re-execution**, `historical_artifacts_modified=false`, `provider_adapter_calls=0`.

- Top-level `die03-metrics-v2` does **not** relabel nested legacy v1 metrics. Only explicitly named metrics are v2 (e.g. B1 `mrr_v2.query_level`, B4 `semantic_correctness_v2`/`mutation_detection_rate`, B5 `precision_labelled_v2` et al., B7 ownership-safety rates). B1 `recall@K` and MRR sums remain v1; B2 `independent_discovery_share` is v1 (`:42-129`).
- Status by suite (`:217-226`): B1 `MEASURED_SYNTHETIC`, B2 `BLOCKED`, B3 `SYNTHETIC`, B4 `PASS (v2 adapter mapping)`, B5 `BLOCKED empirical effectiveness`, B6 `MEASURED_SYNTHETIC`, B7 `PASS 6/6 original, 13/13 expanded (pure helper only)`, B8 `production_equivalent=false`. B7 v2 uses `ownership_adjustment` only; DB-backed `load_ownership_context` is not invoked.
- DIE-05B must not re-attribute historical artifacts. Final DIE-05B benchmark metadata/artifacts: **PENDING**.

## 3. Metric semantics

From `die05a_discovery_metrics.json` (`metric_version=die05a-metrics-v1`, `result_kind=synthetic`, `empirical_status=NOT_CLAIMED`, `production_equivalent=false`):

- Controlled counts: D0 generation-only 4 entities / 4 selections; D1 observation-only 1 entity / 1 selection; D2 combined 5 entities / 5 selections. One incremental entity (`acmebank-status.example.com`), `candidate_increase_over_d0 = 1/4 = 0.25`; `source_overlap = 0/5` (Jaccard). `incremental_reference_coverage = 1/2 = 0.5` (**synthetic reference only**).
- Denominators are explicit in every metric; zero-denominator metrics carry `value=null` and `undefined_reason=zero_denominator` (D0 coverage fields) — never zero. Unlabelled returned entities are neither FP nor TN.
- Do **not** infer: B1 generation `recall@250` (2.27% historical / 0% independent strict) measures regeneration, not discovery coverage; labelled-entity precision does not imply yield at requested budget; `precision@K` "requested K" vs "returned only" differ (0.2 vs 0.5 in the DIE-03 example). See `die05a_benchmark_metadata.json:173-215`.
- `DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md §5` context (CP9.2E six reserved-sibling observations, no passive-only positives, CP9.2C +61.4% candidate volume) is **not** DIE-05 evidence.

## 4. Temporal validation

- Synthetic observation has `observed_at=2026-11-01T10:00:00Z`, `collected_at=2026-11-02T10:00:00Z`, cutoff `2026-11-03T00:00:00Z`, `freshness=HISTORICAL`, `origin=INDEPENDENT_OBSERVATION`. `future_dated_observations = 0/1` (D1, D2); `timestamped_observations = 1/1`.
- `current_share` / `historical_share` are **undefined** (`denominator=0`, `undefined_reason=zero_denominator`) because no observation has both observed/collected timestamp pairs: `reported_only_when_timestamps_exist=true`. D0 has zero observations; all temporal shares undefined.
- Stage 1 `contracts.py` adds `FUTURE_OBSERVATION` and `STALE_OBSERVATION` rejection; the NRD adapter (`nrd_sample.py`) states NRD = registry creation date, never NOD/NOH first-observation or activation, refuses to derive registration time from snapshot/download time, and sets `first_seen_claim=None`. **PENDING:** full temporal validation suite result.

## 5. Ownership follow-up

`DIE_05A_OWNERSHIP_EVIDENCE_MATRIX.md` verifies B7 as **controlled pure-helper / mocked-session evidence only**: B7 PASS 6/6 original + 13/13 expanded, 42 ownership-integration tests; no DB-backed RLS proof, no real conflict/revocation lifecycle, and **no owner-signed inventory or Gate G2 safety sign-off**. Rules carried into DIE-05B: verified-owned/authorized → `PROTECTED`; unknown/expired/revoked/conflicted → `ABSTAIN`; independent compromise → `ESCALATE`, never suppressed; DNS control is not ownership; lexical association is not ownership; no positive from failure/cache/no-match/staleness. Follow-up owner action remains outstanding (Gap DIE-GAP-016/405).

## 6. Mutation results

`die05a_discovery_metrics.json`: `benchmark_pass=true`, `all_mutations_rejected=true`; all **11** mutation cases (attempts to relabel generated / ground-truth / negative / duplicate / shared-upstream / future / synthetic records as discovery) were rejected; all 12 controlled demonstration steps passed (`demonstration.all_pass=true`). B2 negative/mention semantics were corrected. **PENDING:** DIE-05B mutation results for the optimized `match` path and the streaming/checkpoint/NRD adapters.

## 7. Synthetic vs real separation

- All executed results are `result_kind=synthetic` / `synthetic_controlled`, `offline=true`, `production_change=false`, `provider_activation=false`, `live_collection=false`, `maliciousness_claim=false`, `empirical_status=NOT_CLAIMED`.
- The NRD source adapter is explicitly offline/source-shaped; sample mode defaults to `license_ref="UNRESOLVED"`; `real` mode requires explicit owner license authorization and a resolved `license_ref`, and fails closed otherwise.
- The real observation pilot is **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED**; no source file has been downloaded and no empirical metric is populated (`DIE_05B_REAL_OBSERVATION_RESULTS.md`). No result may be described as real-world discovery effectiveness until G3-B/G3-C pass with independent labels.


## Final integrity status

Canonical identity conflicts are rejected and derived fields are recomputed via DIE-03 identity; benchmark re-execution from clean implementation SHA `9b8485093fabaec59758052ba1477e64182bfade` produced `die05b_die05a_reexecution_9b8485093fabaec59758052ba1477e64182bfade.json` with `benchmark_pass=true`, 11 demonstration steps, 16 mutations rejected and `empirical_effectiveness_claimed=false`. Metric denominators now distinguish per-slot, labelled-returned, all-returned, label coverage, end-to-end and classified-only measures. Production compromise semantics narrowed to corroborated external abuse; `github.io` no longer covers `tenant.github.io`. Real PostgreSQL ownership follow-up: 8 DB-backed tests passed with restricted role, plus 100 targeted tests total. Browser fixture isolation revalidated. Results remain synthetic-only; no real observation data was acquired.

