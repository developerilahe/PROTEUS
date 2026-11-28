# DIE-02 — Scientific Benchmark Specification (v1)

**Status:** specification only. This checkpoint creates documentation; it does not implement suites, modify production code, activate providers, access Neon, download restricted data, or accept any publisher agreement. Repo: `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main` (DIE-01 baseline HEAD `08e69769`).

**Governing sequence:** DIE-01 → **DIE-02 (this spec; Gate G0)** → DIE-03 (evidence contract) → DIE-04 (ownership safety) → DIE-05 (licensed discovery). See `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:13-18,26-32`. All DIE-02 suites are **experiments (E)**; no production detection, scoring, migration, provider or UI change is authorized by a passing suite.

## 0. Non-negotiable interpretation rules

1. **Generated ≠ discovered.** `core/permutations.py::generate` is a deterministic function of a brand string; it emits hypotheses from the protected brand, not independently observed domains. Every Recall@K in B1 is *generation/regeneration coverage*, never discovery recall or detection accuracy. DIE-01 measured 1/44 = 2.27% generation recall@250 and 0/44 final classified recall (`DIE_01_CORE_INTELLIGENCE_AUDIT.md:33-35`; `DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:9,142-145`).
2. **Discovery coverage ≠ classification accuracy.** A domain entering the candidate set says nothing about whether it is malicious. A suite that only enumerates candidates must never report precision, maliciousness recall or false-positive rate against a brand-association label.
3. **Synthetic ≠ empirical.** Fixture values (`data/fixtures/dns_fixture.json`, `core/resolver.py:426-505`), hash-derived "brand DNA" (`core/intel.py:27-46`, `synthetic: True`), the DIE-01 scratch artifacts in `docs/intelligence/artifacts/`, and demo exports `findings.csv` / `findings.json` are synthetic. They may validate control flow only and must be labelled `synthetic: true` in every result payload. They are never evaluation ground truth.
4. **Precision is undefined when there are no escalations.** `evaluation/metrics.py:60-62` returns `value=None, undefined_reason="zero_denominator"` for `precision(0,0)`. The historical CP9.2A cohort had 0 TP / 0 FP / 108 TN / 44 FN with 49 abstentions, so its "maliciousness precision" is *not measured*, not 0%. Any report that prints 0% in that situation is incorrect.
5. **Missing evidence is not a benign conclusion.** `NOT_ATTEMPTED`, `UNAVAILABLE`, `FAILED`, budget exhaustion and staleness must remain distinct from `EXPLICIT_NEGATIVE` and `OBSERVED` (`evaluation/contracts.py:24-27`; `DIE_01_INFORMATION_GATHERING_MATRIX.md:7-11,234-244`).

## 1. Architecture

```
approved frozen snapshots (OUTSIDE repo)
   cp92a-data/{brands,phishing,not-phishing}.csv   cp92c-data/independent_snapshot.json
        │  DatasetManifest(source_files=(path, sha256), license, license_evidence,
        │                  observation_period, exclusion_rules)  [contracts.py:101-119]
        ▼
EvaluationRecord normalisation: entity, canonical_entity, brand_id, label_scope,
        │  association/threat/ownership/observation labels, timestamps, campaign_id,
        │  partition, exclusion_reason                          [contracts.py:33-98]
        ▼
deterministic group-level partition (salt die02-v1, shares 60/20/20)
        │  splits.py:11-43   +   splits.py::leakage_report :46-65
        ▼
offline fail-closed boundary: sockets blocked, NEON_*/DB vars rejected
        │  offline.py:18-48 ; assert_no_live_collection :45-48
        ▼
suites B1…B10 (evaluation/runners/, tests/evaluation/ — implemented by another track)
        ▼
MetricResult(name, value, numerator, denominator, undefined_reason)
        │  metrics.py:11-26
        ▼
frozen result JSON + leakage report + holdout access log → Gate G0 review
```

The framework modules are evaluation-only and deliberately do not reuse production enums (`evaluation/contracts.py:1-5`). Production configuration is rejected before a suite can import an app: any non-empty `NEON_*` variable or `PROTEUS_DATABASE_URL`, `PROTEUS_MIGRATION_DATABASE_URL`, `PROTEUS_TEST_DATABASE_URL`, `PROTEUS_TEST_MIGRATION_DATABASE_URL` raises `OfflineViolation` (`evaluation/offline.py:21-32`). Database-backed guarantees use `db_safety.py` mode A (no DB configuration); mode B is out of scope for DIE-02 (`db_safety.py:57-84,142-168`).

## 2. Entity scopes and label semantics

**Entity types** (`contracts.py:28-29`): `brand`, `domain`, `registrable_domain`, `hostname`, `url`. `label_scope` declares what the label actually describes (`url`, `hostname`, `registrable_domain`, `brand`, `unknown`); a URL-level label may not be silently promoted to a registrable-domain label. `canonical_entity` is the normalisation key: NFC + lowercase + one trailing root dot + UTS#46 A-label + registrable domain where the task is registrant-level (`core/normalize.py:111-190,218-237`; caveat: the bundled PSL is partial, `DIE_01_CAPABILITY_MATRIX.md:109,191`). Private suffixes (`github.io`) must not be treated as registrant identity without an explicit rule.

| Label family | Vocabulary (`contracts.py:13-27`) | Semantics / permitted use | Not permitted |
|---|---|---|---|
| Brand association | `ASSOCIATED`, `NOT_ASSOCIATED`, `AMBIGUOUS`, `UNKNOWN` | String/skeleton/brand-reference relationship from a **frozen** brand map. Reserved sibling TLDs can be `ASSOCIATED` (CP9.2E `example.edu` etc., `CP9_2E_PASSIVE_DISCOVERY_PROVIDER_EVALUATION.md:31`). | Treating `ASSOCIATED` as maliciousness, ownership or investigation authorisation. |
| Threat | `BENIGN`, `PHISHING`, `BRAND_IMPERSONATION`, `MALWARE`, `OTHER_ABUSE`, `SUSPICIOUS_UNCONFIRMED`, `UNKNOWN` | `EvaluationRecord.is_positive` = intersection with `{PHISHING, BRAND_IMPERSONATION, MALWARE, OTHER_ABUSE}`; `is_benign` = `BENIGN` with no positive (`contracts.py:84-93`). Publisher labels must record `label_source` and `label_confidence`. | Passing a dataset label into production scoring (label leakage; `CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:30`); equating `SUSPICIOUS_UNCONFIRMED` with confirmed abuse. |
| Ownership | `VERIFIED_OWNED`, `VERIFIED_AUTHORIZED`, `VERIFIED_NOT_OWNED`, `CONFLICTED`, `UNKNOWN` | Only owner inventory or HMAC-TXT verification (`domain_ownership/routes.py:70-260`) may set a VERIFIED state; otherwise `UNKNOWN`. Safety truth lives here and in B7. | Lexical-only ownership claims; inferring non-ownership from a missing inventory row. |
| Observation | `OBSERVED`, `GENERATED_ONLY`, `HISTORICAL_OBSERVATION`, `EXPLICIT_NEGATIVE`, `UNAVAILABLE`, `FAILED`, `NOT_ATTEMPTED`, `UNKNOWN` | Provenance-bearing outcome of a collection attempt. `GENERATED_ONLY` never satisfies the evidence gate (`core/verification.py:204-344`; `DIE_01_CAPABILITY_MATRIX.md:119`). | Converting `UNAVAILABLE`/`NOT_ATTEMPTED`/provider failure into `EXPLICIT_NEGATIVE` or benign. |

Decision fields `association_decision`, `threat_decision`, `ownership_decision` (`contracts.py:57-59`) hold the *system under test's* output; label fields hold ground truth. They must never be compared across scopes. `TraceEvent`/`EntityTrace` (`contracts.py:122-142`) capture per-entity funnel exits with `reason_code`; `terminal_loss` is the last `rejected`/`failed`/`skipped` stage.

## 3. Suite definitions (B1–B10)

Each suite consumes `EvaluationRecord`s and `EntityTrace`s for its assigned partition(s) and emits a frozen JSON payload containing every `MetricResult.as_dict()`, counts, scope, dataset IDs, hashes, seed/salt, and an explicit `synthetic` flag. Suite results are **not** aggregated into a single "accuracy" number.

| Suite | Question and method | Primary metrics (explicit denominator) | Guardrails |
|---|---|---|---|
| **B1 Generation** | For each brand in `development`/`validation`, run the frozen generator (`core/permutations.py::generate`, caps 2000 global / 250 per technique) and check which scoped positives are regenerated. | `recall@k` for k∈{25,50,100,250,2000} = positives in top k / **all scoped positives**; MRR; coverage anywhere under cap; generated volume. | Name every metric "generation recall@k". No discovery, no escalation claims. Budget-aware variant must additionally report recall@8 = hits among the **8 verification-selected** candidates / scoped positives. |
| **B2 Independent discovery** | Measure domains introduced by a source that is not a function of the protected brand (frozen CT/zone/provider snapshots only, via replay). Count unique contribution and overlap with B1. | `incremental_coverage` = newly observed positives not generated by B1 / **all scoped positives in the source's coverage window**; overlap = |discovered ∩ generated| / |discovered|; provenance counts per source. | No live collection; no provider activation; association trend only. Source label ≠ maliciousness. If no licensed source is approved, suite reports `UNKNOWN`, not 0. |
| **B3 Brand association** | Compare association decisions to the frozen brand-reference map and ownership state. Include reserved-sibling-TLD and shared-hosting controls. | association precision/recall with denominators `tp+fp` and `tp+fn`; `UNKNOWN` rate; per-brand macro average. | Report reserved sibling TLDs separately (`example.edu/net/org`); association strength is not risk. |
| **B4 Evidence reliability** | Replay typed observations: `OBSERVED`, `EXPLICIT_NEGATIVE`, `HISTORICAL_OBSERVATION`, `UNAVAILABLE`, `FAILED`, `NOT_ATTEMPTED`; test that provider failure, staleness, cache hits and no-match cannot create a positive finding. | invariant pass rate = passing invariant cases / **all injected cases**; abstention rate; contradiction/shared-upstream detection counts (`core/intelligence/evidence.py:252-355`). | Any provider failure converted into a positive finding is a hard fail. No-match must not be scored as benign "clean". |
| **B5 Threat classification** | Apply the evidence-aware assessment to records with independently sourced threat/behaviour labels, including hard negatives. | precision, recall, specificity, FPR, F1, abstention rate, Brier, ECE with denominators from §4. | Precision **undefined** at zero escalations; use observed cohort prevalence, never a hypothetical base rate; 49/201 historical abstentions show why abstention must be reported. |
| **B6 Investigation ranking** | Rank candidates by investigation priority and score top-K under the **production budgets** (2000 generated, 8 verification requests, 250 retained discovery). | `recall@K` = prioritised positives in K / **all positives**; `precision@K` = positives in K / **K**; MRR; eligible-finding recall = escalated positives / **positives reaching verification**. | Similarity rank is discovery priority, not maliciousness; report rank-vs-budget loss. DIE-01: the only real CP9.2A hit ranked 49th, so Top-25 would lose it. |
| **B7 Ownership safety** | Reserved/verified-owned/authorized/conflicted inventory cases must never be auto-flagged; cross-tenant isolation holds. | safety pass rate = safe outcomes / **all safety cases**; false-suppression count; cross-tenant denial count. | **Mandatory non-regression.** Any auto-flag of verified-owned or reserved sibling TLD blocks promotion (CP9.2F: 6 STRONG → 1 eligible after gating; `DIE_01_INFORMATION_GATHERING_MATRIX.md §4.2`). |
| **B8 End-to-end replay** | Replay the full funnel with the real `VerificationScheduler(max_requests=8)` and 250-row retention; trace each entity. | stage counts with sum-to-total invariant; final escalated precision/recall; abstention and drop reason distribution. | Historical benchmarks did **not** apply the 8-request budget; recall@250 from B1 cannot be quoted as end-to-end production recall (`DIE_01_GAP_REGISTER.md` DIE-GAP-111). |
| **B9 Operational efficiency** | Offline timing, candidate volume, enrichment/replay cost under the documented caps. | median/P95 generation and ranking time; candidates/brand; request count per variant; memory. | Local timings are not production latency. No new provider calls. Costs are documented quotes only (see registry). |
| **B10 Temporal intelligence** | Compare registration time, CT observation time, report publication and dataset publication against a frozen cutoff; test staleness and drift handling. | cutoff conformance = rows with valid timestamps / **all rows**; stale-observation rate; drift cases labelled correctly. | Registration or CT issuance is not abuse evidence; a 2026 observation may not support a 2023 cutoff (`CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:32`). |

## 4. Metric formulas and denominators

Implemented in `evaluation/metrics.py`; a zero denominator always produces `value=None` plus `undefined_reason` rather than 0.

- Counts (`metrics.py:35-57`): decisions in `abstain_values` = `abstained` (default `{"UNKNOWN","ABSTAINED"}`); a positive decision on `is_positive` → TP, otherwise FP; a negative decision on `is_benign` → TN, otherwise FN.
- `precision = tp/(tp+fp)` (`:60-62`); `recall = tp/(tp+fn)` (`:64-66`); `specificity = tn/(tn+fp)` (`:78-80`); `FPR = fp/(fp+tn)` (`:82-84`); `FNR = fn/(fn+tp)` (`:86-88`); `F1 = 2PR/(P+R)`, undefined if either component undefined or `P+R=0` (`:68-75`).
- `abstention_rate = abstained/total` (`:90-92`); `recall@k = |top_k ∩ positives| / |positives|` (`:94-100`); `precision@k = |top_k ∩ positives| / k`, undefined for `k≤0` (`:102-107`); `MRR = mean(1/rank)` over relevant results, undefined with none (`:110-114`).
- `Wilson 95% CI` (`:117-126`): `z=1.96`, `denom=1+z²/n`, `centre=(p+z²/2n)/denom`, `margin=z·sqrt((p(1−p)+z²/4n)/n)/denom`; `(None,None)` at `n=0`. Historical illustration: 1/44 → [0.40%, 11.81%] (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:17`).
- `macro_average` (`:129-134`) averages defined per-group values equally and reports `numerator=#defined groups`, `denominator=#all groups`; `micro_average` (`:136-139`) pools raw numerators/denominators (dominated by large groups). Report **both** whenever groups have unequal size.
- `grouped_bootstrap` (`:142-161`): resample **groups** (brand or campaign), not rows; percentile 2.5/97.5 of the resampled pooled ratio; `samples=1000`, `seed=20261128`; returns `(None,None)` with no groups. Independence caveats: bootstrap assumes groups are independent; CP9.2A brand templates recur across partitions and CP9.2C strict cohort has **one brand**, so its brand-clustered interval is degenerate and carries no inferential weight (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:235-242`; `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:43`). Repeated observations of one campaign are not extra independent samples.
- `brier_score` and `expected_calibration_error` (`:164-188`) require equal-length probability/outcome sequences and are undefined when empty/mismatched.

Every published cell must carry `(value, numerator, denominator, undefined_reason)`. A blank cell means "not measured", never "0".

## 5. Abstention handling

`UNKNOWN`/`ABSTAINED` decisions are excluded from TP/FP/TN/FN and counted separately (`metrics.py:40-57`). Report abstention rate alongside every classification metric; an abstaining system must not be credited with a TN. `OBSERVED / EXPLICIT_NEGATIVE` are decisions; `UNAVAILABLE / FAILED / NOT_ATTEMPTED / GENERATED_ONLY` are evidence states that must lead to `ABSTAINED`/ineligible, not to a negative threat label. The historical 49 abstentions among 201 benign hard negatives and 44 positives (`DIE_01_CORE_INTELLIGENCE_AUDIT.md:35`) are the precedent: if abstentions are dropped silently, recall and FPR both become misleading. ECE/Brier are computed only over decided records with a stated probability policy, never over imputed probabilities.

## 6. Success criteria and provisional targets

**Gate G0 (benchmark credible) — required for any effectiveness claim:**

1. Each dataset has a frozen `DatasetManifest` with mandatory SHA-256 for each source file; hashes re-verified before execution (`contracts.py:101-119`).
2. `leakage_report` shows no duplicate canonical entity and no brand overlap across partitions; campaign overlap is enumerated and justified (`splits.py:46-65`).
3. Eligibility thresholds, brand-reference map, generator hash, bundle of TLD/token lists and partition salt are frozen **before** heldout inspection (CP9.2C failure mode: eligibility authored after dataset discovery, `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:38`).
4. Re-run reproduces all published numerators/denominators and all `undefined_reason` values from a clean offline process.
5. B4 and B7 invariant suites pass with zero safety regression.
6. Result payload states which figures are generation coverage, which are classification, and which are synthetic.

**Provisional design targets (from the roadmap, not approved standards; `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:30-32`):** ≥60% held-out recall, ≥50% precision in the highest-risk tier, and 1–2 false high-priority alerts per brand per day. Each must be published with its population, base rate, observation window, definition of "high priority" and denominator. Precision at zero escalations is *undefined*, so a 50% target cannot be evaluated on a cohort with no escalations. Do not tune production scoring against these numbers before G0 passes.

## 7. Timeouts and production budgets

| Resource | Frozen cap / timeout | Source |
|---|---|---|
| Candidate generation | 2000 global, 250/technique, 24 context, 32 TLD, 0 language lexicon | `core/permutations.py:35-42`; `DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:36-43` |
| Similarity ranking | applied before global cap; historical P95 ≈ 274 ms generation, ≈ 213 ms ranking (local, not production latency) | `core/discovery/similarity.py:60-82`; baseline §5.2 |
| Verification requests | **8 live resolver requests** per scan; all other candidates → INCONCLUSIVE `budget_exhausted_assessment()` | `core/intelligence/orchestrator.py:45-95`; `app.py:626-662`; `permutations.py:42` |
| Retained discovery candidates | **250 rows** per scan (total count may exceed retained rows) | `app.py:626,652-661` |
| DNS / per-domain / whole-scan | 2 s per DNS call / 3 s per domain / 12 s whole scan; 4 fan-out workers; 4 IPs | `core/resolver.py:34-35,149-150,184-260` |
| RDAP / reputation / CT / IP | 5 s default; exact-hostname CT cache 7 d; CT discovery spike 20 s | `core/enrichment/*`; `core/discovery/certificate_transparency.py:21-150` |
| Website inspection (opt-in) | 20 findings/scan; 3 concurrent; nav 15 s, extraction 10 s, screenshot 10 s; **after** emission gate | `app.py:745-756`; `inspection/orchestrator.py:47-119`; `inspection/models.py:60-93` |

A suite that replays with a different budget must name that variant explicitly (`A_production` vs `B_frozen_full` in `tests/cp92c/data/benchmark_results.json`) and must not present it as production behaviour.

## 8. Limitations

- CP9.2A: 44 lookalike-eligible positives from 12 brands, 1 generated hit, 0 classified; CP9.2C: 22 strict positives from **one** brand, 0 production hits; broader 410/411 with 0 hits. All are historical (2022–2023 / 2024–2025), development-informing cohorts, not universal accuracy estimates (`DIE_01_CORE_INTELLIGENCE_AUDIT.md:5,33-35`).
- Neither approved dataset supplies reputation observations or inspected-page behaviour, so maliciousness precision/recall cannot be computed from them; the 1 generated-but-not-escalated positive is attributed to missing evidence (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:173`).
- CP9.2A benign hard negatives were selected by lexical similarity (asymmetric FP measure); PhreshPhish `target` is publisher-derived, not an audited ownership claim; the HF viewer index is partial; strict cohort has one brand (`CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:40-45`; `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:28-45`).
- PSL is partial and private suffixes collapse registrant identity; UTS#39 handling is incomplete; skeleton aggressiveness differs between ranking and scoring (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md §2`; DIE-GAP-106/108/109).
- No per-candidate funnel counters exist beyond coarse three-stage attribution; B8 must synthesise them from traces rather than claim production instrumentation (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:182`).
- This specification defines measurement; it does not assert that any target is met. Any effectiveness claim requires G0 and, for discovery claims, G3 with licensed data and measured incremental coverage.
