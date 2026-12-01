# CP9.2B — Experimental Discovery Benchmark Report

**Checkpoint:** CP9.2B — Candidate Discovery Failure Analysis and Experimental Coverage Expansion
**Decision:** **PASS WITH LIMITATIONS** — the baseline was reproduced, all 43 misses were categorized, bounded experimental generation measurably improved coverage, but the improvement is exploratory and cohort-limited and no production change was made.

## 1. Repository baseline

- Initial SHA: `2f1d41f76a1dc0a1cf810fb613203ce3e0fe2470`, branch `main`, clean tree, remote synchronized 0/0.
- All new code is under `tests/cp92b/` plus the two CP9.2B documents. `core/permutations.py`, `core/discovery/similarity.py`, scoring, finding eligibility, providers, migrations and deployment configuration are unchanged.
- Prior reports reviewed: CP9_1_DOMAIN_INTELLIGENCE_IMPROVEMENT_PLAN, CP9.1C-1, CP9.1F, CP9.2A baseline and CP9.2A dataset research.

## 2. Dataset snapshot and hashes

Zenodo 8041387 version 1, CC BY 4.0, DOI `10.5281/zenodo.8041387`; the same approved snapshot as CP9.2A. Source file SHA-256: `brands.csv 038b324c03aff3c0003c44f88a8f41e16b549dd05bc31f79604b0266afffac61`, `phishing.csv 3869a4e0ad391a27e6489285becafca0310ef68d207469ef8b1e4ed462cd23dc`, `not-phishing.csv af07ef049a1dfcce7e76dfb891ece2a166366c4c3fd1a92ac3ab86a4100e195b`. Derived snapshot SHA-256: `255b3fbb4d57b183a7cc9ff4c164eb6d7dd4abd6ef6188fb01fadf789a0112bb`. Cutoff `2023-07-02T00:00:00+00:00`. Raw data remains outside the repository.

## 3. Original baseline reproduction

The CP9.2A runner was executed before any implementation. All of the following matched the committed baseline exactly: file hashes, snapshot hash, 10,395 raw rows, 7,289 accepted samples, 2,007 duplicates removed, 45 conflicts, 72 invalid domains, 44 lookalike-eligible positives, 1 generated positive, Recall@250 = Recall@2000 = 2.27%, MRR 0.0204, and the CP9.2A tier distribution. Eligibility definitions were not changed.

## 4. Failure-analysis findings

All 43 misses were traced through raw output of all 18 production technique generators, validity, per-technique cap, deduplication, similarity ranking and the global cap. None were emitted by an existing technique, none failed validity, and none were lost to caps, dedup or ranking. Twelve would be produced if an existing transformation were applied at the observed TLD, confirming a composition gap.

| Root cause | Count |
|---|---:|
| 1. Existing technique implementation defect | 0 |
| 2. Existing technique cap or ranking limitation | 0 |
| 3. Missing bounded lexical transformation | 20 |
| 4. Missing bounded affix/combosquat transformation | 13 |
| 5. Missing bounded TLD substitution | 9 |
| 6. Brand-reference or dataset-mapping issue | 1 |
| 7. Outside intended generation scope | 0 |
| 8. Ambiguous or unsupported case | 0 |

Full per-case table and stage traces: `docs/research/CP9_2B_CANDIDATE_DISCOVERY_FAILURE_ANALYSIS.md` and `tests/cp92b/data/failure_analysis.json`.

Eligibility review preserved the 0.70 cohort and found: 12 multi-label public-suffix official domains handled correctly for this cohort, one brand alias affecting a positive (`square` → `squareup.com`), 1,185 shared-hosting rows excluded, 80 rows without brand mapping, and threshold sensitivity giving 65/50/44/41/29 eligible samples at 0.60/0.65/0.70/0.75/0.80 with baseline generated count fixed at 1.

## 5. Experimental techniques

`tests/cp92b/experimental_generator.py` adds five bounded, deterministic techniques with provenance and explicit caps:

| Technique | Rule | Cap |
|---|---|---:|
| `exp_tld_swap` | exact brand label across a fixed gTLD/ccTLD list | 60 |
| `exp_letter_substitution` | single letter → fixed keyboard/OCR neighbour | 200 |
| `exp_adjacent_affix` | single letter/digit prefix or suffix | 250 |
| `exp_token_composition` | bounded general geo/service tokens | 250 |
| `exp_composed_tld` | mutations combined with a fixed 10-TLD set | 250 |

Production techniques were not duplicated; no candidate is produced by an experimental technique that was already produced by a working production technique. All outputs pass the production `is_valid_domain` and deduplication functions. The global 2,000-candidate cap remains enforced.

## 6. Ranking experiments

Five inference-time-only strategies were compared: production similarity ranking, technique diversity, weight-first, token-aware retention and balanced per-technique allocation. On the development brands, `token_aware` tied production at Recall@250 (3.33%) and achieved the best MRR (0.0385 vs 0.0204), so it was selected by the pre-registered rule (max development Recall@250, tie-break MRR, then name). On the same production candidate pool it did not change Recall@K at any cutoff. Diversity and balanced ranking lost the single top-250 hit. No dataset label or known-positive information was used as a ranking feature; the test suite includes a label-injection invariance check.

## 7–8. Candidate budgets and Recall@K comparisons

Identical cohorts, normalization and 2,000-candidate budget were used for all variants.

| Metric | A Production | B Experimental generation | C Experimental ranking | D Combined |
|---|---:|---:|---:|---:|
| Recall@50 | 2.27% | 4.55% | 2.27% | 4.55% |
| Recall@100 | 2.27% | 6.82% | 2.27% | 6.82% |
| Recall@250 | 2.27% | **22.73%** | 2.27% | **22.73%** |
| Recall@500 | 2.27% | 31.82% | 2.27% | 31.82% |
| Recall@1000 | 2.27% | 31.82% | 2.27% | 31.82% |
| Recall@2000 | 2.27% | **31.82%** | 2.27% | **31.82%** |
| MRR | 0.0204 | 0.0097 | 0.0385 | 0.0097 |
| Candidates | 3,629 | 5,555 | 3,629 | 5,555 |
| Invalid candidates | 0 | 0 | 0 | 0 |
| Duplicate candidates | 0 | 0 | 0 | 0 |
| Generated positives | 1/44 | 14/44 | 1/44 | 14/44 |

95% Wilson intervals: experimental Recall@250 12.84%–36.99%; Recall@2000 20.00%–46.56%. Technique attribution of the 14 generated positives: 9 `exp_composed_tld`, 3 `exp_tld_swap`, 1 `exp_adjacent_affix`, 1 `exp_token_composition`. The single baseline hit remains `kuronekoyamato.top` via `tld_substitution`.

Brand-level split (SHA-256 of official domain mod 4): 10 development brands / 30 positives and 2 evaluation brands / 14 positives, with no shared registrable domain across partitions. Development Recall@250: A 3.33%, B 30.0%; evaluation Recall@250: A 0%, B 7.14%; evaluation Recall@2000: A 0%, B 14.29%. The smaller evaluation-partition effect is reported rather than hidden.

## 9. Benign-overlap results

Using the CP9.2A benign hard-negative cohort, candidate-domain overlap rose from 1 to 5 across all variants. All five overlaps are legitimate eBay regional domains (`ebay.ca`, `ebay.de`, `ebay.es`, `ebay.fr`, `ebay.it`) generated by `exp_tld_swap` at ranks 7, 19, 21, 23 and 28. This is an investigation-workload measure, not a measured maliciousness false-positive rate: generated candidates are hypotheses and were not scanned or visited. Candidate volume increased by 1,926 (+53%). No verification request budget was increased.

## 10. Runtime and memory

Ten deterministic repeats per brand (120 runs per generator):

| Measurement | Production | Experimental |
|---|---:|---:|
| Median generation time | 181.63 ms | 129.60 ms |
| P95 generation time | 352.73 ms | 201.02 ms |
| Max generation time | 363.22 ms | 204.88 ms |
| Peak traced memory (whole benchmark) | — | 1,793.7 KiB |
| Ranking overhead median / P95 | — | 211.25 / 349.29 ms |

These are local offline measurements, not production latency. No network operation, provider request or live scan was performed.

## 11. Regression analysis

No candidate was invalid or duplicated in any variant. The single baseline hit remained within the top 250 in the experimental pool; no recall regression was observed. MRR regressed from 0.0204 to 0.0097 under experimental generation because the additional recovered positives rank lower on average (mean reciprocal rank over hits only, so the new lower-ranked hits dilute the average). Benign overlap increased from one to five, all attributable to legitimate regional brand domains. Ranking-only changes did not reduce recall at any cutoff except for the diversity/balanced strategies during selection, which were therefore not promoted.

## 12. Benchmark-leakage limitations

The 44 positives were already inspected in CP9.2A and were used to diagnose and prototype transformations; they are a development/diagnostic cohort, not a fresh held-out set. The brand-level split reduces but does not eliminate this problem: only 12 brands and 44 positives exist, brand-specific templates can recur across partitions, and the same frozen dataset was used throughout. The fixed experimental TLD and token lists include values seen in the misses; this is disclosed as cohort-specific tuning. Reported improvements are exploratory and must not be presented as generalization or as production precision/recall. An independent owner-approved dataset with new brands is required for confirmation.

## 13. Test results

- CP9.2B framework tests: **20 passed** (with raw snapshot present); deterministic generation, all six budgets, technique caps, IDNA validity, public suffixes, dedup, provenance, ranking stability and label-feature invariance, snapshot integrity, label leakage, brand split, offline prohibition, benign-overlap metrics, runtime bounds, baseline and comparison reproducibility, and root-cause counts.
- Targeted CP9.1 permutation + CP9.2A + CP9.2B run: **65 passed**.
- Full backend suite after all changes: **721 passed, 418 skipped, 8 subtests passed** (baseline was 701 passed; the 20 additional tests are the CP9.2B framework tests).
- No existing test was modified or weakened. Production generator and scoring modules were not edited.

## 14–15. CI and recommended production changes

CI checks on the final SHA: Backend Tests `success` and Frontend Tests, Lint and Build `success` (IDs recorded in the final response). No frontend contract changed; frontend tests were run by CI. Recommended changes, all requiring separate owner approval and independent evaluation before promotion:

1. Compose bounded lexical mutations with a fixed alternate-TLD set.
2. Add bounded letter-neighbour and two-edit lexical techniques with explicit caps.
3. Add bounded single-character/digit affixes and a small general token set.
4. Expand the curated TLD set only on published abuse evidence.
5. Normalize brand aliases in dataset adapters with recorded provenance.

## 16. Explicit owner-approval requirements

- Approval of an independent, licensed dataset with unseen brands before any generator promotion.
- Approval of acceptable analyst-workload thresholds for candidate growth and benign overlap.
- Approval of any curated TLD expansion and its evidence source.
- Separate change control for production `core/permutations.py`; this checkpoint deliberately made none.

## 17. Final decision

**PASS WITH LIMITATIONS.** All engineering acceptance criteria were met: baseline reproduced, 43 misses independently categorized, bounded experiments implemented, recall measured consistently at six cutoffs, workload/runtime/memory measured, leakage limitations disclosed, and production behavior untouched. The improvement is cohort-limited (Recall@250 2.27% → 22.73%; evaluation-brand subset 0% → 7.14%) and MRR regressed, so further promotion requires owner approval and independent data.

## 18. Reproducibility

```powershell
$env:PROTEUS_CP92A_DATA_DIR = 'C:\path\to\approved-snapshot'
cd 'C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main'
python -m tests.cp92a.runner --data-dir $env:PROTEUS_CP92A_DATA_DIR `
  --out tests/cp92a/data/baseline_results.json
python -m tests.cp92b.benchmark --data-dir $env:PROTEUS_CP92A_DATA_DIR `
  --out tests/cp92b/data/benchmark_results.json
python -m pytest -q tests/cp92b
```

Machine-readable outputs: `tests/cp92b/data/failure_analysis.json` and `tests/cp92b/data/benchmark_results.json`. All runs are offline; network sockets are blocked by the runner.
