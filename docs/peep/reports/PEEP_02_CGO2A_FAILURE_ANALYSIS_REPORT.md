# PEEP-02-CGO2-A Failure Analysis Report

Baseline: `2ed6e9f48933baea44f388d8a4a994927cd88d9f`. Decision: **FAILURE TRACER IMPLEMENTED, REACHABILITY ANALYZER IMPLEMENTED, ACTUAL BENCHMARK EXECUTED.**

## Implementation files

- `evaluation/generation_failure_tracer.py`: FailureReason enum, FailureTrace dataclass, `trace_positive()`, `run_failure_analysis()`, canonicalization, brand normalization, identity scope classification.
- `evaluation/generation_reachability.py`: `analyze_reachability()`, `run_reachability_analysis()`, bounded budget analysis.
- `scripts/eval/peep02_cgo2a_failure_analysis.py`: Executable benchmark runner.
- `tests/test_generation_failure_tracer.py`: 13 regression tests (all passed).

## Benchmark execution

Command: `python scripts/eval/peep02_cgo2a_failure_analysis.py`
Exit code: 0. Runtime: failure analysis 72.49s + reachability 368.29s.
Results: `docs/peep/manifests/peep02_cgo2a_failure_analysis.json`.

## Corrected denominators

- Total eligible brand-domain pairs: **2,256** (canonicalized + deduplicated from 2,400 phishing records).
- Previously reported: 2,089. Difference due to canonicalization and scope handling.

## Failure counts (reconciled: sum=2,256, matches=True)

| Primary failure reason | Count | Percentage |
|---|---:|---:|
| BRAND_PROFILE_MISSING | 0 | 0.00% |
| BRAND_NORMALIZATION_FAILURE | 0 | 0.00% |
| UNSUPPORTED_TRANSFORMATION | 2,255 | 99.96% |
| UNSUPPORTED_TLD | 0 | 0.00% |
| GENERATION_BUDGET_EXHAUSTED | 0 | 0.00% |
| INVALID_CANDIDATE | 0 | 0.00% |
| CANONICALIZATION_MISMATCH | 0 | 0.00% |
| DEDUPLICATION_OR_ELIGIBILITY_REJECTION | 0 | 0.00% |
| RANKED_BELOW_BUDGET | 0 | 0.00% |
| UNSUPPORTED_IDENTITY_SCOPE | 0 | 0.00% |
| UNKNOWN | 0 | 0.00% |
| SUCCESS | 1 | 0.04% |
| **Total eligible positives** | **2,256** | |

## Reachability at various budgets

| Generation capacity | Reachable | Omitted by budget | Not reachable | Unknown |
|---:|---:|---:|---:|---:|
| Production (2000) | 1 | 0 | 2,255 | 0 |
| 500 | 1 | 0 | 2,255 | 0 |
| 1,000 | 1 | 0 | 2,255 | 0 |
| 2,000 | 1 | 0 | 2,255 | 0 |
| 5,000 | 1 | 0 | 2,255 | 0 |

## Key finding

**UNSUPPORTED_TRANSFORMATION** is the overwhelming primary bottleneck (99.96%).
The generator's permutation grammar (substitution, omission, insertion,
repetition, transposition, hyphenation, prefix/suffix, combosquatting, TLD
substitution, homoglyph, IDN, subdomain, etc.) does not produce the actual
phishing domains in the benchmark. These are predominantly compromised domains,
shared hosting, random domains, and URL-path-only targeting — none of which
are in the transformation grammar.

Generation budget is NOT the bottleneck (0 GENERATION_BUDGET_EXHAUSTED).
Ranking is NOT the bottleneck (0 RANKED_BELOW_BUDGET).
Brand profiles are NOT the bottleneck (0 BRAND_PROFILE_MISSING).
The bottleneck is **transformation grammar coverage**.

## Git diff summary

3 new implementation files + 1 test file + 1 report + manifests. No production code changes.

---

**FAILURE TRACER IMPLEMENTED:** YES
**REACHABILITY ANALYZER IMPLEMENTED:** YES
**ACTUAL BENCHMARK EXECUTED:** YES
**FAILURE COUNTS RECONCILED:** YES (sum=2,256, matches=True)
**FINAL TEST PREDICTIONS:** 0
**EXTERNAL REQUESTS:** 0 (excluding authorized Git operations)
**SHARED NEON ACCESSED:** NO
**PRODUCTION GENERATOR CHANGED:** NO
**FINANCIAL EXPENDITURE:** $0
**PEEP DOCUMENTATION COMMITTED:** (pending)
**GITHUB PUSH:** (pending)

Stop after CGO2-A.
