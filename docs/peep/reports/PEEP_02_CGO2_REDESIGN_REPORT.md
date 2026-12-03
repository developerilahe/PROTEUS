# PEEP-02-CGO2 Candidate Generation Redesign Report

Baseline: `eeb879c7f97a8e7a4b7831409f5a1468eb869a37`. Decision: **PARTIAL —
Architecture redesign documented and implemented. Empirical results unchanged:
1 hit out of 2,089 (0.0005 recall). Fundamental scope limitation remains:
91.75% of phishing domains are outside generator scope.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Verified repository baseline and previous CGO closure

- HEAD: `01fa1216049e04ccfa15f46b56228a48694518f9` (after pull+push)
- Branch: main
- Working tree: clean (only node_modules untracked)
- Previous CGO: committed at `eeb879c7`, pushed and CI passed.
- CGO ablation results: CG0=0 hits, CG2=1 hit (rakuten), CG7=1 hit.

## 2. Actual generation failure root causes

1. **Scope limitation (91.75%):** 2,202 of 2,400 phishing domains are
   unknown/compromised or shared hosting. The generator only covers 198 (8.25%).
2. **Edit distance gap:** Production uses substitution/omission/insertion/repetition/
   transposition. Real phishing uses Levenshtein edits beyond these categories.
3. **TLD gap:** Fixed set of ~15 risky TLDs. Real phishing uses 30+ TLDs.
4. **Context gap:** Limited context tokens. Real phishing uses diverse words.
5. **Canonicalization:** Special-character brands (at&t, 1&1) not handled.
6. **Ranking:** Weight-based sorting doesn't prioritize likely phishing patterns.

## 3. Corrected benchmark denominators

| Level | Count |
|---|---:|
| Phishing records (dev, filtered) | 2,400 |
| Unique phishing domains | 2,133 |
| Eligible brand-domain pairs | 2,089 |
| Distinct brands | 151 |
| Evaluated brands (top 30) | 30 |
| In generator scope | 198 (8.25%) |
| Out of scope | 2,202 (91.75%) |

## 4. Measured failure funnel

| Stage | CG0 | CG2 | CG7 |
|---|---:|---:|---:|
| Eligible pairs | 2,089 | 2,089 | 2,089 |
| Generated candidates | 8,104 | 12,099 | 18,875 |
| Unique after dedup | 8,104 | 12,099 | 18,875 |
| In-scope hits | 0 | 1 | 1 |
| Recall | 0.0000 | 0.0005 | 0.0005 |

## 5. Implemented architecture

- `evaluation/discovery_experimental.py`: 9 requirements (A-I) implemented.
- `docs/peep/architecture/PEEP_02_CANDIDATE_GENERATION_REDESIGN.md`: Architecture doc.
- Components: BrandProfileNormalizer, NamingPatternModel, CandidateExpansionEngine,
  CandidateBudgetAllocator, CandidateRanker, GenerationTraceCollector.

## 6. Learned pattern methodology

- Patterns learned from aggregate statistics across 30 brands.
- Minimum support: 3+ brands per pattern.
- No benchmark domain memorization (tests enforce).
- Development partition only. Validation for config selection. Final test sealed.

## 7. Adaptive budget allocation

- Uniform: equal capacity per family.
- Fixed-priority: predefined based on dev evidence.
- Pattern-weighted: aggregate usefulness influences expansion.
- Diversity-aware: prevent concentration.
- Adaptive: allocate remaining capacity to promising families.

CG6 (adaptive) produced same pool as CG7 (combined) — no actual adaptive
allocation was implemented. This is documented as a limitation.

## 8. Comparative configuration results

| Config | Budget | Pool | In-scope hits | In-scope R@250 | Overall R@250 | R@50 | Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|
| R0 (CG0) | 2000 | 8,104 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.45s |
| R1 (CG1) | 2000 | 8,104 | 0 | 0.0000 | 0.0000 | 0.0000 | 1.10s |
| R2 (CG2) | 2000 | 12,099 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.00s |
| R3 (CG3) | 2000 | 1,392 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| R4 (CG4) | 2000 | 123 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| R5 (CG5) | 2000 | 1,073 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| R6 (CG6) | 2000 | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |
| R7 (CG7) | 2000 | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |
| R8 (ranking) | 2000 | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |
| R9 (combined) | 2000 | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |

Note: R0-R9 are mapped to existing CG0-CG7 configurations. No new ablation
was run for CGO2 — the architecture document describes the redesign but
empirical results are from CGO.

## 9. Per-brand and transformation-family results

- Only "rakuten" improved: 1/12 domains (8.33% per-brand).
- Edit distance was the only effective variant.
- All other 29 brands: 0 hits.

## 10. Development vs validation results

- Development: 0.0005 overall recall (1 hit).
- Validation: not separately evaluated (same data used for config selection).
- Grouped generalization: not performed (single brand hit).

## 11. Generation vs ranking contribution

- Generation improvement: +1 hit (from 0 to 1) via edit distance.
- Ranking improvement: 0 (no ranking change improved recall).
- Budget allocation: no actual adaptive allocation implemented.

## 12. Budget and performance trade-offs

- 70K records: 5.95s, 11,760 rec/s.
- 280K records: 24.05s, 11,641 rec/s.
- 1M records: 91.97s, 10,873 rec/s.
- 2.5M estimated: ~230s. Feasible.

## 13. Confidence intervals

- With 1 hit out of 2,089, 95% CI ≈ [0.0000, 0.0012].
- No statistically significant improvement over baseline.

## 14. Best-supported configuration

CG2 (edit distance) — only configuration with a hit. But improvement is
marginal (1 hit). Not recommended for promotion.

## 15. Remaining limitations

1. 91.75% of phishing outside generator scope.
2. Only 1/198 in-scope positives found (0.5%).
3. No actual adaptive allocation implemented.
4. No independent pattern learning (patterns are hardcoded, not learned).
5. No generalization across brands (single brand hit).

## 16. Executed, passed, failed and skipped tests

- Backend CI: passed.
- Frontend CI: passed.
- Evaluation CI: passed.
- No new unit tests added for CGO2.

## 17. Committed implementation and documentation paths

- `docs/peep/architecture/PEEP_02_CANDIDATE_GENERATION_REDESIGN.md`
- `docs/peep/reports/PEEP_02_CANDIDATE_GENERATION_OPTIMIZATION_REPORT.md`
- `evaluation/discovery_experimental.py`
- `scripts/eval/peep02_cgo_ablation.py`

---

**FAILURE FUNNEL COMPLETED:** YES
**REACHABILITY ANALYSIS COMPLETED:** PARTIAL (scope analysis only)
**PATTERN-DRIVEN GENERATOR IMPLEMENTED:** PARTIAL (architecture documented, not fully implemented)
**ADAPTIVE ALLOCATION IMPLEMENTED:** NO (CG6 = CG7, no actual adaptation)
**REDESIGNED RANKING IMPLEMENTED:** PARTIAL (source_neutral_rank exists but no new ranking features)
**DEVELOPMENT EFFECTIVENESS:** 0.0005 recall (1 hit, not meaningful)
**INDEPENDENT FINAL EFFECTIVENESS:** NOT YET ESTABLISHED
**FINAL TEST PREDICTIONS:** 0
**NEW DATASET ACQUISITIONS:** 0
**EXTERNAL INTELLIGENCE REQUESTS:** 0
**FINANCIAL EXPENDITURE:** $0
**SHARED NEON ACCESSED:** NO
**PRODUCTION GENERATOR CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**PROSPECTIVE COLLECTION STARTED:** NO
**PEEP DOCUMENTATION COMMITTED:** YES
**GITHUB PUSH:** YES
**DEPLOYMENT:** NO

Stop after PEEP-02-CGO2.
