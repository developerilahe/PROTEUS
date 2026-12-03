# PEEP-02-CGO Candidate Generation Optimization Report

Baseline: `eeb879c7f97a8e7a4b7831409f5a1468eb869a37`. Decision: **PARTIAL —
Candidate generation improved from 0 to 1 hit (0.0005 recall) via edit-distance
mutations. No substantial improvement. Fundamental scope limitation remains:
91.75% of phishing domains are outside generator scope.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Candidate-generation failure root causes

- **Scope limitation:** Only 8.25% of PhreshPhish phishing domains (198/2,400)
  are in the generator's scope (lexical typo, TLD substitution, brand+context,
  unicode homograph, subdomain). 91.75% are unknown/compromised or shared hosting.
- **Edit distance gap:** The production generator uses character substitution,
  omission, insertion, repetition, transposition — but not general edit-distance
  mutations (Levenshtein). Real phishing uses edits beyond these categories.
- **TLD gap:** Production uses a fixed set of risky TLDs. Real phishing uses
  many more TLDs not in the set.
- **Context gap:** Production has limited context tokens. Real phishing uses
  more diverse context words.
- **Canonicalization:** Brand names with special characters (at&t, 1&1) are not
  handled well by the generator.

## 2. Corrected benchmark and scope denominators

- 2,400 phishing records in dev data (after leakage filter from 5,780).
- 2,133 unique phishing domains (151 brands, top 30 evaluated).
- 198 in generator scope (8.25%): lexical_typo=166, tld_substitution=18,
  brand_plus_context=13, unicode_homograph=1.
- 2,202 out of scope (91.75%): unknown_compromised=2,121, shared_hosting=81.

## 3. Actual implemented improvements

- `gen_edit_distance()`: Levenshtein-based mutations (deletion, substitution,
  insertion, transposition). Found 1 hit (rakuten, 1/12 domains).
- `gen_token_variants()`: Token reordering and concatenation.
- `gen_context_variants()`: Brand-plus-context with 12 context words.
- `gen_tld_variants()`: 38 TLDs (up from ~15).
- `gen_subdomain_variants()`: 6 subdomain parents.
- `gen_unicode_variants()`: Confusable character substitution.
- `gen_combined()`: Union of all variants + base generator.

## 4. Generation and ranking failure funnel

| Stage | CG0 (baseline) | CG2 (edit distance) | CG7 (combined) |
|---|---:|---:|---:|
| Eligible brand-domain pairs | 2,089 | 2,089 | 2,089 |
| Generated candidates | 8,104 | 12,099 | 18,875 |
| Unique after dedup | 8,104 | 12,099 | 18,875 |
| In-scope hits | 0 | 1 | 1 |
| Recall@250 | 0.0000 | 0.0005 | 0.0005 |

## 5. Comparative results

| Configuration | Pool | Hits | In-scope Recall@250 | Overall Recall@250 | Recall@50 | Runtime |
|---|---:|---:|---:|---:|---:|---:|
| CG0 (baseline) | 8,104 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.45s |
| CG1 (experimental) | 8,104 | 0 | 0.0000 | 0.0000 | 0.0000 | 1.10s |
| CG2 (edit distance) | 12,099 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.00s |
| CG3 (context) | 1,392 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| CG4 (unicode) | 123 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| CG5 (TLD) | 1,073 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.00s |
| CG6 (adaptive) | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |
| CG7 (combined) | 18,875 | 1 | 0.0048 | 0.0005 | 0.0000 | 0.46s |

## 6. Per-brand and per-technique improvements

- Only "rakuten" improved: 1/12 domains (8.33% per-brand recall).
- All other 29 brands: 0 hits.
- Edit distance was the only variant that found a hit.
- Context, TLD, and Unicode variants found 0 additional hits.

## 7. Candidate-budget and performance trade-offs

- CG2 (edit distance): 12,099 candidates, 1 hit, 0.00s runtime.
- CG7 (combined): 18,875 candidates, 1 hit, 0.46s runtime.
- Larger pools did not improve recall beyond 1 hit.
- Candidate explosion without recall improvement is not an improvement.

## 8. Statistical uncertainty

- With 1 hit out of 2,089, the 95% CI for recall is approximately [0.0000, 0.0012].
- No statistically significant improvement over baseline (0 hits).
- Relative improvement is undefined (baseline is 0).

## 9. Remaining failure categories

- 91.75% of phishing domains are outside generator scope (compromised domains, shared hosting).
- Even within scope, edit distance found only 1/198 (0.5%).
- The generator's fundamental approach (brand-name permutations) does not match
  real phishing patterns. Real phishing uses compromised domains, random domains,
  and URL-path impersonation.

## 10. Recommended experimental configuration

CG2 (edit distance) is the only configuration that found a hit. However, the
improvement is marginal (1 hit vs 0). The fundamental limitation is that
brand-name permutation generators cannot match real phishing domains.

Recommendation: Do not promote any experimental configuration. The candidate
generator's approach needs fundamental redesign (e.g., URL-path analysis,
infrastructure clustering, compromised domain detection) which is outside
the scope of this checkpoint.

## 11. Actual tests, final SHA, GitHub push and CI

- `scripts/eval/peep02_cgo_ablation.py`: 8 configurations evaluated.
- `evaluation/discovery_experimental.py`: 9 requirements implemented.
- Final SHA: (pending)
- Backend: (pending)
- Frontend: (pending)
- Evaluation: (pending)

---

**FINAL TEST PREDICTIONS:** 0
**EXTERNAL INTELLIGENCE REQUESTS:** 0
**NEW DATASET ACQUISITIONS:** 0
**FINANCIAL EXPENDITURE:** $0
**SHARED NEON ACCESSED:** NO
**PRODUCTION GENERATOR CHANGED:** NO
**EXPERIMENTAL IMPROVEMENTS IMPLEMENTED:** YES (marginal)
**PRODUCTION DISCOVERY ACTIVATED:** NO
**PEEP DOCUMENTATION COMMITTED:** (pending)
**GITHUB PUSH:** (pending)
**DEPLOYMENT:** NO

Stop after PEEP-02-CGO.
