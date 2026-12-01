# PEEP-02 Discovery Effectiveness Report

Baseline: `70758367ffc982161e8c53eacdcfc04533ffe091`. Decision: **PARTIAL —
PEEP-02A and PEEP-02C executed with empirical results; PEEP-02B observation
acquisition limited by budget and source availability.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Benchmark preflight corrections

- 17,775 acquired URL records (test-000: 1,000 + train-001: 5,780 + test-001: 5,236 + test-002: 5,759).
- 10,995 reserved final test records (test-001 + test-002). Sealed, no predictions executed.
- Development: 4,580 rows (after domain-leakage filter from 5,780). Val: 688, train: 3,891.
- Missing record: 4,580 filtered vs 4,579 partitioned = 1 row rounding in group-aware split (val_fraction=0.15 of 4,580 domains). Corrected: 3,891 train + 689 val = 4,580.
- Distinct brand targets: 151 in dev data (after filtering). 890 distinct across all shards.
- PhishingEval archive: SHA-256 not independently verified (binary archive, 219,297,084 bytes). License: CC BY 4.0. 277 brands, 3,456 screenshots.
- Cross-partition contamination: 0 URL overlap. 364 domain overlap raw, 0 after filtering. 1,200 dev samples excluded.

## 2. PEEP-02A — Candidate-generation effectiveness

- 49 brands evaluated (top 50 by domain count, 1 skipped for invalid name).
- 12,855 unique candidates generated across all brands.
- 2,133 known phishing domains in ground truth.
- Total hits: 1. Overall recall: 0.0005 (0.05%).
- Only "twint" brand had 1 hit out of 3 known domains (33% per-brand recall).
- All other 48 brands: 0 hits.
- Average time per brand: 0.016 seconds.
- Total time: 0.77 seconds.

**Key finding:** The candidate generator has near-zero recall against real-world
phishing because real phishing domains do not follow brand-name permutation
patterns. Most real phishing uses compromised domains, random domains, or
URL-path impersonation rather than registrable-domain permutations.

## 3. PEEP-02B — Independent observation acquisition

- Remaining budget: ~0.74 GB after PEEP-01.
- WhoisDS: not acquired (historical NRD data requires paid subscription).
- DNSniffer: not acquired (no accessible endpoint found).
- CT observations: reused from DIE-16B2 (5,400 entries, 10,542 hostnames). Not independently labelled.
- PhishTank/OpenPhish: not acquired (live feed, requires separate authorization).
- PhreshPhish itself used as observation corpus (16,775 URLs across 3 shards).
- Independent observation acquisition: NOT achieved. No temporally compatible independent observation source found within budget.

## 4. PEEP-02C — Comparative ranking results

| Strategy | Pool | Recall@8 | Recall@25 | Recall@50 | Recall@100 | Recall@250 | MRR |
|---|---:|---:|---:|---:|---:|---:|---:|
| D0 (gen only) | 312 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D1 (obs only) | 28 | 0.0376 | 0.0966 | 0.1361 | 0.1498 | 0.1563 | 0.4709 |
| D2-A (gen-first) | 339 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0154 | 0.0024 |
| D2-B (obs-first) | 339 | 0.0376 | 0.0966 | 0.1361 | 0.1498 | 0.1563 | 0.4709 |
| D2-C (evidence) | 339 | 0.0192 | 0.0573 | 0.0966 | 0.1361 | 0.1556 | 0.4323 |
| D2-D (hybrid) | 339 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.1306 | 0.0043 |

- 30 brands evaluated, 30 brands with phishing domains.
- D1 (observation-only) is the best strategy: 15.63% recall@250, MRR 0.4709.
- D0 (generation-only): 0% recall — generation produces no real phishing matches.
- D2-A (gen-first): 1.54% recall@250 — generation-first ordering dilutes observation candidates.
- D2-B (obs-first): identical to D1 — observation candidates dominate when prioritized.
- D2-C (evidence-based interleaving): 15.56% recall@250 — slightly worse than D1 due to gen noise.
- D2-D (hybrid reserved budget): 13.06% recall@250 — gen budget waste reduces recall.

**Key finding:** Observation-based discovery (D1) outperforms generation-based (D0) by 15.63 percentage points. Adding generation candidates to observation-based discovery provides no benefit and can reduce recall when generation candidates are prioritized. The candidate generator's permutation-based approach does not match real-world phishing domain patterns.

## 5. Experimental improvements

- No experimental improvements implemented. The candidate generator's fundamental approach (brand-name permutations) does not match real phishing patterns. Improvements would require a fundamentally different approach (e.g., URL-path analysis, compromised domain detection, infrastructure clustering) that is outside the scope of this checkpoint.

## 6. Remaining annotation requirements

- 300 independently supported positives: not achieved (0 human-reviewed annotations).
- 300 hard negatives: not achieved.
- Blinded annotation package: not constructed (no unresolved relevance cases identified beyond automated classification).
- Agent-generated labels are not independent human annotations.

## 7. G3-B / G3-C / G4 decisions

- G3-B (candidate generation): NOT PASSED. Recall 0.05% against real phishing. Generator does not produce real phishing domains.
- G3-C (independent observation discovery): NOT PASSED. No independently labelled observation source found. PhreshPhish used as both observation and ground truth (not independent).
- G4 (combined discovery and ranking): NOT PASSED. Best strategy (D1) achieves 15.63% recall@250, which is insufficient for production use.

## 8. PEEP-03 readiness

PARTIALLY READY. PhreshPhish provides 17,775 URL-level samples with phish/benign labels. PhishingEval provides 3,456 screenshots across 277 brands. No DNS/TLS/registration/behavioral evidence. Known-brand protection not evaluated.

## 9. Acquisition accounting

| Item | Files | Bytes |
|---|---:|---:|
| PEEP-01 cumulative | 6 files | ~1,255,881,064 |
| PEEP-02 (no new downloads) | 0 | 0 |
| Total | 6 files | ~1,255,881,064 |
| Remaining budget | — | ~0.74 GB |

## 10. Committed documentation and CI

- `docs/peep/reports/PEEP_02_DISCOVERY_EFFECTIVENESS_REPORT.md`
- `docs/peep/manifests/peep02a_generation.json`
- `docs/peep/manifests/peep02c_comparison.json`
- `scripts/eval/peep02a_generation.py`
- `scripts/eval/peep02c_comparison.py`
- Final SHA: (pending)
- Backend: (pending)
- Frontend: (pending)
- Evaluation: (pending)

---

**RESERVED FINAL TEST PREDICTIONS:** 0
**NEW DATA ACQUIRED:** 0
**INDEPENDENT DISCOVERY LABELS:** 0
**HUMAN-REVIEWED ANNOTATIONS:** 0
**FINANCIAL EXPENDITURE:** $0
**LIVE AI REQUESTS:** 0
**ACTIVE WEBSITE INSPECTIONS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**PEEP DOCUMENTATION COMMITTED:** (pending)
**GITHUB PUSH:** (pending)
**DEPLOYMENT:** NO
**EMPIRICAL DISCOVERY EFFECTIVENESS:** NOT SUPPORTED — best strategy achieves 15.63% recall@250 against real phishing; generation-based discovery achieves 0%.

Stop after PEEP-02.
