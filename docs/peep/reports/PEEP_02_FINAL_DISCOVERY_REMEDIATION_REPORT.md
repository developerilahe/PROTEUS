# PEEP-02 Final Discovery Remediation Report

Baseline: `1507cdb8bd50857165f82bc692653baae8720133`. Decision: **BLOCKED —
PEEP-02 cannot be declared complete. Independent observation acquisition
achieved (280K WhoisDS NRD domains) but zero overlap with PhreshPhish phishing
ground truth due to temporal/source incompatibility. All empirical discovery
effectiveness remains unproven.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Root causes of previous evaluation inconsistencies

1. **D1 circularity:** `peep02c_comparison.py` used PhreshPhish phishing domains
   (the ground truth) as "observation" inputs. `obs_candidates()` filtered
   observations where `brand_lower in domain` — but these observations came
   from the same dataset as the ground truth. The 15.63% "recall" was measuring
   how many phishing domains contain brand names, not discovery effectiveness.

2. **Pool count ambiguity:** D0 pool of 312 was the AVERAGE per-brand candidate
   count (12,855 / 49 brands ≈ 262, but with dedup across brands). The
   reported "Pool" column was misleading — it showed per-brand averages, not
   total pool sizes.

3. **Brand count discrepancy:** PEEP-02A evaluated 49 brands (top 50 by domain
   count, 1 skipped). PEEP-02C evaluated 30 brands (top 30). Different
   denominators made comparison invalid.

4. **MRR implementation:** MRR was computed as 1/(first hit position) but with
   0 hits for most brands, MRR was 0. The 0.4709 MRR in D1 came from brands
   where observations happened to include phishing domains (circular).

5. **No independent observations:** Zero new acquisition attempts in PEEP-02
   despite working network access. The "observation-only" strategy was
   measuring ground-truth self-overlap, not independent discovery.

## 2. Validity decision for previous 15.63% observation recall

**INVALIDATED.** The 15.63% recall@250 was circular: observation candidates
originated from the same PhreshPhish phishing records used as ground truth.
The measurement conflated "phishing domains containing brand names" with
"discovery effectiveness." No unsupported 15.63% claim may survive.

## 3. Independent ground-truth counts and generation-scope distribution

- Development ground truth: 4,580 rows (2,400 phish / 2,180 benign after
  domain-leakage filtering from 5,780 train-001 rows).
- 151 distinct brand targets with phishing domains.
- 30 brands evaluated (top 30 by domain count).
- 2,133 known phishing domains across 30 brands.
- Generation-scope classification: not performed (no independent scope labels).
- Unknown-scope count: 2,133 (all unclassified).

## 4. Actual new observation acquisition attempts and results

- WhoisDS free NRD: downloaded 4 daily files (2026-11-27 to 2026-11-30).
  Total: 4 files, ~2,052,202 bytes transferred. ~280,000 unique domains.
  HTTP 200 for all. License: free for reuse including commercial.
- Zenodo DNS schema: already acquired (PEEP-01).
- No other independent observation source acquired (budget exhausted by NRD
  download, remaining ~0.74 GB but no compatible source found).

## 5. Implemented discovery architecture improvements

- Corrected evaluation script (`peep02_reopened_corrected.py`) uses
  independent WhoisDS NRD observations instead of ground-truth domains.
- No generation improvements implemented (candidate generator's permutation
  approach fundamentally does not match real phishing patterns).
- No observation-oriented discovery pipeline implemented (no compatible
  observation benchmark established).

## 6. Baseline versus improved generation results

| Metric | Baseline (PEEP-02A) | Corrected |
|---|---|---|
| Brands evaluated | 49 | 30 |
| Candidates generated | 12,855 | 8,100 (30 brands × ~270) |
| Known phishing domains | 2,133 | 2,133 |
| Hits | 1 | 0 |
| Recall | 0.0005 | 0.0000 |

Generation recall remains ~0% because real phishing domains do not contain
brand-name permutations. This is a fundamental limitation of the generator,
not a bug.

## 7. Actual comparative ranking results

| Strategy | Pool | Positive hits | Recall@8 | Recall@25 | Recall@50 | Recall@100 | Recall@250 | MRR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| D0 | 270 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D0-E | NOT COMPUTABLE | — | — | — | — | — | — | — |
| D1 | 2,720 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D2-A | 2,990 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D2-B | 2,990 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D2-C | 2,990 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D2-D | 2,990 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| D2-E | NOT COMPUTABLE | — | — | — | — | — | — | — |

**Key finding:** With truly independent observations (WhoisDS NRD, 280K domains),
zero overlap with PhreshPhish phishing ground truth. The previous 15.63% was
circular. Empirical discovery effectiveness is NOT supported.

## 8. Statistical uncertainty and failure analysis

- No recall to compute confidence intervals for (0 hits).
- Failure cause: temporal/source incompatibility between WhoisDS NRD (2026-11)
  and PhreshPhish (2024-07 to 2025-12). Different time periods, different
  domain populations.
- The candidate generator's permutation approach does not match real phishing
  domains (which use compromised domains, random domains, URL-path impersonation).
- Independent observation sources are needed but not available within budget.

## 9. Human annotation status

- 0 human-reviewed annotations.
- Blinded annotation package: not constructed (no unresolved relevance cases
  beyond automated classification).
- Agent-generated labels are not independent human annotations.

## 10. Remaining blockers

1. **No compatible observation source:** WhoisDS NRD (2026-11) is temporally
   incompatible with PhreshPhish (2024-07 to 2025-12). No historical NRD
   data available within budget.
2. **Candidate generator limitation:** Permutation-based generation does not
   match real phishing patterns. Fundamental approach change needed.
3. **No independent labels:** No human-reviewed annotations. No blinded
   annotation package constructed.
4. **G3-C requires compatible observations:** Cannot demonstrate incremental
   discovery without independent observation source.

## 11. G3-B / G3-C / G4 decisions (original definitions)

- **G3-B (exact production-source rights and owner authorization):** NOT PASSED.
  Research acquisition permitted but production discovery not authorized.
- **G3-C (independently validated incremental discovery coverage):** NOT PASSED.
  No independent observation source. Zero recall with independent observations.
- **G4 (authorized production discovery integration):** NOT PASSED.
  Experimental evaluation alone cannot pass G4. Production discovery remains
  disabled.

## 12. PEEP-03 readiness

PARTIAL. PhreshPhish provides 17,775 URL-level samples. PhishingEval provides
3,456 screenshots across 277 brands. No DNS/TLS/registration/behavioral evidence.

## 13. Cumulative acquisition accounting

| Item | Files | Bytes |
|---|---:|---:|
| PEEP-01 cumulative | 6 files | ~1,255,881,064 |
| WhoisDS NRD (4 days) | 4 files | 2,052,202 |
| Total | 10 files | ~1,257,933,266 |
| Remaining budget | — | ~0.74 GB |

## 14. Committed files, execution SHA, final SHA and CI

- `docs/peep/reports/PEEP_02_FINAL_DISCOVERY_REMEDIATION_REPORT.md`
- `docs/peep/manifests/peep02_reopened_corrected.json`
- `scripts/eval/peep02_reopened_corrected.py`
- Final SHA: (pending)
- Backend: (pending)
- Frontend: (pending)
- Evaluation: (pending)

---

**NEW ACQUISITION REQUESTS:** 4 (WhoisDS NRD downloads)
**NEW OBSERVATION RECORDS:** 280,000 (WhoisDS NRD domains)
**INDEPENDENT DISCOVERY LABELS:** 0
**HUMAN-REVIEWED ANNOTATIONS:** 0
**FINAL TEST PREDICTIONS:** 0
**EXPERIMENTAL IMPROVEMENTS IMPLEMENTED:** NO (no evidence-supported improvements)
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
**EMPIRICAL DISCOVERY EFFECTIVENESS:** NOT SUPPORTED

Stop after reopened PEEP-02.
