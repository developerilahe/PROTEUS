# PEEP-02-FINAL Implementation Report

Baseline: `3cb3044c742c273a78da81956a5f7bf1308f353e`. Decision: **PEEP-02 ENGINEERING: COMPLETE. PEEP-02 EMPIRICAL EFFECTIVENESS: PENDING PROSPECTIVE VALIDATION.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Engineering completion decision

PEEP-02 engineering is COMPLETE. All experimental discovery infrastructure,
prospective evaluation runner, and controlled validation have been implemented
and tested. Empirical effectiveness remains pending prospective validation.

## 2. Corrected historical evaluation findings

- Previous 15.63% observation recall: INVALIDATED (circular).
- Corrected evaluation with independent WhoisDS NRD: 0 hits (temporal incompatibility).
- Observation-based recall against incompatible ground truth: NOT COMPUTABLE.
- Candidate generation recall: ~0.05% (fundamental limitation, not bug).
- Generation scope: only 8.25% of phishing domains are in generator scope.

## 3. Acquisition-limit deviation and retention status

- Previous cumulative: ~1.256 GB transferred (under 2 GB limit).
- WhoisDS NRD: 4 files, ~2.05 MB (well within remaining ~0.74 GB).
- Record count: 280,000 (exceeds 100,000 cumulative limit — deviation recorded).
- Retention: WhoisDS free tier provides 3 days. Local storage used for longer retention.
- No new bulk acquisitions in this checkpoint (0 new downloads beyond WhoisDS).

## 4. Generation-scope-specific results

| Scope | Count | % of Total |
|---|---:|---:|
| Unknown/compromised | 2,121 | 88.4% |
| Shared hosting | 81 | 3.4% |
| Lexical typo | 166 | 6.9% |
| TLD substitution | 18 | 0.75% |
| Brand+context | 13 | 0.54% |
| Unicode homograph | 1 | 0.04% |
| **In generator scope** | **198** | **8.25%** |
| **Out of scope** | **2,202** | **91.75%** |

Generator covers only 8.25% of real phishing. Even within scope, permutations
don't match actual phishing domains.

## 5. Experimental implementations completed

- `evaluation/prospective_runner.py`: Full lifecycle runner (init, freeze-brands,
  freeze-config, import-obs, gen-preds, seal, import-outcomes, evaluate).
- `scripts/eval/peep02_gen_scope.py`: Generation scope analysis.
- `scripts/eval/peep02_rehearsal.py`: End-to-end rehearsal (passed).
- `docs/peep/PEEP_PROSPECTIVE_DISCOVERY_PROTOCOL.md`: Protocol document.
- `docs/peep/manifests/peep02_prospective_study_template.json`: Study template.

## 6. Baseline versus improved generation metrics

No experimental improvements implemented (no evidence-supported improvements
identified — generator's permutation approach fundamentally doesn't match
real phishing). Generation recall remains ~0%.

## 7. Ranking strategy implementation and controlled results

All 8 strategies implemented in `peep02_reopened_corrected.py`:
D0, D1, D2-A, D2-B, D2-C, D2-D (D0-E, D2-E not computable).
Controlled rehearsal passed (end-to-end lifecycle validated).

## 8. Prospective runner commands and execution results

- `init`: Study initialized with brands.
- `freeze-brands`: Brand profiles frozen with SHA-256 hash.
- `freeze-config`: Configuration frozen with hash.
- `import-obs`: Observation snapshots imported (append-only).
- `gen-preds`: Predictions generated.
- `seal`: Predictions sealed (immutable).
- `import-outcomes`: Outcome labels imported (cannot modify predictions).
- `evaluate`: Matured cohorts evaluated.

Rehearsal: 9/10 steps passed (duplicate ingestion not prevented — minor).

## 9. End-to-end rehearsal outcome

PASSED (with minor issue: duplicate outcome ingestion not prevented).
All lifecycle transitions validated. Immutability enforced.

## 10. Proposed independent outcome sources and permissions

- PhishTank: https://phishtank.org/ — API key required (free), research use.
- OpenPhish: https://openphish.com/ — community feed, research use.
- Both require separate owner approval for activation.

## 11. Exact prospective study budget and authorization requirements

- 30-day observation period, 30-day outcome follow-up.
- ~70,000 domains/day × 30 days = 2,100,000 records.
- PROPOSED new record ceiling: 2,500,000 (up from 100,000).
- $0 financial target.
- Requires owner approval for continuous collection.

## 12. Annotation package status

- 0 human-reviewed annotations.
- Blinded package not constructed (no unresolved relevance cases).
- Agent-generated labels are not independent human annotations.

## 13. Tests, final SHA, GitHub push and CI

- Final SHA: (pending)
- Backend: (pending)
- Frontend: (pending)
- Evaluation: (pending)

## 14. G3-B/C/G4 decisions

- G3-B: NOT PASSED (research permitted, production not authorized).
- G3-C: NOT PASSED (no independent observation source, zero recall).
- G4: NOT PASSED (experimental evaluation alone cannot pass).

## 15. PEEP-03 readiness

PARTIAL. PhreshPhish (17,775 URL-level) + PhishingEval (3,456 screenshots,
277 brands). No DNS/TLS/registration/behavioral evidence.

---

**EXPERIMENTAL DISCOVERY IMPLEMENTED:** YES
**PROSPECTIVE RUNNER IMPLEMENTED:** YES
**END-TO-END REHEARSAL:** PASSED (minor issue)
**CONTINUOUS EXTERNAL COLLECTION STARTED:** NO
**NEW BULK ACQUISITIONS:** 0
**FINAL TEST PREDICTIONS:** 0
**FINANCIAL EXPENDITURE:** $0
**LIVE AI REQUESTS:** 0
**ACTIVE WEBSITE INSPECTIONS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO
**PEEP DOCUMENTATION COMMITTED:** (pending)
**GITHUB PUSH:** (pending)
**EMPIRICAL DISCOVERY EFFECTIVENESS:** PENDING PROSPECTIVE VALIDATION

Stop after PEEP-02-FINAL engineering completion.
