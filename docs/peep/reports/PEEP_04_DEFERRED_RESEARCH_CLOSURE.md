# PEEP-04 — Deferred Research Closure

**Baseline:** `dcf6e8082a7fa0fe434d25a32056227688907fa0`
**Status:** ENGINEERING DELIVERED; EMPIRICAL ACCEPTANCE NOT MET; FURTHER RESEARCH DEFERRED.

This record formally archives PEEP-04 under the owner-approved sequencing decision. No acceptance criteria are changed and no failed result is represented as passed.

## Decision recorded

PEEP-04 is archived. Existing M4 URL+HTML is retained as the primary research candidate; FV1 visual reranking and M8 modality-aware policy are retained as investigation capabilities only. No configuration is acceptance-ready. No further detection-optimization iteration is started. PEEP-05 is not started without separate owner approval.

## Remaining empirical limitations (correction ledger, not acceptance)

These items are tracked for future work and do not alter PEEP-04's archived status:

- **G7 recall 79.21%** meets the 70% objective on PhreshPhish, but the cross-source FPR objective (worst-source 6.72%) remains unmet; G7 is not acceptance-ready.
- **V5 reproduction discrepancy:** 67.83% (documented V5) versus 50.33% (re-run FV0 previous). The discrepancy is recorded for investigation; neither value is presented as passing the 80% top-1 objective. FV1 reached 66.99% top-1, still below 80%.
- **Screenshot file-size AUC of 0.26** indicates potentially meaningful inverse discrimination; this is a hypothesis, not established visual value.
- **Visual incremental value over URL+HTML was not demonstrated.** Paired confidence intervals include zero; at equivalent coverage or FPR, URL+HTML-only policies match or exceed M8. This does not establish absence of value, only that none was measured.

## Preserved

- All model artifacts and historical results are preserved.
- M4 URL+HTML research candidate; FV1 experimental visual brand suggestions; M8 alternative decision policy.
- PWD2016, CGO3 and unopened Phish360 test screenshots remain sealed; zero acceptance predictions executed on them.
- Production scoring unchanged; no deployment; shared Neon not accessed; external AI inference 0; financial expenditure $0.

See `reports/PEEP_04R_F_FINAL_OPTIMIZATION_REPORT.md`, `reports/PEEP_04_CLOSURE_REPORT.md` and the `peep04*`/`peep04r*` manifests for measured results.
