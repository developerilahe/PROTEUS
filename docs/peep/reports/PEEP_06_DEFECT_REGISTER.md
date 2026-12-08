# PEEP-06 — Defect Register

Severity: **P0** security/data/cannot-start · **P1** core workflow broken · **P2** material UI/integration/usability · **P3** minor.

## Open defects

| ID | Severity | Area | Description | Impact | Status |
|---|---|---|---|---|---|
| — | — | — | No open P0 or P1 defect identified at final validation | — | — |

## Corrected during PEEP-06

| ID | Severity | Area | Defect | Correction | Verification |
|---|---|---|---|---|---|
| P06-01 | **P1** | AI reporting / frontend | The scan workspace report card could open, edit and export an existing report but had **no control to create one**. `POST /api/reports` was backend-only, so browser-driven AI report creation was impossible. | Added “Generate AI report” to `SavedInvestigationReport`; sends the tenant/CSRF-authenticated POST, refreshes the report list, loads the generated report, and surfaces errors. | DIE13 browser: `report_creation_ui` PASS with `POST /api/reports` 200; report rendered; 26 checks passed. |
| P06-02 | **P1** | AI reporting / persistence | `db.refresh(report)` ran after commit, when the transaction-local RLS context was cleared. Under `proteus_app` this raised `Could not refresh instance` and returned HTTP 500 for report generation. | Refresh now runs before commit inside the tenant context. | DIE13/DIE14 report paths pass under restricted roles; report creation browser PASS. |
| P06-03 | **P1** | Demo accounting / DB | Shared demo-pool counter was owned by `proteus_owner`, which is subject to FORCE RLS; cross-tenant counts could under-count. | Migration `0023` transfers the function to a dedicated NOLOGIN/NOBYPASSRLS owner with a free_tier-only policy. | Cross-tenant aggregate regression test PASS; restricted-role DB validation PASS. |
| P06-04 | **P2** | Test harness / AI prompt contract | DIE13/DIE14 controlled fixtures still parsed the old `<user_question>`/`<evidence_context>` tags after the PEEP-05E prompt hardening, producing empty citations or a startup `IndentationError`. | Fixtures now parse both legacy and current tags and emit the current report schema. Assertions still reject fabricated references; no security assertion weakened. | DIE13 26/26 applicable checks PASS; DIE14 20/20 applicable checks PASS. |
| P06-05 | **P2** | Regression test metadata | Two persistence tests hard-coded Alembic head `0022`, so 17 tests errored after migration `0023`. | Updated both expected heads to `0023_demo_pool_function_owner`. | Targeted modules 18/18 PASS; full suite clean. |
| P06-06 | **P2** | Windows artifact hashing | CRLF checkout changed raw-byte hashes of frozen benchmark text files. | LF attributes plus normalised worktree; no frozen digest changed. | Frozen artifact tests PASS on Windows. |
| P06-07 | **P2** | Report page UX | The report card had no explicit empty-state creation path or visible generation status. | Added generating/loading status and generation error surface. | Browser creation PASS; status text verified. |

## Documented limitations (not open defects)

| ID | Severity | Description | Reason |
|---|---|---|---|
| L-01 | P2 | Historical `report_draft_ui` benchmark remains UNAVAILABLE | It checks a “takedown draft” control, not the persisted AI report workflow; the latter is now browser-driven and PASS. |
| L-02 | P2 | Legacy `/api/ai/operations` case-summary check returns no resolving citations | The presentation-critical path (`explain-domain` and `/api/reports`) is covered by DIE13; the legacy sink is documented UNAVAILABLE rather than treated as a product failure. |
| L-03 | P2 | Relationship explanation returns 422 when no relationship edge exists | Correct authorization/empty-evidence behaviour for that fixture; relationship suites cover datasets with edges. |
| L-04 | P2 | Live provider compatibility not exercised | This checkpoint authorises zero external inference; live smoke needs separate owner approval. |
| L-05 | P3 | Browser harness has no dedicated takedown-draft UI | Outside the persisted AI report workflow. |
| L-06 | P3 | No enterprise-scale performance claim | Single local workstation; no Redis/Kubernetes introduced. |

## Final counts

- Open P0: **0**
- Open P1: **0**
- Corrected P1: **3**
- Documented non-blocking limitations: **6**
