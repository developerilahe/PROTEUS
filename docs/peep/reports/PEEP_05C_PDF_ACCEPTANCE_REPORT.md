# PEEP-05C-PDF acceptance checkpoint

Latest execution: [PEEP-05C-PDF-CLOSURE report](PEEP_05C_PDF_CLOSURE_REPORT.md).
The original checkpoint below is retained as historical evidence.

**Status: NOT ACCEPTED — implementation and acceptance work remain.**

Baseline: `7cba2a049d7394c21bb0741c099484249b8be3c5`.
This checkpoint must not be represented as production-ready or as completion of PEEP-05C-PDF.

## Implemented and verified

- Reusable A4 PDF renderer and executive/detailed report presentation.
- Authenticated `/api/reports/{report_id}/pdf?mode=executive|detailed&version=N`.
- Explicit organization check; selected historical narrative, prompt, timestamp, model ID and snapshot ID.
- Tenant/investigation-scoped durable evidence lookup with existing export eligibility and artifact lifecycle checks.
- Literal markup rendering; no model invocation in the export path.
- Metric-based paragraph/table wrapping, repeated table headers and continuation of oversized rows.
- Complete appendix identifiers and separate provenance lines.
- Missing returned-model metadata is printed as **Not recorded**, rather than silently using the requested model or display label.
- Recommendations no longer receive fabricated links to the first evidence reference or an asserted team assignment.

Verification on the disposable loopback PostgreSQL instance:

`python -m pytest tests/test_peep05c_pdf.py -q --tb=line`

Result: **10 passed in 4.42s**. Coverage includes two modes, A4 parsing, historical narrative selection, cross-tenant rejection, missing versions, invalid mode, literal markup, Latin Unicode, pagination, and renderer network denial. This is not proof of all requested security properties.

The API tests exposed two real failures: unresolved `uuid.UUID` annotation and missing database-context helper imports. Both were corrected for the PDF route. Fixture failures from missing commits and reused authentication cookies were also corrected.

## Demonstration portfolio

Seven generated PDFs and all 29 page renders are in
`docs/peep/artifacts/peep05c_pdf/`. `manifest.json` records SHA-256 hashes and page counts.

| Scenario | Executive | Detailed |
|---|---:|---:|
| A: suspected brand impersonation | 2 | 3 |
| B: incomplete investigation | 2 | 3 |
| C: conflicting signals | 2 | 3 |
| D: long-content stress | — | 14 |

These are **hand-authored synthetic fixtures**, not new provider responses or real observations. Scenario C's differing model IDs are illustrative test data; they do not establish actual Kilo routing behavior. The prior saved Kilo response has not yet been replayed through this portfolio.

Automated PDF checks: **29 pages checked; zero page-edge/header/page-number issues**.
Those checks cannot establish zero overlap, truncation, or critical visual defects.

## Acceptance gaps

1. **Original evidence snapshots are not persisted.** The existing schema stores only a digest. Current appendix lookup can show eligible cited durable observations, but cannot prove they reproduce the original package. Exports explicitly disclose this limitation. A versioned immutable snapshot and permission revalidation are still required.
2. **Version-history lifecycle remains incomplete.** The existing update endpoint increments the report version without persisting an immutable version row. The new PDF test proves selection of an existing version, not complete edit/history integrity. Historical title/status also still come from the report.
3. **Screenshot integration is unfinished.** No production screenshot is loaded into the report. The local renderer image helper is not authorization evidence. Authorized image byte retrieval, integrity checks and prohibited-reference tests remain.
4. **Final visual acceptance is unfinished.** Earlier 22-page iterations were visually inspected and exposed overlap/truncation. Subsequent wrapping and content-preservation fixes regenerated a 29-page portfolio. Those final bytes have not received two complete visual review passes. No passing rubric scores are asserted.
5. **Brand/font work remains.** Palette and wordmark are present; existing logo reuse, portable licensed Unicode font packaging and broader Unicode coverage remain unverified. Windows Arial currently has core-font fallback elsewhere.
6. **UI integration remains.** API mode/version parameters exist; application-facing mode controls have not been added.
7. **Evidence integrity/security coverage remains incomplete.** Snapshot immutability, revoked evidence, nested sensitive data, complete policy provenance, and screenshot access require stronger tests. The loader's ID matching may omit context-generated references that are not durable identity digests.
8. **Provenance remains partly unavailable.** Report model labels do not establish the returned model. The renderer now marks absent returned identity as unknown. Actual requested/returned metadata must be persisted separately; no historical inconsistency is claimed resolved.
9. Hosted exact-SHA CI has not been verified at this checkpoint.

## Execution constraints

- Additional live AI requests: **0**
- Additional provider expenditure: **$0**
- Shared Neon accessed: **No**. Initial test preflight rejected external configuration before database access; subsequent runs selected an empty environment file and verified the disposable database marker.
- Deployment: **No**
- PEEP-05D started: **No**

Unrelated `check_results.py` and `live_eval_kilo.py` are excluded from this checkpoint.
