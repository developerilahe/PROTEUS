# PEEP-05C-PDF-FINAL execution report (historical)

**NOT ACCEPTED.** This report documents the PEEP-05C-PDF-FINAL checkpoint, which
was superseded by PEEP-05C-PDF-CLOSURE. See
`docs/peep/reports/PEEP_05C_PDF_CLOSURE_REPORT.md` for the current closure state.

Baseline: `422b459353ffbc69aad0e5e54f291b48e8712f66`.

## Implemented and evidenced (FINAL checkpoint)

- Migration 0020 persists per-version JSON snapshots, enables tenant RLS, and
  rejects history UPDATE/DELETE and finalized-report UPDATE in PostgreSQL.
- Each save appends a version, with optimistic concurrency checking. Snapshots
  retain original generated narrative where known, version narrative, author,
  title/status, evidence timestamps, assessment observations, screenshot
  identities and provenance. SHA-256 is verified before export.
- Real disposable PostgreSQL test: A/version 1, B/stale state, version 2,
  both modes for both versions, parsed isolation, original narrative retention,
  finalization and rejected direct SQL mutation.
- Screenshots resolve through existing authorized artifact storage. Live
  permission, tenant/investigation association, retention and digest are
  rechecked. Corruption/deletion is disclosed; paths/URLs are never rendered.
- Actual investigation UI supports report selection, editing text and string
  lists, saves, evidence refresh, finalization, versions, staleness and modes.
  Real Vite/FastAPI/PostgreSQL Playwright acceptance downloaded and parsed
  eight PDFs and captured a genuine retention-denial error.
- Portable licensed DejaVu fonts replace Windows font paths. Azerbaijani,
  IDNs, long URLs and identifiers are exercised. Unsupported glyphs and RTL
  scripts are printed as code points with a limitation.
- Tenant denial, unauthorized edits/finalization, concurrency conflicts,
  invalid IDs, markup, image/content bounds, malformed images, digest mismatch,
  secret-field redaction and renderer network denial have targeted checks.

## Validation (FINAL checkpoint)

Final targeted follow-up: **49 passed**, including migration/case/monitoring
checks and browser acceptance. Evaluation: **219 passed**. Frontend:
**157 passed, 2 skipped**, typecheck/build passed.

Broad backend run: **2720 passed, 8 failed, 17 errors, 60 skipped** before
follow-up corrections. Seventeen errors were stale migration-head assertions;
two malformed-output tests incorrectly required grounded validity from a
fallback. Updated assertions preserve strict grounding. These passed on rerun,
as did the previously failing concurrent ownership test.

Two remaining local failures expect a non-superuser migration owner, whereas
this disposable environment uses an owner with superuser privileges. Three
immutable benchmark hash checks differed locally; those unrelated benchmark
artifacts were preserved rather than rebaselined. No final full-suite local
pass was claimed at the FINAL checkpoint.

## Visual evidence and remaining gaps (FINAL checkpoint)

Seven authenticated exports: A executive/detailed **2/4**, B **2/3**, C **2/3**,
stress detailed **8** pages: **24 A4 pages**. All were visually inspected twice
on numbered sheets, with a correction ledger. Automated SHA/A4/page-boundary,
header and numbering checks found **0 issues**. No critical clipping/overlap
was observed.

The ≥8/10-in-every-category gate was **not met** at the FINAL checkpoint:
sparse closing pages and technical/provenance completeness remained below that
threshold. The portfolio did not replay the saved Kilo response or demonstrate
every requested rich intelligence subsection. These unfinished acceptance
requirements were resolved in PEEP-05C-PDF-CLOSURE.

Missing returned-model identity remained **Not recorded**. Saved request
`gen-1796452069-e8783S7j85WraUEijR95` records
`nvidia/nemotron-3.5-super-vl:free`; the synthetic 3.1/3.5 mismatch is not
evidence of actual provider routing. No inference was made to resolve it.

## Constraints and incident (FINAL checkpoint)

Additional live AI calls **0**; provider spend **$0**; deployment **none**;
production scoring unchanged; PEEP-05D not started. Direct test-runner Neon
access did not occur. Initial browser setup mistakenly used Vite's default
Railway proxy: `/api/auth/me` returned 500. Downstream database effects are
unknown, so a blanket “no shared-environment contact” claim is not made.
It was stopped and subsequent browser acceptance used explicit loopback.

Artifacts: `docs/peep/artifacts/peep05c_pdf/final/`.
Reproduction: `docs/peep/PEEP_05C_PDF_REPRODUCTION.md`.
Hashes and scores: `final/manifest.json`, `final/visual-review.json`.

## Superseded by

`docs/peep/reports/PEEP_05C_PDF_CLOSURE_REPORT.md` — closure report with
redesigned executive/detailed reports, rich synthetic portfolio, AI replay,
safety preflight, full regression results and final acceptance decisions.
