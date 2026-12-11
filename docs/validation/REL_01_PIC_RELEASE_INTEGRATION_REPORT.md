# PROTEUS REL-01 — PIC Release Integration and Acceptance

**Release branch:** `release/pic-01-09-integration` · **Release candidate:** PIC-09 tip (`a0bbf1cc`) + REL-01 corrections (this commit) · **Expenditure: $0** · **Not pushed, not deployed, no hosted DB touched, no provider activated.**

## 1. Baseline and integration revisions

- `main` = `29516673` (docs on accepted hosted release `ab8f6d1a`); verified independently in this session.
- PIC branch `feature/pic-09-effectiveness-closure` @ `a0bbf1cc` is **9 commits linearly ahead of main, 0 behind** — integration is a fast-forward.
- Release branch created at the PIC-09 tip (equivalent tree to merging PIC into main). No conflicts existed (linear ancestry). 126 files differ main→RC (PIC-01…09 + REL-01 corrections).
- Owner working-tree changes (213 entries at start) preserved untouched; REL-01 commits contain only listed files.

## 2. Integration conflicts and resolutions

None at merge level (linear history). Compatibility items resolved:

1. **Owner-local migration edit vs disposable PG:** the uncommitted `0011` grant to `neondb_owner` is not in the RC; disposable containers get a local role. Repo file untouched.
2. **Stale test doubles** (`test_ai_api`, `test_ai_rate_limit`): completed to current ledger interface (PIC-08/09) — no production change.
3. **`test_frontend_dossier` retired contract:** see §3d.

## 3. Targeted residual corrections (REL-01 scope only)

### (a) Prominent synthetic/fixture disclosure in PDFs
Before: synthetic nature appeared only if narrative limitations mentioned it.
After: `build_report_data` computes `synthetic_evidence` from fact
source/provenance markers; `_render_body` emits a prominent callout
immediately after the title in both modes:
"SYNTHETIC / FIXTURE EVIDENCE — controlled or fixture observations… not live observations."

### (b) Unavailable/uncollected evidence disclosure
Facts with state UNAVAILABLE/NOT_COLLECTED/BLOCKED are counted at build
time; limitations text gains: "N evidence record(s) were unavailable or
not collected… not treated as a negative result or as evidence of safety."
Verified in rendered text of both PDFs.

### (c) Domain wrapping + split recommendation rows
- `_fit_lines` now breaks long tokens at `[-.]` segment boundaries before
  character-splitting (no more "pic09-alpha.exampl / e" mid-label breaks).
- `Table.keep_rows_together=True` for both recommendation tables: rows
  that don't fit move whole to the next page (header repeated) instead of
  splitting across pages.

Before/after PDFs: `pic-09/pic09-report-{executive,detailed}.pdf` (PIC-09,
pre-fix) vs `pic-09/rel01-report-{executive,detailed}.pdf` (post-fix);
text extraction verified banner + unavailable disclosure + intact domain.

### (d) Frontend test contract replacement
`tests/test_frontend_dossier.py` rewritten: resolves the entry bundle from
`static/index.html` (hashed Vite bundle), asserts bundle exists and carries
dossier behavior strings, and asserts per-finding impact separation +
synthetic disclosure in current React sources. The retired monolith globals
(`renderDossier`, `static/app.js`) are asserted absent. Behavioral coverage
of the live UI remains in the frontend suite (218 tests).

Structural-vs-semantic boundary preserved: PIC-09 validation distinguishes
structural citation validity from factual entailment; REL-01 does not claim
semantic entailment was established.

## 4. Regression results

| Batch | Result |
|---|---|
| PIC-09/08 AI + context + validation + rate-limit + reports | 74 passed, 13 skipped (DB-gated) |
| PIC-01–07 regressions + evidence contract + cp91c2 + visual | 179 passed, 2 skipped |
| `tests/evaluation` | 219 passed |
| Frontend (`npm test`) | 218 pass / 2 skipped / 0 fail |
| TypeScript (`npm run lint` = `tsc --noEmit`) | clean |
| Production build (`npm run build`) | built (pre-existing chunk-size warning only) |
| Disposable-PG DB suites (PIC-05/09 runs) | green (see PIC-09 report) |

Frozen held-out evaluation was **not** re-run in REL-01 (PIC-09 frozen
result stands; no tuning). PIC-02–09 corrections verified present
(`checkpoint-integrity.json` + suites above).

## 5. Generated PDFs

`docs/validation/pic-09/rel01-report-executive.pdf` (48,119 bytes) and
`rel01-report-detailed.pdf` (50,354 bytes), generated via the supported
`build_report_data`/`render_report` workflow from controlled synthetic
evidence (recorded DNS change, one UNAVAILABLE record). Extracted text
verified: correct subject, synthetic banner present, unavailable-evidence
disclosure present, domain intact, classification UNDETERMINED.

## 6. Browser validation evidence

Firefox (headless via firefox-devtools MCP) against locally served built
SPA (`rel01-landing.png`, 964 KB): landing renders with header/nav,
hero ("Catch lookalike domains before phishing hits"), demo specimen,
Threat Map regions, and **5 canvases** (3D marble bust / briefing / threat
map intact). SPA shell + routing verified; API-backed pages degrade
gracefully without backend (validation server was static-only).

## 7. Deployment and rollback plan

- **Migrations:** no PIC migration diffs (`git diff main..HEAD -- migrations/`
  empty); RC runs against existing head `0025_ai_domain_assessments`. No
  upgrade/downgrade action required for this release.
- **Static assets:** `static/index.html` sha256 `2b860a9b…`, bundle
  `index-Dksna8Dl.js` `cfd00363…` (2,911,684 B), CSS `44c6069e…` (301,323 B).
  Serve `/static/` assets with the deployment (DEMO-01 procedure).
- **Env changes:** none required. Provider/AI/monitoring env gates remain
  exactly as on main (all default-off paths unchanged).
- **Deploy:** owner-approved only: merge `release/pic-01-09-integration`
  → `main`, push, confirm Render redeploy of the new HEAD, run hosted
  acceptance checklist (fresh-profile browser pass per DEMO-04 checklist).
- **Rollback:** redeploy previous main commit `29516673`/`ab8f6d1a`;
  no schema rollback needed (no migration delta); Neon backup branch from
  DEMO-03C (`uix-final-backup-pre-0025`) remains the DB restore point.
- **Hosted acceptance checklist:** landing/3D bust renders; sign-in; scan
  creation (offline/demo); investigation dossier shows synthetic chip for
  fixture data; report PDF export shows synthetic banner when applicable;
  AI panel shows disabled state without org AI; no provider activation.

## 8. Remaining limitations

Independent effectiveness NOT EVALUABLE; live provider readiness NOT
ESTABLISHED; commercial pilot NOT READY (PIC-09 prerequisites stand);
visual reference registry empty; Phish360 licensing unresolved; human
evaluation NOT PERFORMED; `test_frontend_dossier` legacy behaviors had no
direct React equivalents (badge-text matrix) — equivalent coverage now via
source/bundle contracts + frontend suite.

## 9. Final release-candidate verdict

**RELEASE CANDIDATE READY (engineering).** The PIC-01–09 corrections are
integrated on a linear, conflict-free branch with green backend/frontend/
evaluation regression, verified PDF/browser evidence, and no migration or
environment delta. This verdict claims **engineering releasability only** —
not independent detection effectiveness, live AI factual quality, or
commercial readiness. Awaiting owner approval to merge/push/deploy.
