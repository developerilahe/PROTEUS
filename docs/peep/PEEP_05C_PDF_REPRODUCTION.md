# PEEP-05C-PDF-FINAL reproduction

Use only an explicitly authorized disposable PostgreSQL instance. Do not load
the repository `.env`: it contains external database configuration.

## Preconditions

- Python dependencies from `deploy/requirements.txt`, plus pytest, pypdf,
  PyMuPDF and Pillow.
- Bootstrap disposable roles using `deploy/dev/init/01_roles.sh`,
  `02_cp5_roles.sh` and `03_die07b_role.sh`.
- Set all `PROTEUS_*DATABASE_URL` test/application/migration/maintenance/operator
  URLs to that same verified loopback database, with the appropriate roles.
- Set `PROTEUS_ENV_FILE` to an empty local file, `PYTHON_DOTENV_DISABLED=1`,
  `PROTEUS_DB_SSLMODE=disable`, `PROTEUS_TEST_DB_SSLMODE=disable`,
  `PROTEUS_TEST_DB_AUTHORIZATION=disposable-postgresql-authorized`,
  and `PROTEUS_TEST_DB_MARKER=ci-disposable-marker-2026`.
- Provision and verify the disposable marker as described in Backend CI.
- Run `python db_safety.py` before tests.

## Tests and authenticated portfolio generation

```text
python -m pytest tests/test_peep05c_pdf.py tests/test_peep05c_pdf_final.py tests/test_peep05c_reporting.py -q
python -m pytest tests/test_peep05a_ai_investigation.py tests/test_ai_validation.py tests/test_ai_provider_error_paths.py -q
python -m pytest tests/evaluation -q
python render_pdf_pages.py --final
python scripts/peep_pdf_visual_sheets.py
```

The portfolio test creates synthetic tenants, investigations and durable image
artifacts, captures versions, and exports through the authenticated application
endpoint. It writes seven PDFs and their SHA-256 manifest under
`docs/peep/artifacts/peep05c_pdf/final/`. Tests clean their database fixtures.
Generation consumes no provider quota. PDFs are synthetic, not evidence of
live model effectiveness.

## Real browser workflow

Install a supported Node Playwright package and its matching Chromium browser.
Set `PEEP_PLAYWRIGHT_PACKAGE` to the absolute path to that package's
`package.json`. In a separate frontend terminal, explicitly set
`PROTEUS_API_TARGET=http://127.0.0.1:8000` before starting Vite:

```text
npm run dev -- --host 127.0.0.1 --strictPort
```

Then run:

```text
python -m pytest tests/test_peep05c_pdf_final.py::test_real_browser_workflow -q
```

Port 8000 must be unused: the test starts the real FastAPI server there on the
fixture event loop. Playwright opens `/scan/{id}` in the actual application,
uses authenticated cookies, edits and saves, selects versions/modes, downloads
eight PDFs, sees newly inserted evidence as stale, refreshes and finalizes.
No browser route substitutes API data. External browser requests are blocked.
The Vite proxy **must** target loopback; browser request filtering alone cannot
constrain Vite's server-side proxy.

Screenshots, downloads and a result record are saved under `final/browser/`.
Credentials are temporary test fixtures and are not included in the artifacts.

## Fonts and visual review

DejaVu Sans regular/bold files are bundled under `core/reporting/assets/`,
downloaded from Matplotlib v3.10.0's font distribution. Their license is
`LICENSE_DEJAVU` from DejaVu version_2_37. No Windows font directory is used.
Unsupported glyphs are represented as `[U+XXXX]` with an explicit limitation.
Complex-script shaping is not certified.

Render every final page, inspect the PNGs and numbered review sheets twice,
and tie the review record to `final/manifest.json` hashes. Regenerating PDFs
invalidates that visual acceptance; text/geometry checks alone do not certify it.
