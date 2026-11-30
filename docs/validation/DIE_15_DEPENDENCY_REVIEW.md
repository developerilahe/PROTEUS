# DIE-15 local reporting dependency review

Selected versions queried from PyPI and installed in the disposable test venv
on 2026-11-30:

| Package | Version | License | Python | Artifact |
|---|---|---|---|---|
| ReportLab | 5.1.2 | BSD (package license notice) | >=3.10,<4 | pure-Python wheel, 2,017,267 bytes |
| stix2 | 3.0.2 | BSD | >=3.10 | pure-Python wheel, 161,013 bytes |
| pypdf | 7.2.0 | BSD-3-Clause | >=3.10 | pure-Python wheel, 428,449 bytes |

PyPI release timestamps: ReportLab 2026-11-25, stix2 2026-02-12,
pypdf 2026-11-26. These establish recent releases, not a maintenance guarantee.
OSV querybatch returned no matching advisories for these exact three versions.
That query is not proof of absence of vulnerabilities or a full dependency audit.

ReportLab requires Pillow >=13 and charset-normalizer. The test environment
already has Pillow 13.0.0. No native graphics/font rendering extras are enabled.
PDF uses Canvas text/vector operations only: no HTML parser, image asset,
remote URL, stylesheet, JavaScript or embedded attachment. Input is capped at
100 evidence records / 256 KiB and rendering at 3,000 lines (50 pages).
No silent truncation is allowed; over-budget reports fail.

stix2 brings pytz, requests, simplejson and stix2-patterns (ANTLR runtime).
No TAXII or semantic extras are installed; code constructs and parses local
objects only. No indicator of confirmed compromise is generated. The bounded
projection is domain-name, observed-data and provenance/uncertainty Note objects.
Parser validation does not establish live SOC ingestion or general STIX support.

pypdf is used to parse locally generated PDFs in tests; no untrusted external PDF
ingestion endpoint is introduced. All three packages installed successfully on
Python 3.14/Windows. Linux CI and full runtime resource measurements remain
separate required gates.
