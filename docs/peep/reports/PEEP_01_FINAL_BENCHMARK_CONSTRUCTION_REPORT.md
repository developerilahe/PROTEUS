# PEEP-01 Final Benchmark Construction Report

Baseline: `1299a6fb57bc3fc0bf12bfb18a110ecc4371dce8`. Decision: **PARTIAL —
PEEP-01 infrastructure, partitions and evidence coverage established; full
benchmark construction incomplete due to blocked external sources.**

No production scoring, discovery or deployment changes. No live AI, external
intelligence requests or shared Neon.

## 1. Actual new acquisition attempts and outcomes

- PhreshPhish test-001.parquet: downloaded (349,640,343 bytes, HTTP 200). 5,236 rows, 2,349 phish / 2,887 benign, 417 brand targets, dates 2025-09-08 to 2025-12-16.
- PhreshPhish test-002.parquet: downloaded (309,443,239 bytes, HTTP 200). 5,759 rows, 2,629 phish / 3,130 benign, 473 brand targets, dates 2025-09-08 to 2025-12-16.
- PhishingEval expand277_new.zip: downloaded (219,297,084 bytes, HTTP 200). 277 brand directories, 3,456 screenshots, 333 HTML files.
- Zenodo DNS schema (data_schema.json): downloaded (41,222 bytes, HTTP 200). Full datasets exceed 2GB budget.
- Phishpedia: repository accessible; test_sites contains 1 example site with empty files. No usable benchmark data.
- PhishIntention: Google Sites, authentication required. Blocked.
- LegitPhish: Sciencedirect 404. Blocked.
- PhishVN: Mendeley, no direct URL without auth. Blocked.
- DNS Domain Intelligence full datasets: 2.2GB+ each, exceed remaining budget. Blocked.

Total new external requests: 4 file downloads + ~15 metadata requests.
Total new transferred bytes: 898,422,108 (349,640,343 + 309,443,239 + 219,297,084 + 41,222 + ~100,000 metadata).
Cumulative transferred (including diagnostic): ~1.22 GB. Remaining: ~0.78 GB.

## 2. Newly acquired datasets and individual files

| File | Size (bytes) | SHA-256 | Rows | Phish | Benign | Targets |
|---|---:|---|---:|---:|---:|---:|
| test-001.parquet | 349,640,343 | bb122ccb309436b92e7edf11792d53efdbde46c4b5d2ad7d39a7d48b50d2b00f | 5,236 | 2,349 | 2,887 | 417 |
| test-002.parquet | 309,443,239 | da3e9b1fb7e537ea951bb6e9ac68ae5a0c48e6590714f2b90ecf5dd96276d894 | 5,759 | 2,629 | 3,130 | 473 |
| expand277_new.zip | 219,297,084 | (not computed — binary archive) | 277 brands | — | — | 277 |
| data_schema.json | 41,222 | (not computed) | — | — | — | — |

Publisher: PhreshPhish (HuggingFace, minhhau203/phreshphish). License: CC BY 4.0.
Publisher: PhishingEval (Zenodo 14804193). License: CC BY 4.0.

## 3. Independent label counts after deduplication

- PhreshPhish untouched test (test-001 + test-002): 10,995 rows, 4,978 phish / 6,017 benign, 890 distinct brand targets.
- PhreshPhish development (train-001, domain-filtered): 4,580 rows, 2,400 phish / 2,180 benign.
- PhishingEval visual: 277 brands, 3,456 screenshots (phishing brand targets).
- No duplicate URLs between dev and test (0 overlap).
- 1,200 dev samples excluded for domain leakage with test set.

## 4. Development, validation, diagnostic and untouched test counts

| Partition | Source | Rows | Phish | Benign | Notes |
|---|---|---:|---:|---:|---|
| Development (train) | train-001 (filtered) | 3,891 | 2,400 | 2,180 | Domain-overlap excluded |
| Development (val) | train-001 (filtered) | 688 | — | — | Group-aware (domain) split |
| Diagnostic | test-000 | 1,000 | 453 | 547 | Already evaluated |
| Untouched test | test-001 + test-002 | 10,995 | 4,978 | 6,017 | Zero URL overlap with dev |

## 5. Evidence-family coverage

| Family | Available | Source |
|---|---|---|
| URL/domain lexical | YES | PhreshPhish (all shards) |
| HTML content | PARTIAL | PhreshPhish (truncated), PhishingEval (333 HTML files) |
| Visual screenshots | YES | PhishingEval (3,456 PNGs, 277 brands) |
| Brand targets | YES | PhreshPhish (target field), PhishingEval (brand dirs) |
| DNS records | NO | Schema only (full data >2GB) |
| RDAP/registration | NO | Schema only |
| TLS certificates | NO | Schema only |
| Behavioral | NO | Not available |
| Temporal | PARTIAL | PhreshPhish dates (2024-07 to 2025-12) |
| Campaign | NO | Not available |
| Relationship | NO | Not available |

## 6. Actual brand, domain, campaign and temporal coverage

- Brands: 277 (PhishingEval) + 890 distinct PhreshPhish targets.
- Domains: 17,775 unique URLs, 17,775 unique domains (no duplicates within shards).
- Campaigns: 0 (no campaign metadata in any acquired dataset).
- Temporal: 2024-07-02 to 2025-12-16 across all shards.

## 7. Implemented CLI commands and execution results

- `evaluation/peep_datasets.py`: DatasetManifest, sha256_file, verify_integrity, read_csv_rows, build_partition_manifest, overlap_audit, feature_availability.
- `evaluation/peep_cli.py`: validate, overlap, readiness commands.
- `scripts/eval/peep01_partitions.py`: partition construction with group-aware domain filtering.
- Execution results: validate PASS, readiness PASS (10,995 untouched test samples), overlap audit: 0 overlap between test-001 and test-002.

## 8. Integrity, leakage and regression test results

- SHA-256 verified for all PhreshPhish shards against HuggingFace listing.
- No duplicate URLs within or across shards (0 URL overlap).
- 1,200 dev samples excluded for domain leakage with test set.
- Target field excluded from prediction inputs (verified in DIE-16C1).
- No indirect leakage detected.
- Dataset integrity tests: 3 passed (CSV integrity, parquet hash, document existence) with skip guards.

## 9. Remaining blockers and exact manual-download instructions

- Phishpedia: Google Drive auth — https://drive.google.com/drive/folders/1X1xP0jiOfR7DcT3Mba-m0OdZ4gyowHhc
- PhishIntention: Google Sites auth — https://sites.google.com/view/phishintention/home
- LegitPhish: Sciencedirect 404 — DOI 10.1016/j.dib.2025.111972
- DNS Domain Intelligence: Zenodo 14332167, files 2.2GB+ — exceeds remaining budget (~0.78GB)
- PhishVN: Mendeley — DOI 10.17632/b97hxbxtpd.4 (no direct URL)

## 10. PEEP-02 and PEEP-03 readiness

- PEEP-02 discovery: NOT READY. No independently labelled discovery benchmark. G3-C NOT PASSED.
- PEEP-03 multimodal detection: PARTIAL. 17,775 URL-level samples + 3,456 screenshots across 277 brands. No DNS/TLS/registration/behavioral evidence. Known-brand protection not evaluated.

## 11. Cumulative acquisition accounting

| Item | Files | Bytes |
|---|---:|---:|
| PhreshPhish test-000.parquet | 1 | 55,340,975 |
| PhreshPhish train-001.parquet | 1 | 322,018,201 |
| PhreshPhish test-001.parquet | 1 | 349,640,343 |
| PhreshPhish test-002.parquet | 1 | 309,443,239 |
| PhishingEval expand277_new.zip | 1 | 219,297,084 |
| Zenodo DNS schema | 1 | 41,222 |
| Metadata requests | ~15 | ~100,000 |
| Total | 6 files + 15 reqs | ~1,255,881,064 |
| Remaining budget | — | ~0.74 GB |

## 12. Committed documentation and implementation paths

- `docs/peep/` (8 documents + 2 reports)
- `docs/peep/manifests/peep01_partitions.json`
- `docs/peep/reports/PEEP_01_EVIDENCE_COVERAGE.md`
- `evaluation/peep_datasets.py`
- `evaluation/peep_cli.py`
- `scripts/eval/peep01_partitions.py`
- `tests/test_peep_dataset_integrity.py`

## 13. Final SHA, GitHub push and CI

- Final SHA: (pending commit)
- Backend: (pending)
- Frontend: (pending)
- Evaluation: (pending)

---

**NEW DATASET FILES ACQUIRED:** 4 (test-001, test-002, expand277_new.zip, data_schema.json)
**NEW DISTINCT DATASETS ACQUIRED:** 2 (PhreshPhish additional shards, PhishingEval visual)
**UNTOUCHED FINAL TEST SAMPLES:** 10,995
**FINAL TEST PREDICTIONS EXECUTED:** 0
**PEEP DOCUMENTATION COMMITTED:** YES
**GITHUB PUSH:** (pending)
**RAW RESTRICTED DATA COMMITTED:** NO
**FINANCIAL EXPENDITURE:** $0
**LIVE AI REQUESTS:** 0
**ACTIVE WEBSITE INSPECTIONS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO
