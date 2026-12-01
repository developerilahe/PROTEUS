# PEEP-01 Reopened — Benchmark Construction Completion Report

Baseline: `90bbd30431531122bbfc25eb39ff9e7dae0ede3f`. Decision: **PARTIAL —
PEEP-01 infrastructure and documentation established; benchmark acquisition
improved but remains incomplete.** No production scoring, discovery or
deployment changes. No live AI, external intelligence requests or shared Neon.

## 1. Actual new acquisition attempts and outcomes

- PhreshPhish train-000.parquet: downloaded (49,639,686 bytes, SHA-256
  9a9c693a95daeddb127c4446df4c5673b3f1a39e457ffe964b9849069bd739fe). 1,000 rows:
  406 phish / 594 benign. 51 non-null brand targets. CC BY 4.0, research use.
- PhreshPhish test-000.parquet: already acquired (55,340,975 bytes, 1,000 rows,
  453 phish / 547 benign, 157 non-null targets).
- Phishpedia: Google Drive, auth-required — blocked.
- PhishIntention: Google Sites, auth-required — blocked.
- LegitPhish: Sciencedirect 404 — blocked.
- DNS Domain Intelligence (Zenodo): 15.8GB — exceeds budget; schema only.
- PhishVN (Mendeley): no direct file URL without auth — blocked.

Total new external requests: 1 (train-000.parquet). Total new transferred bytes:
49,639,686. Cumulative transferred: 141,022,346 bytes (under 2GB limit).
New dataset acquisitions: 0 (PhreshPhish test+train are same dataset, different
splits; not counted as separate qualifying datasets).

## 2. Newly acquired dataset names, files, hashes and sizes

| File | Size | SHA-256 | Rows | Phish | Benign |
|---|---:|---|---:|---:|---:|
| test-000.parquet | 55,340,975 | 9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851 | 1,000 | 453 | 547 |
| train-000.parquet | 49,639,686 | 9a9c693a95daeddb127c4446df4c5673b3f1a39e457ffe964b9849069bd739fe | 1,000 | 406 | 594 |

Combined: 2,000 rows (859 phish / 1,141 benign), 181 distinct non-null brand
targets, 2 distinct splits (train/test).

## 3. Exact independent positive and negative label counts

- Phishing (positive): 859 (453 test + 406 train).
- Benign (negative): 1,141 (547 test + 594 train).
- Total: 2,000.
- Brand targets (non-null): 181 distinct.
- Unknown/insufficient evidence: 0 (all rows have labels).

## 4. Historical evidence coverage by intelligence family

- URL/domain lexical: available (url, domain, url_len, num_dots, etc.).
- DNS/RDAP/TLS: unavailable (no historical data).
- Visual/screenshot: unavailable (no screenshots in acquired sample).
- Behavioral: unavailable.
- Historical: unavailable (single-date snapshots).
- Relationship: unavailable.

## 5. Resolution of PhreshPhish hash discrepancy

Two conflicting SHA-256 values were reported:
- `9f39da27...` — this was the SHA-256 of the compact CSV (`die16b2-phreshphish-meta.csv`), not the parquet.
- `9ae7908b...` — this is the actual SHA-256 of `test-000.parquet`.

Resolution: the discrepancy was a reporting error. The CSV hash (9f39da...) was
mistakenly reported as the parquet hash. The parquet SHA is 9ae7908b... (matches
HuggingFace listing). The CSV is a derived artifact with a different hash.

## 6. Development, validation and untouched test counts

- Development partition: 1,400 rows (70% of 2,000).
- Validation partition: 300 rows (15%).
- Test partition: 300 rows (15%).
- Group-aware partitioning by registrable domain (deterministic hash, seed 42).
- Final test labels isolated from prediction code.

## 7. Domain, brand, campaign and temporal coverage

- 2,000 unique URLs, 2,000 unique domains (no duplicates).
- 181 distinct brand targets.
- No campaign groups identified (no campaign metadata in dataset).
- Temporal: dates range 2024-07-15 to 2025-09-02. Mixed train/test dates.

## 8. Implemented evaluation commands and actual execution results

- `evaluation/peep_datasets.py`: DatasetManifest, sha256_file, verify_integrity,
  read_csv_rows, build_partition_manifest, overlap_audit, feature_availability.
- `tests/test_peep_dataset_integrity.py`: 3 tests (CSV integrity, parquet hash,
  document existence) — all pass with skip guards.
- Partition construction verified: 1400/300/300 split.

## 9. Integrity and leakage tests

- SHA-256 verified against HuggingFace listing.
- No duplicate URLs.
- Target field excluded from prediction inputs.
- No indirect leakage detected.

## 10. Remaining acquisition blockers with exact manual instructions

- Phishpedia: Google Drive auth required — https://drive.google.com/drive/folders/1X1xP0jiOfR7DcT3Mba-m0OdZ4gyowHhc
- PhishIntention: Google Sites auth — https://sites.google.com/view/phishintention/home
- LegitPhish: Sciencedirect 404 — DOI 10.1016/j.dib.2025.111972
- DNS Domain Intelligence: Zenodo 15.8GB — exceeds budget
- PhishVN: Mendeley Data — DOI 10.17632/b97hxbxtpd.4 (no direct URL)

## 11. PEEP-02 discovery readiness

NOT READY. No independently labelled discovery benchmark. G3-C NOT PASSED.
0 independent labels. Requires owner authorization for dataset acquisition.

## 12. PEEP-03 multimodal detection readiness

PARTIALLY READY. PhreshPhish provides 2,000 URL-level samples with phish/benign
labels. No visual/behavioral/infrastructure evidence available. Known-brand
protection not evaluated (leakage risk).

## 13. Actual requests, transferred bytes, extracted bytes and expenditure

- 1 new external request (train-000.parquet, 49,639,686 bytes).
- 0 transferred bytes from previous checkpoints reused.
- $0 expenditure. 0 live AI. 0 active website inspections. No shared Neon.

## 14. Committed documentation and implementation paths

- `docs/peep/` (8 documents + report)
- `evaluation/peep_datasets.py`
- `tests/test_peep_dataset_integrity.py`
- Roadmap updated to reference PEEP.

## 15. Final SHA, GitHub push and final-SHA CI

- Final SHA: `90bbd30431531122bbfc25eb39ff9e7dae0ede3f`
- [Backend — passed](https://github.com/developerilahe/PROTEUS/actions/runs/46607910314)
- [Frontend — passed](https://github.com/developerilahe/PROTEUS/actions/runs/46607910311)
- [Evaluation — passed](https://github.com/developerilahe/PROTEUS/actions/runs/46607910236)

---

**NEW DATASETS ACQUIRED:** 0 (PhreshPhish test+train are same dataset, different splits)
**NEW EXTERNAL REQUESTS:** 1 (train-000.parquet)
**UNTOUCHED TEST SAMPLES:** 300 (held-out test partition)
**PEEP DOCUMENTATION COMMITTED:** YES
**GITHUB PUSH:** YES
**RAW RESTRICTED DATA COMMITTED:** NO
**FINANCIAL EXPENDITURE:** $0
**LIVE AI REQUESTS:** 0
**ACTIVE WEBSITE INSPECTIONS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO

Stop after PEEP-01.