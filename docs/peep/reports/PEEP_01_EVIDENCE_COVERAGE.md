# PEEP-01 Evidence Coverage Matrix

## PhreshPhish (URL-level, CC BY 4.0)
| Split | Rows | Phish | Benign | Targets | Date range |
|---|---:|---:|---:|---:|---|
| test-000 (diagnostic) | 1,000 | 453 | 547 | 157 | 2025-09-08 to 2025-12-16 |
| train-001 (development) | 5,780 | 2,596 | 3,184 | 159 | 2024-07-02 to 2025-09-08 |
| test-001 (untouched) | 5,236 | 2,349 | 2,887 | 417 | 2025-09-08 to 2025-12-16 |
| test-002 (untouched) | 5,759 | 2,629 | 3,130 | 473 | 2025-09-08 to 2025-12-16 |
| Total | 17,775 | 8,027 | 9,748 | — | — |

## PhishingEval (visual, from Zenodo 14804193)
- expand277_new.zip: 219,297,084 bytes, 277 brand directories, 3,456 screenshots (PNG), 333 HTML files, CC BY 4.0
- Brands: 277 (Amazon, PayPal, Google, Facebook, etc.)
- Evidence: screenshots, HTML (homepage/login), tfidf CSV per brand
- Status: Acquired and verified

## DNS Domain Intelligence (Zenodo 14332167)
- Schema only (41,222 bytes) — full datasets exceed 2GB budget
- Features: DNS records, RDAP, TLS, GeoIP for benign/phishing/malware domains
- Status: Schema acquired; full data blocked by size

## Phishpedia (GitHub)
- Repository accessible; test_sites contains 1 example site (empty files)
- No downloadable dataset archive
- Status: Blocked — no usable benchmark data

## PhishIntention (Google Sites)
- Authentication required
- Status: Blocked — manual download required

## LegitPhish (Sciencedirect)
- DOI 10.1016/j.dib.2025.111972 returns 404
- Status: Blocked

## PhishVN (Mendeley)
- DOI 10.17632/b97hxbxtpd.4 — no direct file URL without auth
- Status: Blocked

## Evidence Family Coverage
| Family | Available | Source |
|---|---|---|
| URL/domain lexical | YES | PhreshPhish (all shards) |
| HTML content | PARTIAL | PhreshPhish (truncated HTML), PhishingEval (333 HTML files) |
| Visual screenshots | YES | PhishingEval (3,456 PNGs, 277 brands) |
| Brand targets | YES | PhreshPhish (target field), PhishingEval (brand dirs) |
| DNS records | NO | Schema only (full data >2GB) |
| RDAP/registration | NO | Schema only |
| TLS certificates | NO | Schema only |
| Behavioral | NO | Not available |
| Temporal | PARTIAL | PhreshPhish dates (2024-07 to 2025-12) |
| Campaign | NO | Not available |
| Relationship | NO | Not available |

## Partition Summary
| Partition | Source | Rows | Phish | Benign | Notes |
|---|---|---:|---:|---:|---|
| Development (train) | train-001 (filtered) | 3,891 | 2,400 | 2,180 | Domain-overlap excluded |
| Development (val) | train-001 (filtered) | 688 | — | — | Group-aware split |
| Diagnostic | test-000 | 1,000 | 453 | 547 | Already evaluated |
| Untouched test | test-001 + test-002 | 10,995 | 4,978 | 6,017 | Zero URL overlap with dev |

## Cumulative Acquisition Accounting
| Item | Count | Bytes |
|---|---:|---:|
| PhreshPhish test-000.parquet | 1 file | 55,340,975 |
| PhreshPhish train-001.parquet | 1 file | 322,018,201 |
| PhreshPhish test-001.parquet | 1 file | 349,640,343 |
| PhreshPhish test-002.parquet | 1 file | 309,443,239 |
| PhishingEval expand277_new.zip | 1 file | 219,297,084 |
| Zenodo DNS schema | 1 file | 41,222 |
| HF/GitHub/Zenodo metadata | ~15 requests | ~100,000 |
| Total new transfers | 6 files + 15 requests | 1,255,780,? (approx) |
| Remaining budget | — | ~0.74 GB |

## PEEP-02 Discovery Readiness: NOT READY
No independently labelled discovery benchmark. G3-C NOT PASSED.
0 independent labels. Blocked by dataset availability.

## PEEP-03 Multimodal Detection Readiness: PARTIAL
PhreshPhish provides 17,775 URL-level samples with phish/benign labels.
PhishingEval provides 3,456 screenshots across 277 brands.
No DNS/TLS/registration/behavioral evidence available.
Known-brand protection not evaluated (leakage risk).
