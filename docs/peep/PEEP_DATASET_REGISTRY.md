# PEEP Dataset Registry

## PEEP-04R-C-VISUAL Kaggle Phish360 screenshot mirror

Acquired the local Kaggle Phish360 distribution (`nguyenquocvuongit/phish360`):
10,748 metadata rows and 10,748 screenshots in two byte-equivalent directories.
Joined 7,976 of 7,977 official trainval rows by normalised URL and label;
7,971 images decoded, 5 corrupt, 1 exact duplicate group, 46 known phishing
brands. The 2,772 unmatched Kaggle rows were treated as publisher test and not
opened. Rights: academic/local research only; Kaggle licence was not separately
verified and owner academic access does not establish redistribution or
commercial permission. Raw screenshots, HTML and derived caches remain outside
Git. Counts, mirror check and provenance are in
`manifests/peep04r_visual_dataset_inventory.json`.

## PEEP-04R-E untouched acceptance cohort - PWD2016 sealed

Qualified a 2,200-record URL+HTML cohort (800 phishing / 1,400 legitimate) from
PWD2016 (30,000 rows, 1.16 GB), obtained from the almakhamreh
Multimodal-Phishing-Benchmarks mirror within the 3 GB transfer and 6 GB storage
ceilings. Filters: valid HTTP(S) URL, raw HTML >=500 bytes, text >=20 chars,
exact-URL and exact-HTML dedup, near-duplicate text (simhash <=3), one record per
registrable domain. Cross-source exclusions: phishing 42 exact URL, 1 exact HTML,
6 near-text and 83 domain matches; legitimate 1,389 domain matches. No per-record
collection timestamp or brand label is available; the dataset is from 2015-2016.
Academic research use is asserted by the source publication; no explicit dataset
licence was located. Raw HTML stays outside Git. The cohort is sealed, was not
featurized or scored, and zero acceptance predictions were executed. Counts and
hashes are in `manifests/peep04r_e_acceptance_eligibility.json`.

## PEEP-04R-D acceptance population access

Authorized URL+HTML acceptance opened two previously reserved populations after
the protocol was written: Phish360 publisher test (2,771 records) and the
PhreshPhish final benchmark (10,995 documented; 10,884 valid after 111 invalid
URLs). Labels were evaluation-only; no acceptance label, file/path, brand or
date entered the detector. Phish360 test membership came from the zip central
directory; PhreshPhish test-001/test-002 checksums matched their documented
values. CGO3's 1,121 acceptance records remain sealed. Screenshots remain
unavailable, so visual acceptance is deferred. Raw data and model weights stay
outside Git. Domain-qualified primary populations and all leakage exclusions are
recorded in `manifests/peep04r_d_leakage_audit.json` and
`manifests/peep04r_d_acceptance_results.json`.

## PEEP-04R-B/C Phish360 acquisition repair

The owner extracted `Phish360` to `C:\Users\hm\Downloads\phish360\Phish360`, but
the trainval sample subdirectories were empty and the 5.3 GB publisher zip is
AES-encrypted; no password was available. The official public Parquet files
`Phish360_phish.parquet` (137,932,113 bytes) and `Phish360_legit.parquet`
(500,062,998 bytes) were downloaded from the authors' linked folder (608 MB,
within the 1 GB allowance). Trainval was isolated using only opaque folder
prefixes from the zip central directory; the publisher test partition was not
read, extracted, predicted or featurized. Trainval: 7,977 records (3,060 phish /
4,917 legit), 7,966 usable HTML, 0 screenshots, 46 target brands. Raw data,
filtered Parquet, cache and model weights remain outside Git. Academic research
use only; no commercial deployment or raw-data redistribution is claimed.
Checksums and the full inventory are in `manifests/phish360_dataset_inventory.json`.

## PEEP-04-FINAL reuse and reference acquisition

Frozen internal-v2 PhreshPhish models and partitions are reused unchanged.
Five existing PhishingEval archive images were extracted for a pixel-reviewed
brand-recognition diagnostic; directory membership is not a phishing label.
Original third-party image rights remain unqualified; raw probes stay external.
Two Simple Icons references (PayPal/eBay), commit
`9a08d3fb5d045bbc204d01c17c866d2c64377610`, were acquired with CC0 collection
license text: four publisher HTTP requests,16,095 response bytes. Trademark
rights are separate. Source hashes, probe hashes and duplicate diagnostics are
in the FINAL delivery/visual manifests. HCD5 remains unlabelled; four attempted
identities yielded zero captured pages. Reserved acceptance remains sealed.

## PEEP-04 reuse and acquisitions

No new dataset acquired. Pinned PhreshPhish train-001 supplies 5,730 eligible
records (3,501 training / 970 selection-validation / 1,259 calibration).
Source labels and restricted HTML remain external; committed membership uses hashes.
One pinned MIT CLIP ONNX family and optional local dependencies are documented in
`manifests/peep04_acquisition_ledger.json`. Windows OCR is proprietary OS tooling.
Three generated synthetic logo controls establish execution only.
PhishingEval remains ineligible for binary visual classification or independent
legitimate-gallery claims. HCD5 remains unlabelled descriptive evidence.
Acceptance shards and CGO3 acceptance remain sealed.

## PEEP-03 benchmark eligibility (2026-12-03)

Verified safe/reusable: PhreshPhish train-001 (5,780 rows, embedded HTML),
test-000 diagnostic (1,000), PhishingEval archive (277 brand targets, 3,459
images, 333 archived HTML, 28 byte-duplicate images excluded), CGO3
development/validation partitions (membership recoverable; acceptance sealed),
and the HCD5 600-identity technical cohort. Sealed and stat-only: the 10,995
final-test parquet records and 1,121 CGO3 acceptance records; zero opened,
zero predictions. The original PEEP-01 split is unrecoverable without sealed
files, so the frozen `peep03-internal-v1` group-aware replacement split is
documented in `manifests/peep03_benchmark_eligibility.json`. Hashes, schemas,
label counts and leakage audit are recorded there; no raw restricted data is
committed. See `reports/PEEP_03_MULTIMODAL_DETECTION_REPORT.md`.

## PEEP-02-HCD4 acquisition (2026-12-02)

External restricted evidence: `../hcd4-research`; inventory `.retention.json`.
Provider data: at most 30 days from acquisition; WhoisDS snapshots: seven days.
Derived artifacts inherit earliest source deadlines. No raw identities in Git.
Three November 29–December 1 WhoisDS snapshots: 210,000 records, 209,938 unique
identities, five matches. DNSniffer/reverse WHOIS/OTX existing-data observations
join the retained HCD3 baseline into 3,648 matched identities. Source overlap and
permissions are documented in the HCD4 report and aggregate manifests.
Original 150-item review package preserved; supplemental 111 items unadjudicated.

## PEEP-02-HCD incremental observations (2026-12-02)

| Source | Permission | Actual acquisition | Evidence |
|---|---|---|---|
| DNSniffer public keyword API | Free public read-only, no key | 27 attempts, 25 successes, 652,068 bytes, 2,422 canonical observations | `manifests/peep02_hcd_acquisition.json` |
| DNSniffer retained responses | Lawfully retained replay | 1,150 observations, labelled replay | Same ledger |
| WhoisDS free domain-only NRD | Domain-only reuse, 7-day retention | Retained 2026-11-28 snapshot, 70,000 lines, 0 new downloads | Same ledger |

Raw responses are outside Git under the 30-day research policy. No registrant
personal data, no live website inspection and no provider credits were consumed.
Provider qualifications and restrictions are in
`manifests/peep02_hcd_provider_qualification.json`.

## CGO3 incremental acquisition (2026-12-01)

The historical entries below are preserved. CGO3 adds:

| Source | Version/permission | Actual acquisition | Evidence |
|---|---|---|---|
| Zenodo 8041387, Putra, Phishing Website Dataset | v1, CC BY 4.0 | 10,395 URL records and 86 brand definitions; 168,974,548 bytes | `manifests/peep02_cgo3_acquisition.json` |
| Zenodo 13330074, Hranicky et al. | CC BY 4.0 | Fixed 16 MB benign-data prefix; 958 complete records; partial trailing record unused | Same ledger |

Research storage/analysis/attributed derivatives are permitted by CC BY 4.0.
Raw data remains external under the 30-day local retention policy. Source 1 has
publisher website/brand labels, not independently verified malicious-registration
ownership; detailed annotation methodology is unspecified. Source 2 has
publisher VT-filtered benign labels, and range-only integrity verification.
No new production-source rights or brand-owner authorization is inferred.
Thirty minimal official-source profiles are separately frozen. Full receipts,
non-acquired-source blockers and previous acquisition deviations are retained.

## Acquired datasets

| ID | Name | Version | Rows | License | SHA-256 | Retention | Storage | Committed to Git |
|---|---|---|---|---|---|---|---|---|
| DS-001 | PhreshPhish test-000 | v1.0.1 | 1,000 (453 phish / 547 benign) | CC BY 4.0 | 9f39da27054a910c15168032756d5869da1fd36db012e192f5b0a3ae9f842021 | 30 days | Local (outside Git) | NO |
| DS-002 | CT bulk (Google Argon2026h2) | readonly | 5,400 entries / 10,542 hostnames | RFC 6962 §3 | 42c05c7e6f907679f6a9f8e8ca1078bc843501fe1bb1f6461f5cd61535f3dbba | 30 days | Local (outside Git) | NO |
| DS-003 | WhoisDS NRD (2026-11-28) | snapshot | 70,000 domains | Commercial reuse (domain-only) | F81C61C6F000D523858C74C2A736FFA1643D5B340E839389C9F314AA65ADAC14 | 7 days | Local (outside Git) | NO |
| DS-004 | DNSniffer responses | 26 responses | 577 domains / 1,148 FQDNs | Internal research only | (per-file) | source-dependent | Local (outside Git) | NO |
| DS-005 | PhreshPhish train-000 | v1.0.1 | ~168k rows (not acquired) | CC BY 4.0 | — | — | — | NOT ACQUIRED (budget) |
| DS-006 | Phish360 trainval (official Parquet repair) | official 2024-02-09 Parquet | 7,977 (3,060 phish / 4,917 legit) | Academic research; no redistribution | 023ffee0a2a5314074a9d61b9455a3f1bd96cee3964f75bf7b14f61a31b3cd4b | local research | Local (outside Git) | NO |

## Permissions matrix

| Source | Acquisition | Storage | Internal analysis | Derived results | Commercial | Redistribution | External AI |
|---|---|---|---|---|---|---|---|
| PhreshPhish | YES (research) | YES (local) | YES | YES (aggregate) | NO (CC BY 4.0 research) | NO | NO |
| CT logs | YES (RFC 6962) | YES (local) | YES | YES (aggregate) | UNVERIFIED | NO (no redistribution) | NO |
| WhoisDS | YES (free) | YES (7 days) | YES | YES (aggregate) | PARTIAL (domain-only) | NO | NO |
| DNSniffer | YES (existing) | YES | YES | YES (aggregate) | UNVERIFIED | NO | NO |
| Phish360 | YES (academic research) | YES (local) | YES | YES (aggregate) | NO | NO | NO |

## Retention

Default: maximum 30 days or shorter source-required period. Raw data never committed to Git. Derived artifacts committed only where permitted.
