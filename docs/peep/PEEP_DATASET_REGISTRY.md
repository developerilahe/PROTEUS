# PEEP Dataset Registry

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

## Permissions matrix

| Source | Acquisition | Storage | Internal analysis | Derived results | Commercial | Redistribution | External AI |
|---|---|---|---|---|---|---|---|
| PhreshPhish | YES (research) | YES (local) | YES | YES (aggregate) | NO (CC BY 4.0 research) | NO | NO |
| CT logs | YES (RFC 6962) | YES (local) | YES | YES (aggregate) | UNVERIFIED | NO (no redistribution) | NO |
| WhoisDS | YES (free) | YES (7 days) | YES | YES (aggregate) | PARTIAL (domain-only) | NO | NO |
| DNSniffer | YES (existing) | YES | YES | YES (aggregate) | UNVERIFIED | NO | NO |

## Retention

Default: maximum 30 days or shorter source-required period. Raw data never committed to Git. Derived artifacts committed only where permitted.
