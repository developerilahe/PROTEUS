# PEEP Dataset Registry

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
