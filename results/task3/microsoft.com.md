# Alternative discovery summary — microsoft.com

- Input: `microsoft.com`
- Brand tokens: microsoft
- Owned domains excluded: microsoft.com
- Generated: 2026-12-02T13:12:07+00:00
- Candidate rows after filtering/dedupe: **58**
- Observed hostnames represented: 533
- Distinct registrable domains represented: 54

## Source contribution

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive |
|---|---|---|---|---|---|---|---|
| crt.sh | error | 0 | 0 | 0 | 0 | 0 | 0 |
| subdomain.center | ok | 500 | 500 | 485 | 485 | 13 | 12 |
| urlscan.io | ok | 100 | 63 | 48 | 48 | 46 | 45 |

- crt.sh: error (ReadTimeout)

## Temporal split (certificate vs registration)

- Newly observed certificates: 34
- Newly registered domains: 24
- Both new: 22
- New certificate only: 12
- New registration only: 2
- Note: Certificate state uses the certificate notBefore date. Registration state uses an RDAP registration event or provider-derived domain age when available. A newly observed certificate is not a newly registered domain, and neither proves malicious intent.

## Baseline comparison

- Baseline: PROTEUS permutation generation (core.permutations.generate) (approved external: False)
- Baseline count: 329
- Alternative count: 58
- Overlap: 2
- Alternative-only: 56
- Baseline-only: 327
- Jaccard: 0.0052
- Alternative-only by source: {'subdomain.center': 11, 'urlscan.io': 46}

## Safeguards

- Reserved names excluded: 0
- Shared-infrastructure flagged: 8
- Brand-in-subdomain flagged: 11
- Sibling-TLD flagged: 1
- Ownership: UNKNOWN for every candidate; no ownership inventory was supplied
- No candidate contact: Discovered domains were not resolved, visited, screenshotted or fetched. Only provider endpoints were queried.
- Validation policy: Discovery sources are excluded from validation. OpenPhish, urlscan.io and CT observations cannot be reused as independent validation for the same finding.

## Top candidates (discovery only; not validated)

| Domain | Match | Sources | Certificate | Registration | Flags |
|---|---|---|---|---|---|
| microsoft-int.com | STRONG | subdomain.center,urlscan.io | NEWLY_OBSERVED_CERTIFICATE | ESTABLISHED_DOMAIN | brand_composite_label |
| 365-microsoft-helps.com | STRONG | urlscan.io | RECENT_CERTIFICATE | ESTABLISHED_DOMAIN | brand_composite_label |
| microsoft-365.cloud | STRONG | urlscan.io | UNKNOWN_CERTIFICATE_AGE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-bancogalicia-bankpro.ph | STRONG | urlscan.io | RECENT_CERTIFICATE | RECENTLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-bancogalicia.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | RECENTLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-com2110.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | RECENTLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode1020.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode1030.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode1050.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode1070.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode1080.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode730.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode740.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode750.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode760.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode780.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode820.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode830.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode840.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode850.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode860.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode880.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode900.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode910.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| microsoft-errorcode930.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |

Machine-readable output contains per-candidate provenance and source counts.
