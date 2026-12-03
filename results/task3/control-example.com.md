# Alternative discovery summary — example.com

- Input: `example.com`
- Brand tokens: example
- Owned domains excluded: example.com
- Generated: 2026-12-02T12:55:30+00:00
- Candidate rows after filtering/dedupe: **155**
- Observed hostnames represented: 213
- Distinct registrable domains represented: 135

## Source contribution

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive |
|---|---|---|---|---|---|---|---|
| subdomain.center | ok | 500 | 500 | 213 | 213 | 155 | 155 |


## Temporal split (certificate vs registration)

- Newly observed certificates: 0
- Newly registered domains: 0
- Both new: 0
- New certificate only: 0
- New registration only: 0
- Note: Certificate state uses the certificate notBefore date. Registration state uses an RDAP registration event or provider-derived domain age when available. A newly observed certificate is not a newly registered domain, and neither proves malicious intent.

## Baseline comparison

- Baseline: PROTEUS permutation generation (core.permutations.generate) (approved external: False)
- Baseline count: 297
- Alternative count: 155
- Overlap: 2
- Alternative-only: 153
- Baseline-only: 295
- Jaccard: 0.0044
- Alternative-only by source: {'subdomain.center': 153}

## Safeguards

- Reserved names excluded: 1
- Shared-infrastructure flagged: 26
- Brand-in-subdomain flagged: 34
- Sibling-TLD flagged: 15
- Ownership: UNKNOWN for every candidate; no ownership inventory was supplied
- No candidate contact: Discovered domains were not resolved, visited, screenshotted or fetched. Only provider endpoints were queried.
- Validation policy: Discovery sources are excluded from validation. OpenPhish, urlscan.io and CT observations cannot be reused as independent validation for the same finding.

## Top candidates (discovery only; not validated)

| Domain | Match | Sources | Certificate | Registration | Flags |
|---|---|---|---|---|---|
| example.academy | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.blog | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.care | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.cloud | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.cm | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.com.tw | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.es | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.eu | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.fr | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.jp | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.kz | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.lv | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.om | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.pro | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example.ru | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | sibling_tld |
| example-1479763769.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-bran.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-companyu.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-ecommerce.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-email.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-example2g.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-hs.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-inc.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-infographics.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| example-int.co.uk | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |

Machine-readable output contains per-candidate provenance and source counts.
