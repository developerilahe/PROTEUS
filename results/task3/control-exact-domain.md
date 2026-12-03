# Alternative discovery summary — paypal.com

- Input: `paypal.com`
- Brand tokens: paypal
- Owned domains excluded: paypal.com
- Generated: 2026-12-02T13:17:13+00:00
- Candidate rows after filtering/dedupe: **4**
- Observed hostnames represented: 47
- Distinct registrable domains represented: 4

## Source contribution

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive |
|---|---|---|---|---|---|---|---|
| certspotter | ok | 100 | 649 | 47 | 47 | 4 | 4 |
| hackertarget | ok | 51 | 51 | 0 | 0 | 0 | 0 |


## Temporal split (certificate vs registration)

- Newly observed certificates: 0
- Newly registered domains: 0
- Both new: 0
- New certificate only: 0
- New registration only: 0
- Note: Certificate state uses the certificate notBefore date. Registration state uses an RDAP registration event or provider-derived domain age when available. A newly observed certificate is not a newly registered domain, and neither proves malicious intent.

## Baseline comparison

- Baseline: PROTEUS permutation generation (core.permutations.generate) (approved external: False)
- Baseline count: 278
- Alternative count: 4
- Overlap: 0
- Alternative-only: 4
- Baseline-only: 278
- Jaccard: 0.0
- Alternative-only by source: {'certspotter': 4}

## Safeguards

- Reserved names excluded: 0
- Shared-infrastructure flagged: 0
- Brand-in-subdomain flagged: 0
- Sibling-TLD flagged: 0
- Ownership: UNKNOWN for every candidate; no ownership inventory was supplied
- No candidate contact: Discovered domains were not resolved, visited, screenshotted or fetched. Only provider endpoints were queried.
- Validation policy: Discovery sources are excluded from validation. OpenPhish, urlscan.io and CT observations cannot be reused as independent validation for the same finding.

## Top candidates (discovery only; not validated)

| Domain | Match | Sources | Certificate | Registration | Flags |
|---|---|---|---|---|---|
| paypal-shopping.com | STRONG | certspotter | HISTORICAL_CERTIFICATE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypalinc.com | WEAK | certspotter | HISTORICAL_CERTIFICATE | UNKNOWN_REGISTRATION_AGE | brand_composite_label,weak_lexical_match |
| paypalcorp.com | WEAK | certspotter | HISTORICAL_CERTIFICATE | UNKNOWN_REGISTRATION_AGE | brand_composite_label,weak_lexical_match |
| paypalobjects.com | WEAK | certspotter | HISTORICAL_CERTIFICATE | UNKNOWN_REGISTRATION_AGE | brand_composite_label,weak_lexical_match |

Machine-readable output contains per-candidate provenance and source counts.
