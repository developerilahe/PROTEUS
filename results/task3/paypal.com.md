# Alternative discovery summary — paypal.com

- Input: `paypal.com`
- Brand tokens: paypal
- Owned domains excluded: paypal.com
- Generated: 2026-12-02T13:09:45+00:00
- Candidate rows after filtering/dedupe: **441**
- Observed hostnames represented: 527
- Distinct registrable domains represented: 405

## Source contribution

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive |
|---|---|---|---|---|---|---|---|
| crt.sh | error | 0 | 0 | 0 | 0 | 0 | 0 |
| subdomain.center | ok | 500 | 500 | 471 | 471 | 387 | 386 |
| urlscan.io | ok | 100 | 57 | 56 | 56 | 55 | 54 |

- crt.sh: error (ReadTimeout)

## Temporal split (certificate vs registration)

- Newly observed certificates: 33
- Newly registered domains: 25
- Both new: 19
- New certificate only: 14
- New registration only: 6
- Note: Certificate state uses the certificate notBefore date. Registration state uses an RDAP registration event or provider-derived domain age when available. A newly observed certificate is not a newly registered domain, and neither proves malicious intent.

## Baseline comparison

- Baseline: PROTEUS permutation generation (core.permutations.generate) (approved external: False)
- Baseline count: 278
- Alternative count: 441
- Overlap: 8
- Alternative-only: 433
- Baseline-only: 270
- Jaccard: 0.0113
- Alternative-only by source: {'subdomain.center': 379, 'urlscan.io': 55}

## Safeguards

- Reserved names excluded: 0
- Shared-infrastructure flagged: 28
- Brand-in-subdomain flagged: 85
- Sibling-TLD flagged: 22
- Ownership: UNKNOWN for every candidate; no ownership inventory was supplied
- No candidate contact: Discovered domains were not resolved, visited, screenshotted or fetched. Only provider endpoints were queried.
- Validation policy: Discovery sources are excluded from validation. OpenPhish, urlscan.io and CT observations cannot be reused as independent validation for the same finding.

## Top candidates (discovery only; not validated)

| Domain | Match | Sources | Certificate | Registration | Flags |
|---|---|---|---|---|---|
| accountverification-paypal-plus.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | RECENTLY_REGISTERED_DOMAIN | brand_composite_label |
| limitedsecure-paypal-page.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| mcafee-paypal-phcontact.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| online-paypal-casino-ohne-deutsche-lizenz.name | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | NEWLY_REGISTERED_DOMAIN | brand_composite_label |
| paypal-access-account-limited.co.uk | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-account-unlocked.cf | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-account.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-account.com.mx | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-activate.info | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-activation.uk | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-adssupport.ph | STRONG | urlscan.io | NEWLY_OBSERVED_CERTIFICATE | RECENTLY_REGISTERED_DOMAIN | brand_composite_label |
| paypal-aid.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-auth-service.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-authorisation.cf | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-backup.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-be.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-business.co | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-businesskrediet.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-byrecovery.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-cardcash.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-caseid2325.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-caseid29.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-caseid3604.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-caseid4768.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |
| paypal-caseid58296.com | STRONG | subdomain.center | UNKNOWN_CERTIFICATE_AGE | UNKNOWN_REGISTRATION_AGE | brand_composite_label |

Machine-readable output contains per-candidate provenance and source counts.
