# DIE-07A — Evidence Projection Matrix

**Date:** 2026-11-29

## 1. Infrastructure field separation

| Concept | Field(s) | Rule |
|---|---|---|
| IP address / version | `ip`, `ip_version` | Canonical public literal only |
| Network registration name | `network_registration_name` | RDAP network name; never ASN org |
| Network registration handle | `network_registration_handle` | Never converted into an ASN |
| Network registration range | `network_registration_range` | Only when genuinely supplied |
| Network registration country | `network_registration_country` | Registration metadata, not server location |
| Network registration organization | `network_registration_org` | Only when actually observed |
| Autonomous system number | `asn` | Provider-reported or explicit integration only |
| ASN organization / operator | `asn_org` | Provider-reported; never website owner |
| ASN-associated domain | `asn_domain` | Provider-reported |
| Provider-reported IP country | `provider_country`, `provider_country_code` | Labelled as provider-reported |
| Provider-reported continent | `provider_continent` | Labelled as provider-reported |
| PTR records | `ptr_records` | Collected-only |
| Source / provenance | `source`, `provider_*`, `license_ref`, `attribution` | Survives normalization and projections |
| Observation vs collection time | `provider_observed_at`, `provider_collected_at` | Unknown observation time stays `None` |

## 2. Defects corrected

- `ASN-ALWAYS-NONE` — `asn` is now populated from explicit provider labels only.
- `ASN-ORG-MISLABEL` — RDAP network names remain in registration fields;
  `intel.py`, `ai_analyst.py` and `exporters.py` use a shared facts view.
- `COUNTRY-AS-GEO` — registration/provider country is never presented as
  physical hosting location.
- `NO-OBSERVATION-TIME` — `observed_at=None` is preserved; collection time is
  never relabelled as a provider observation.
- `NO-ATTRIBUTION` — IPinfo Lite licence and attribution propagate through the
  projection into facts and consumer text.
- `IPINFO-NO-CLIENT` — a production-capable adapter now exists (default-off).

## 3. Legacy compatibility

Existing `asn`, `asn_org` and `country` fields remain readable. Legacy values
derived from RDAP registration data are marked unverified/semantically
ambiguous; no historical stored evidence is rewritten. Unmarshal of historical
records remains backward compatible.

## 4. Conflict semantics

Provider and registration observations are separate. Differing values are
retained, not reconciled into a single fact. Different semantic fields are not
automatically conflicts (for example network name versus ASN operator).

## 5. Evidence contract

`observations_from_enrichment()` now forwards `provider_labels` into
`project_infrastructure()`, so IP-scoped DIE-03 observations are generated from
the same collected-only projection used by the resolver and URL inspection.
No second evidence schema was introduced.
