# DIE-07A — Production Intelligence Enrichment Architecture

**Status:** IMPLEMENTED (provider capabilities default-disabled)
**Baseline:** `82f914d895e608715ec56871d137ba0d74357176`
**Date:** 2026-11-29

## 1. Actual orchestration sequence

The scan and URL-inspection paths keep using the existing `DynamicResolver` and
DIE-03 evidence contracts. No competing scan engine was created.

1. Canonical entity validation (`core/normalize.py`, `core/identity.py`).
2. Native DNS collection (`core/enrichment/dns.py`).
3. Native RDAP collection (`core/enrichment/rdap.py`).
4. Native TLS/CT collection (`core/enrichment/certificates.py`).
5. IP infrastructure collection (`core/enrichment/infrastructure.py`).
6. Evidence normalization (`core/intelligence/adapters.py`).
7. Missing-evidence evaluation (existing DIE-03 outcome mapping).
8. Policy-authorized conditional provider enrichment (injected, default-off).
9. Evidence reconciliation (conflicts preserved, never silently overwritten).
10. Infrastructure projection (`project_infrastructure`).
11. Existing assessment (`core/intel.py`).
12. Serialization and permitted persistence (`core/exporters.py`, app paths).
13. Frontend and permitted reports (`frontend/src/...`).

## 2. Provider seams, not provider activation

`DynamicResolver(provider_enricher=...)` accepts an optional callback. It is
`None` by default. `core/providers/orchestration.py` supplies:

- `IpinfoProviderEnricher` — default `enabled=False`; requires explicit
  `owner_authorization`; a configured `IPINFO_TOKEN` alone does not activate it.
- `WhoisJsonFallbackEnricher` — default `enabled=False`; RDAP remains primary.

Provider failure, policy denial, or a malformed response is caught and recorded
as unavailable evidence; it never creates a synthetic fallback or fails a scan.

## 3. Data-flow changes

- `DomainEnrichment` gained `provider_labels`, an IP-keyed mapping of explicit
  provider records. Native registration data is never placed in this mapping.
- `resolver._live_facts()` and `observations_from_enrichment()` pass
  `provider_labels` into `project_infrastructure()`, so provider values and
  their lineage reach both facts and DIE-03 observations.
- `core/providers/enforcement.py` enforces eleven distinct downstream
  operations against provider identity resolved from provenance/licence
  metadata, not from generic values.

## 4. Budgets and safety invariants

- Existing `LIVE_CAP = 8`, `IP_CAP = 4`, `LIVE_SCAN_BUDGET` and
  `LIVE_DOMAIN_BUDGET` are unchanged.
- Native DNS extended collection is a separate bounded function
  (`collect_native_dns`), not enabled in the default six-query scan path.
- Provider enrichers cap addresses at the investigation limit and deduplicate.
- No new provider is activated in deployed environments; no database schema
  change, no migration, no scoring weight change.

## 5. Known limitations

- Durable, restart-safe provider quota accounting requires a migration and was
  not authorized; WhoisJSON live transport therefore remains blocked.
- Empirical detection improvement is not demonstrated by field coverage alone.
- DNSniffer, WhoisFreaks and Google Web Risk remain inactive/excluded.
