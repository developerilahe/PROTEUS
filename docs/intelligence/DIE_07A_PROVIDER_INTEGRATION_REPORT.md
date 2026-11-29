# DIE-07A — Provider Integration Report

**Status:** IMPLEMENTED, DISABLED BY DEFAULT · **Date:** 2026-11-29

## IPinfo Lite (`core/providers/ipinfo.py`)

- Production-capable adapter reusing experimental logic without importing
  `experiments.*`. Default `enabled=False`; a configured token never activates
  collection; live transport also requires explicit `enable_live_transport`
  and non-empty `owner_authorization`.
- Allowlisted `https://api.ipinfo.io/lite/{ip}` for canonical public IPv4/v6;
  TLS verification, strict timeouts, 200 KB response cap, one attempt,
  classified errors, cancellation, bounded cache/dedup.
- Fields kept: `asn`, `as_name`, `as_domain`, `country_code`, `country`,
  `continent_code`, `continent`. Returned IP must equal the requested canonical
  IP. City, coordinates, VPN/proxy, hosting/residential and abuse fields are
  discarded and never inferred.
- Provenance keeps `observed_at=None` distinct from collection time, with
  `license_ref=ipinfo-lite-cc-by-sa-4.0`, attribution text, cache lineage and
  freshness uncertainty.
- Conservative caps: 20 requests/scan, 60/minute (Lite advertises unlimited).
- `core/providers/orchestration.py` exposes `IpinfoProviderEnricher`, injected
  into the resolver. Verified end to end with controlled transports.

## WhoisJSON (`core/providers/whoisjson.py`)

- Conditional fallback adapter; native RDAP stays primary. Three capabilities:
  WHOIS fallback, conditional DNS enrichment, certificate fallback disabled by
  default. No subdomain enumeration, reverse WHOIS, email intelligence or
  monitoring.
- Fallback only on RDAP failure/unsupported, genuinely missing important
  registration fields, or explicitly permitted corroboration. Conflicts are
  preserved (`PRESERVED_BOTH`); native values are never silently overwritten.
- DNS limitations remain explicit: TTL absent, provider cache, unknown original
  observation time, NXDOMAIN/NODATA not reliably distinguished — provider
  no-match is never an authoritative negative.
- Basic-plan accounting: 1,000 requests/month shared, 20/min, three-hour
  cache, forced refresh (2x) disabled, lock-guarded reservation, cache/dedup,
  `Remaining-Requests` reconciliation, stop-on-exhaustion, no hidden retries.
- `requires_durable_quota=True` while `durable_quota_available=False` blocks
  live transport. No migration was authorized, so live WhoisJSON transport is
  blocked by design in DIE-07A.

## Governance

- Provider identity is resolved from provenance/licence metadata; conflicting
  identities and unknown licence refs fail closed. Copying a provider value
  into a generic field does not bypass a restriction.
- Runtime modes: controlled test, internal research, development, staging,
  commercial production. Missing/invalid classification denies restricted
  collection. WhoisFreaks stays deferred, Google Web Risk excluded, DNSniffer
  commercial integration disabled.

## New live provider requests: 0

All verification used controlled transports, synthetic fixtures and previously
acquired evidence. No DNSniffer, WhoisJSON, IPinfo or WhoisFreaks quota was
consumed.
