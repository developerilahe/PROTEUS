# DIE-07A — Native DNS, RDAP and TLS Improvements

**Status:** IMPLEMENTED · **Baseline:** `82f914d8…` · **Date:** 2026-11-29

## DNS (`core/enrichment/dns.py`, `core/enrichment/names.py`)

- Added `NativeDnsEnrichment` (a backward-compatible `DnsEnrichment` subclass)
  with CNAME, SOA, CAA, PTR, MTA-STS, TLS-RPT and BIMI fields, `cname_chain`,
  `observations`, `contradictions`, `answer_addresses`, and query/runtime
  counters. Existing A/AAAA/MX/NS/TXT/SPF/DMARC consumers are unchanged.
- `collect_native_dns()` performs bounded collection (11 base queries plus
  bounded CNAME traversal). `lookup_dns()` keeps the original six-query scan
  behaviour but now preserves CNAME/SOA metadata found in those answers. No
  query fan-out increase is enabled by default.
- Protocol semantics preserved: queried name/type, RCODE (NXDOMAIN, NODATA,
  SERVFAIL, REFUSED, TIMEOUT, TRUNCATED, MALFORMED), TTL, MX preference,
  CNAME targets/chain, SOA primary/serial/timing fields, resolver identity,
  UTC collection time. NODATA for one type is never NXDOMAIN for the entity.
- Email-security context extracted only from anchored TXT syntax at fixed
  policy names (`_dmarc`, `_mta-sts`, `_smtp-tlsrpt`). No DKIM-selector guessing
  or subdomain brute force.
- Bounds: 64 records/query, 256 chars/rdata, 16 KB response, 8-hop CNAME chain
  with loop detection, 24 queries/candidate, 4 concurrent queries, 8 s runtime,
  clamped timeouts. DNS answers are classified but always report
  `connection_permission="NOT_AUTHORIZED"`.
- Contradictory observations retain both values with source and timestamp.

## RDAP (`core/enrichment/rdap.py`)

- `DomainRegistrationEvidence`/`NetworkRegistrationEvidence` extend the legacy
  models: registrar name/handle/IANA ID, timezone-aware date objects with raw
  values preserved (date-only and assumed-UTC flagged, never truncated), all
  event types including last-changed, statuses, nameservers, DNSSEC/secureDNS,
  redactions, missing fields, source registry and collection time. Registrant
  and admin cards are never read.
- `RdapOutcome`/`RdapAttempt` distinguish authoritative not-found, bootstrap
  unavailable, unsupported TLD, rate limit, outage, access restriction,
  timeout, malformed response, missing field and redacted field. An unavailable
  RDAP service is never domain nonexistence.
- `compare_registration_dates()` classifies identical / date-only precision /
  timezone precision / contradictory while retaining both raw values
  (`resolved=False`). This addresses the reported one-day RDAP/WhoisJSON
  difference without inventing a resolution.
- IP evidence preserves network name, handle, range, country and source; ASN
  is never inferred from a network name.

## TLS (`core/enrichment/certificates.py`)

- `CertificateEvidence`/`TlsAttempt` add subject, serial, fingerprint,
  verification and hostname-verification outcomes, TLS version, cipher,
  chain only when actually supplied, collection time, and channel (live TLS /
  CT / provider-cached CT). No invented chain or fingerprint.
- Opt-in `collect_live_certificate()` applies the shared public-address policy
  (loopback only via explicit local-test override), verifies transport by
  default, and distinguishes expired, not-yet-valid, hostname mismatch,
  untrusted issuer, handshake failure, timeout and no-certificate. Failed
  verification is not a maliciousness claim.
- Fingerprint normalization and SAN canonicalization (ordering, duplicates,
  IDNA, wildcards) feed `reconcile_certificates()`, which flags conflicting
  SAN sets for the same DER fingerprint without choosing one. Live TLS, CT and
  provider-cached certificates remain distinct observation scopes.

## Verification

Offline controlled fixtures only; no live scanning. New/related suites:
13 DNS, 13 RDAP/TLS, plus regression suites (51 RDAP/TLS-related passes).
