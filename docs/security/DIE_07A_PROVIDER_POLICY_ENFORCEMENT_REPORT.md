# DIE-07A — Provider Policy Enforcement Report

**Date:** 2026-11-29

## 1. Enforcement boundaries

`core/providers/enforcement.py` maps eleven downstream operations to separate
registry cells: external collection, response transformation, in-memory cache,
persistent cache, PostgreSQL persistence, API serialization, customer display,
report generation, export, external AI processing, derived intelligence. A
collection grant never implies a downstream grant. Unknown or prohibited
permissions deny the affected operation.

Provider identity is resolved from `provenance` and `license_ref` metadata, not
from generic values. Conflicting identities, unknown licence references and
untraceable records fail closed, so copying a provider value into a generic
field cannot bypass a restriction.

## 2. Runtime classification

`classify_runtime` accepts controlled test, internal research, development,
staging and commercial production. Missing or invalid classification denies.
Staging is customer-facing. A research caller cannot downgrade a production
marker. Research-only providers cannot silently activate in commercial modes.

## 3. Provider status

- WhoisFreaks: deferred; Google Web Risk: excluded.
- DNSniffer: commercial integration disabled; collection permissions unresolved.
- VirusTotal/URLhaus: restricted; ThreatFox/AbuseIPDB/OTX/SSLMate: unresolved;
  commercial execution denied unless exact permissions are established.
- Native DNS/RDAP/TLS collectors permitted for their granted cells.
- IPinfo Lite and WhoisJSON: adapter code present but default-disabled.

## 4. Quota and interruption safeguards

- IPinfo: capacity reserved before transport, attempted requests tracked
  separately from successful responses, conservative 20/scan and 60/min caps.
- WhoisJSON: 1,000/month shared ledger, 20/min, 3-hour cache dedup, forced
  refresh disabled, lock-guarded reservation, stop-on-exhaustion.
- Durable restart-safe accounting would require an unauthorized schema change;
  live WhoisJSON transport is blocked until that migration is approved. IPinfo
  live transport is blocked by `enabled=False` plus owner authorization.

## 5. Transport security

Fixed HTTPS allowlists, TLS verification, explicit timeouts, response byte
caps, parameter validation, no redirects, secret redaction, no uncontrolled
retries, classified provider errors, cancellation support. Only required
credentials are loaded; no key appears in logs, reports, frontend code, errors,
recorded URLs or test artifacts.

## 6. Frontend and AI

Frontend labels ASN organizations as network operators, countries as
provider-reported, and unavailable values as `NOT COLLECTED`; attribution is
shown where required. External AI forwarding of provider records is denied by
policy before prompt construction. AI text qualifies ownership, shared hosting
and historical evidence; no new AI features were added.
