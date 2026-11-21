# PROTEUS Stage 2B live validation record

Copy this blank record once per provider, subject and attempt. Record separate rows for IP RDAP and PTR even when invoked in one collector call. Use UTC and reference the actual network evidence. Leave unexecuted tests marked as such.

## Test identity and authorization

| Field | Entry |
|---|---|
| Test ID | |
| Provider or component | |
| Attempt / test category | |
| Test start time (ISO 8601 UTC) | |
| Observation time / PROTEUS `checked_at` (UTC, if present) | |
| Target hostname, registrable domain or IP | |
| Authorized URL/path, redirect or asset scope if applicable | |
| Authorization status and reference | Pending / Authorized / Out of scope. Record approver, scope and window by reference. |
| Operator / reviewer | |
| Repository commit and runner/image identifier | |
| Effective network policy and sandbox verification reference, if applicable | |

## Outcome and evidence

| Field | Entry |
|---|---|
| Expected request | Method and endpoint shape or DNS query type. Include no auth headers, tokens or credential-bearing URLs. |
| Request outcome | Completed / Timeout / Transport or TLS failure / Blocked / No request / Unknown. Explain briefly. |
| Provider response status | HTTP status, DNS RCODE, provider status or navigation outcome if observed. Use Unobserved or N/A when appropriate. |
| PROTEUS result status | `found` / `no_records` / `lookup_failed` / `source_unavailable` / `not_collected`. For inspection, use the actual observation status or blocked/error result. |
| Source / provenance | |
| Observation details | Minimal redacted values, timestamps, retry delay, and fresh or cached status. |
| Evidence reference | Private artifact ID/link and SHA-256 where applicable. For screenshots, include the approved reference ID and verification outcome. |
| Limitations and interpretation | Identify the lookup scope, timing, gaps and conclusions the observed response cannot support. |
| Validation disposition / follow-up owner | Pass / Fail / Blocked / Not run. |

Never record API keys, authorization headers, cookie values, credential identifiers derived from secrets, sensitive form contents, or screenshots with real credentials. Keep raw evidence private and use redacted excerpts in the report. Fixtures and mocked output can document offline checks only. A cached result does not establish that a fresh network request occurred.
