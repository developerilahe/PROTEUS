# DIE-07B — Provider Security Validation

**Baseline:** `22fbef2cfa711437262931f07238cc51340b5944` (owner prefix `22fbef2c…`) · **Date:** 2026-11-29
**Status:** validation record only; no code, test, CI, account or live request.

This document records the actual provider security controls observed in the repository and the DIE-07B sink-enforcement state. It is not an approval and does not pass any gate.

## 1. Verified control baseline (DIE-07A, read from source)

- `core/providers/policy.py` — typed registry keyed by (provider, capability). Unknown provider/capability/environment/operation denies; commercial-facing statuses (`RESEARCH_PERMITTED`, `RESTRICTED`, `UNRESOLVED`, `DEFERRED`) deny outside experimental enablement; `EXCLUDED` always denies. Conflicting conditions (`ATTRIBUTION_REQUIRED`, `QUOTA_LIMITS_APPLY`, `GDPR_PERSONAL_DATA`, `NO_OEM_RESALE`, `SHARE_ALIKE`, `AI_TRAINING_RESTRICTED`) are carried into permits.
- `core/providers/enforcement.py` — eleven downstream operations each map to one policy cell: external collection, response transformation, in-memory cache, persistent cache, PostgreSQL persistence, API serialization, customer display, report generation, export, external AI, derived intelligence. A collection grant implies no downstream grant. Explicit guard denies `EXTERNAL_AI` for all providers. Runtime classification accepts controlled test, internal research, development, staging (customer-facing) and commercial production; missing/invalid classification denies; a research caller cannot downgrade a production marker.
- Bypass resistance — provider identity is resolved from `source_metadata`/`provenance`, `provider_id`/`source_id`, `license_ref`/`license_reference` and `upstream_source`/`source`; generic values (registrar names, IP strings, ASN text) are never inspected. Conflicting identities, unresolved licence references and untraceable records fail closed.
- Transport — fixed HTTPS allowlists, TLS verification, explicit timeouts, response byte caps, parameter validation, no redirects, secret redaction, classified provider errors, cancellation; no credential in logs, reports, frontend code, errors, recorded URLs or test artifacts (`NoNetworkTransport` refuses before a URL/socket is built).
- Quota/interruption — lock-guarded reservation, no implicit wait or retry, `Remaining-Requests` reconciliation by minimum, stop-on-exhaustion; durable restart-safe accounting was unavailable, so WhoisJSON live transport was blocked.
- Personal data — WhoisJSON sanitizer discards registrant/contact/address keys; redaction markers are detected without retaining values; `NO_THREAT_VERDICT` is not a benign verdict.

Baseline test evidence (DIE-07A report): provider policy 9 passed, enforcement 7 passed (16 combined); IPinfo adapter 37 passed; WhoisJSON adapter 20 passed; end-to-end integration verified default-disabled, failure containment and unknown runtime modes; frontend 7 new tests, npm test 105 passed / 2 skipped, lint 0, build 0.

## 2. DIE-07B sink enforcement — re-read from source

- `core/providers/enforcement.py` keeps all eleven DIE-07A cells and adds `enforce_sink()` plus `require_sink()` (fail-closed wrapper) and per-operation `guard_*` helpers for every cell. Two new denial reasons: `INCOMPLETE_LINEAGE` (provider-labelled node with no licence lineage) and `TENANT_MISMATCH` (provider record tenant does not match the caller). A record with no provider identity/labels is ordinary first-party/fixture data and is not subject to provider checks; one denial blocks the whole sink. An absent runtime marker is treated as controlled local development, while an invalid or explicitly supplied classification fails closed.
- Bypass resistance is preserved: `provider_identity_views()` walks only a bounded set of nested nodes and reads only licence/provenance metadata keys (`provider_id`, `source_id`, `license_ref`, `attribution`, etc.), never generic values.
- `core/exporters.py` calls `require_sink` for EXPORT in `export_csv`/`export_json`, API_SERIALIZATION and DERIVED_INTELLIGENCE in `_finding_to_dict`, CUSTOMER_DISPLAY in `_facts_dict`, and REPORT_GENERATION in `generate_takedown_report` and `generate_misp_event`.
- `core/ai_analyst.py::explain_domain()` calls `require_sink(finding, EXTERNAL_AI, runtime_mode=..., tenant_id=...)` **before** prompt assembly; provider-labelled telemetry is not forwarded to an external model.
- `core/deployment.py` exposes explicit `PROTEUS_ENABLE_*` progressive opt-ins and `PROTEUS_PROVIDER_OWNER_AUTHORIZATION`; all default to disabled and no credential is read or validated by the flag helpers.
- Controlled-test modules are present: `tests/test_provider_sinks.py` (17 top-level test functions defined), `tests/test_provider_accounting.py` (12), `tests/test_provider_accounting_db.py` (9), `tests/test_progressive_collection.py` (11). Execution results: `test_provider_sinks.py` 24 passed; `test_provider_accounting.py` 18 passed; `test_provider_accounting_db.py` 9 passed on a fresh disposable database; `test_progressive_collection.py` 11 passed; combined integration 46 passed.

## 2a. Durable accounting security controls (DIE-07B)

- Admission and reservation insert are one transaction behind `SECURITY DEFINER` functions with pinned `search_path`, owned by `NOLOGIN NOBYPASSRLS` role `proteus_die07b_fn_owner`; app role has `EXECUTE` only (migration `0012_provider_accounting`).
- Four tables are RLS-enabled and FORCE-RLS; cross-tenant calls are denied. No plaintext key, provider body or registrant data is stored.
- `core/provider_accounting.py::validate_database_url()` rejects external/shared Neon endpoints, async drivers, protected ports, unexpected database names and non-app roles; no owner `.env` credential is read.
- `evaluate_activation()` requires all nine conditions before live transport; missing backend yields `AccountingUnavailable` before a transport is built. Reservations precede transport; unproven outcomes remain charged; only proven `CONFIRMED_UNCHARGED` refunds.

## 3. Provider status (not active)

| Provider | Status |
|---|---|
| DNSniffer | commercial integration disabled; display/derived/retention rights UNRESOLVED |
| WhoisJSON | adapter present, default-disabled; live transport BLOCKED pending durable quota |
| IPinfo Lite | adapter present, default-disabled; live transport requires owner authorization + explicit enablement |
| WhoisFreaks | DEFERRED, credits 0, offline replay only |
| Google Web Risk | EXCLUDED |
| VirusTotal / URLhaus | RESTRICTED, no commercial use |
| ThreatFox / AbuseIPDB / OTX / SSLMate | UNRESOLVED / research-only; no commercial execution |
| Native DNS / RDAP / TLS | permitted for granted cells; DNS answers remain `NOT_AUTHORIZED` |

No provider above is described as active.

## 4. Live validation — BLOCKED, 0 requests

No owner authorization for an exact population was provided in DIE-07B. All live provider validation is **BLOCKED with 0 live requests**, pending one consolidated approval request. No account, key issuance, credit spend, purchase, sample download, deployment or Neon access occurred. This is a security-validation record of offline controls only.

## 5. Unmeasurable / open items

- Empirical detection effectiveness: **UNKNOWN** (no independent labels); not closed by DIE-07B.
- Independent discovery licensing and coverage: **OPEN** (G3-B/C/G4 not passed).
- Owner decisions OD-01…OD-08: **PENDING**.
- Durable quota runtime correctness: **VERIFIED — CONTROLLED PRODUCTION PATH** on disposable PostgreSQL, including atomic concurrent reservations, restart persistence, cancellation, uncertain debits and cross-tenant denial. Replica behaviour remains NOT MEASURED.
- New DIE-07B sink-enforcement tests: **24 passed**, exercising real exporter, report and AI-context functions.
- Frontend sink call sites: unchanged by DIE-07B beyond the shared resolver construction in `app.py`; no new visual/behavioural feature (DIE-08).

## 6. Artifacts

Baseline and DIE-07B source/test file hashes: `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §7`. Controlled benchmark artifact: `docs/intelligence/benchmarks/artifacts/die07b_performance.json`, SHA-256 `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C` (`live_provider_requests: 0`).
