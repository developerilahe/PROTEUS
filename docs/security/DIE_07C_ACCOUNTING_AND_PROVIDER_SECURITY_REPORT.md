# DIE-07C — Accounting and Provider Security Report

**Status:** documentation/status record only. No code, test, CI, account, credential, purchase, deployment or live request was made by this document.
**Repository baseline at writing:** `452529e557a3ee9b9881e88e2fec135aacbd1483` (current `HEAD`, 2026-11-29). **Date:** 2026-11-29.

This report restates the verified DIE-07B durable-accounting and provider-security controls, corrects stale status statements, and fixes the evidence boundary for post-fix claims. `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md §2` holds the current artifact hashes; neither report passes a gate.

## 1. Verified accounting controls (source + disposable DB)

- Migration `0012_provider_accounting` (`down_revision = 0011_domain_ownership`, current SHA-256 `0C0E8A528704AE479456F96D035AEDDE70A0BF475EEB1F46B83A2A786A01CC88`) adds four RLS/FORCE-RLS tables and three `SECURITY DEFINER` functions with pinned `search_path`, owned by `NOLOGIN … NOBYPASSRLS` role `proteus_die07b_fn_owner`; the app role has `EXECUTE` only and direct table grants are revoked. Admission and reservation insert are one transaction behind a row lock; duplicate keys create a separate zero-debit reservation with `duplicate_of`; only proven `CONFIRMED_UNCHARGED` with transport-not-started refunds; timeouts, cancellation and worker death stay charged; finalization is idempotent and aggregates counters across windows.
- `core/provider_accounting.py` (SHA-256 `A4A2042C8E4BF2CF6586D0BBAFD4DCA54EE420B9BBCBC6EB54010BEB272F5D0D`) binds JSON with `CAST(:limits AS jsonb)` and `validate_database_url()` rejects external/shared Neon endpoints, async drivers, protected ports, unexpected database names and non-app roles.
- Both adapters share `AccountingSession` and the nine-condition `evaluate_activation()` gate (capability enablement, runtime classification, verified policy, owner authorization, valid credential, durable backend, request budget, permitted target scope, secure transport). Reservation target keys are namespaced by organization and investigation. Every flag defaults to disabled; a credential on disk never activates collection.
- **Verification status:** migration **VERIFIED on disposable PostgreSQL** (downgrade to `0011_domain_ownership`, upgrade head, 9/9 DB tests, 46 combined DB tests). Replica / multi-worker correctness remains **NOT MEASURED**. Earlier “DB application NOT VERIFIED” statements in DIE-07B documents are stale.

## 2. Verified sink / transport controls

Eleven DIE-07A policy cells plus DIE-07B `enforce_sink`/`require_sink` and `guard_*` helpers cover external collection, transformation, caches, persistence, API serialization, customer display, reports, export, external AI and derived intelligence. New denial reasons: `INCOMPLETE_LINEAGE`, `TENANT_MISMATCH`. Call sites: `core/exporters.py` (CSV/JSON export, API serialization, derived intelligence, customer-display facts, MISP/takedown reports) and `core/ai_analyst.py::explain_domain()` (EXTERNAL_AI denied before prompt assembly). Identity is resolved only from provenance/licence metadata; generic registrar/IP/ASN strings are never inspected. Fixed HTTPS allowlists, TLS verification, timeouts, byte caps, no redirects and secret redaction are retained. No provider-labelled record is forwarded to an external model.

## 3. Post-fix evidence boundary

`docs/intelligence/benchmarks/artifacts/die07b_validation.json` (current SHA-256 `81BDC2FB141804C0812317ECD600909CC6B364182641E11AA6D11FD23F729349`) records `post_fix_resolution.status = RESOLVED_AFTER_PARENT_REVIEW` with these fixes: DML grants for the definer role and revocation of app direct grants; `CAST(:limits AS jsonb)`; zero-debit duplicate reservations; refunds rejected after transport start; cumulative counter aggregation; per-organization/investigation reservation keys; and the `app.py` injected-evaluator compatibility fix.

Clean post-fix measurements that may be cited: **9/9** accounting DB tests on a fresh disposable database, **46** combined DB integration tests, **2/2** persistence tests and **1/1** orphan-browser check in isolation. The **2,060 passed / 5 skipped / 3 failed** full DB suite run occurred **before** the app-compatibility fix; it is not a clean pass. CI on the first integrated SHA failed at bootstrap (Alembic owner lacked `CREATEROLE`); a later run exposed the missing `pg8000` fixture driver, corrected to `psycopg`, with 9/9 integration tests passing locally. No clean full post-fix CI result is recorded in the reviewed artifacts. Replica behaviour, production latency, live error rates and effectiveness remain **NOT MEASURED / UNKNOWN**.

## 4. Provider status — none active

| Provider | Status (not active) |
|---|---|
| DNSniffer | Commercial integration disabled; research/CT brand-conditioned use only; display, derived, redistribution and retention rights UNRESOLVED (OD-01). |
| WhoisJSON | Adapter present, default-disabled; Basic plan commercial use conditional; live transport requires owner authorization plus durable quota confirmation. |
| IPinfo Lite | Adapter present, default-disabled; CC BY-SA 4.0 attribution and resale/OEM consent conditions; requires explicit enablement. |
| WhoisFreaks | DEFERRED — credits 0, offline replay only. |
| Google Web Risk | EXCLUDED. |
| VirusTotal / URLhaus | RESTRICTED, research-only; no commercial execution. |
| ThreatFox / AbuseIPDB / OTX / SSLMate | UNRESOLVED / research-only; no commercial execution. |
| Native DNS / RDAP / TLS | Permitted for granted cells; DNS answers remain `NOT_AUTHORIZED`. |

No provider above is described as active. No key, account, credit, purchase, sample download, quota consumption or deployment was made.

## 5. Live validation — one consolidated approval request

**BLOCKED — 0 live requests** (`live_provider_http_requests`, `live_dns_queries`, `live_rdap_requests`, `live_tls_handshakes`, `ai_prompt_or_quota_requests`, `credentials_read`, `raw_provider_bodies_persisted` all 0 in `die07b_validation.json`). One consolidated owner approval is required, covering **exact population** (candidate count, domain/hostname identity layer, brand scope, window), **provider** (named service and exact endpoints/permission cell), **purpose** (bounded experiment vs evaluation and the decision supported), **retention** (raw-body location, TTL, deletion proof, normalized retention) and **display/export rights** (customer display, CSV/JSON/MISP export, reports, derived intelligence, benchmark publication, external AI). Unresolved rights remain blocked; silence is not approval.

## 6. Open gaps (not closed by DIE-07C)

## Final security addendum

Clean post-fix evidence supersedes the earlier caveat: regenerated
`die07c_clean_performance.json` / `die07c_clean_validation.json` report
**0 integrity errors**, **63 charged reservations**, **27.399 s** wall across
32 independent processes, with all 80 request outcomes reconciled to 74
reservation rows. `tests/test_die07c_accounting_clean.py` now passes **10/10**;
the duplicate-transport defect is closed in both adapters by inspecting the
reservation reason code before transport, so a duplicate key produces one
transport and one charge. Provider lineage now survives normalization into the
results DTO, persistence, frontend attribution and the Source provenance block;
the real-browser E2E passes all 15 checks. Policy enforcement gained four
fail-closed fixes (runtime omission, historical `past_ips`, provider labels in
normalized views, cache source alias) with 17 passing tests.

G3-B licensed source, G3-C independently labelled incremental coverage and G4 equal-budget production improvement remain not passed. Empirical detection effectiveness (precision/recall/calibration) is **UNKNOWN** — no independent labels; never reported as 0. Owner decisions OD-01…OD-08 and acquisition decisions B-01…B-15 remain PENDING. DIE-06 versioned evidence/lineage prerequisite remains DEFERRED.

Authoritative next order: **DIE-07C → DIE-05C → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. DIE-06 promotion is gated on licensing, independent labels and measured incremental value; no empirical discovery gap is closed here.
