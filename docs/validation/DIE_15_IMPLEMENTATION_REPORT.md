# DIE-15 — reporting, notifications and SOC integration

## Scope and boundary

Baseline: `520ab4a9a99bb91c977344bf6973e70429abd87e`. This is a controlled
application implementation, **not** a deployment, real-model quality assessment,
SIEM activation, paid service or production promotion. No live AI/provider request,
new provider request, shared Neon access, staging/production migration, deployment
or external delivery occurred.

## Implemented behavior

- Evidence-backed reports: bounded JSON, CSV, PDF and STIX outputs reuse the
  persisted-evidence permission and export gates in `core/exporters.py`.
  PDF is text/vector only (ReportLab, no HTML, assets, scripts or remote sources).
  STIX output is a local bundle of observed-data and provenance/uncertainty notes;
  no indicators of compromise are emitted and unconfirmed observations are not
  confirmed malicious.
- Security events: versioned `proteus.security-event/1` envelopes from permitted
  monitoring/case sources; separate creation, delivery, receipt and incident states;
  no uncalibrated-score-to-severity conversion; downstream incident creation is
  false.
- Integrations: tenant-scoped webhook/SIEM/SMTP settings; disabled by default; HMAC
  signed HTTPS webhooks with pinned address, no redirects, bounded payloads/timeouts;
  SMTP constrained to an explicit local allow-list; secrets write-only.
- Durable delivery: PostgreSQL outbox (migration `0018_soc_delivery`), atomic claims
  with `FOR UPDATE SKIP LOCKED`, fencing, leases, bounded retries with backoff/jitter,
  dedup by event+integration, pre-send rechecks, terminal failure/cancel semantics.

## Validation evidence

- Offline security/reporting contract tests: **25 passed** (signature binding,
  replay window, unsafe destinations, report bounds, permission denials, STIX parse).
- Disposable-database tests for the outbox: **3 passed** (claim/fencing/retry/revocation,
  report read, monitoring worker with retry and evidence retirement).
- Controlled local TLS delivery through a pinned `soc.example` receiver: **PASS**
  (autonomous end-to-end: real PROTEUS backend, real PostgreSQL outbox, real worker,
  real HTTPS receiver; signature verified=True, duplicate suppression PASS, retry recovery
  PASS, restart PASS; 1 transport attempt for 1 delivery; event payload 1,574 bytes;
  report renders JSON/CSV/PDF/STIX ~1-98 ms each, report load ~25 ms).
- Browser: after backend restart, BYOK was retained, configured and then revoked via
  the real UI; UI showed `Credential revoked` and `BYOK CREDENTIAL NOT CONFIGURED`; no AI
  request; fake secret absent from text. Integration settings rendered, secret
  replacement/authentication activation and delivery history worked against the real API.
- Frontend: **full node suite 152 tests (150 pass, 2 skips)**, TypeScript lint and
  production build **passed**.
- Evaluation CI on the baseline DIE-14B SHA: **passed** (`46478471739`).

## Complete integrated suites and final CI

- Final integrated Mode A: **2,130 passed**, 531 skipped, 20 subtests passed (exit 0).
- Final integrated Mode B: **2,616 passed**, 45 skipped, 20 subtests passed (exit 0).
- Frontend tests/lint/build and Evaluation CI passed on `520ab4a9` (backend/frontend CI also passed).
- These full suites predate the additive DIE-15 implementation and therefore need a
  final rerun on the final integrated DIE-15 SHA.

## Remaining limitations and readiness

- Full Mode A/B rerun, migration `0018` downgrade/re-upgrade, and final integrated
  regression remain outstanding on the final DIE-15 SHA.
- Post-restart BYOK browser revocation is now complete; the eight unshimmed relationship
  assertions and Windows subprocess-cleanup warning investigation remain tracked from
  DIE-14B.
- STIX compatibility is validated by local construction/parse only; no live SOC ingestion,
  vendor connector or MISP validation completed.
- Real-model quality, product effectiveness, notification delivery and deployment remain
  outside this controlled phase.

## Final owner-facing decision

DIE-15 implementation completed at the controlled level with signed-webhook delivery,
durable outbox, reporting formats and browser/security validation passing focused checks.
Release readiness, full final regression and final-SHA CI remain required before closure.
Stop conditions (no live AI, no new provider, no paid service, no shared Neon, no staging/
production migration, no deployment, no external delivery) were enforced.
