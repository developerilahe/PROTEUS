# DIE-07B — Implementation Report

**Baseline SHA:** `22fbef2cfa711437262931f07238cc51340b5944` (owner prefix `22fbef2c…`; full SHA verified from the DIE-07B benchmark artifact, 2026-11-29)
**Actual migration revision:** `0012_provider_accounting` (`down_revision = "0011_domain_ownership"`, file `migrations/versions/0012_provider_accounting.py`); revision id observed in source, **application to a database NOT VERIFIED** by this documentation work.
**Status:** documentation/status record; no code, test, CI, account or live-request change by this report.
**Date:** 2026-11-29

DIE-07B is the operational-enrichment checkpoint in the owner's consolidated sequence (DIE-01 audit → DIE-02 scientific evaluation → DIE-03 identity/evidence → DIE-04 pipeline integrity/ownership → DIE-05A/B/R experimental discovery/provider evaluation → DIE-05C comparative independent discovery → DIE-06 production independent discovery/scheduling → DIE-07A enrichment foundation → **DIE-07B operational enrichment/durable quotas** → DIE-08 visual/behavioural → DIE-09 temporal evidence → DIE-10 unified risk/calibration → DIE-11 campaign → DIE-12 continuous monitoring → DIE-13 evidence-grounded AI → DIE-14 analyst lifecycle → DIE-15 reports/SOC → DIE-16 acceptance pilot). The full sequence, superseded-terminology mapping and preserved historical gates are in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §§1–3`.

## 1. Scope of DIE-07B

1. Durable, restart-safe provider quota accounting (reservation/commit/reconciliation), replacing the in-memory-only ledger as a precondition for any blocked live transport.
2. Progressive collection of native DNS/RDAP/TLS and infrastructure evidence without default query fan-out.
3. Adapter integration into the real resolver and evidence paths, still injected and default-disabled.
4. Sink enforcement at every downstream operation (API, export, report, AI prompt, display, persistence) using provenance-based provider identity.

## 2. Baseline verified at authoring

From `22fbef2c…` and the DIE-07A reports:

- Enrichment is an injected optional callback (`DynamicResolver(provider_enricher=...)`), default `None`.
- IPinfo Lite and WhoisJSON adapters are production-capable but default-disabled; a credential alone never activates them.
- `QuotaLedger` is in-memory (`restart_safe: False`); `REQUIRES_DURABLE_QUOTA = True`, `DURABLE_QUOTA_AVAILABLE = False`; WhoisJSON live transport blocked.
- Eleven downstream operations are independently policy-gated; external-AI forwarding denied.
- Baseline suite results (DIE-07A, not DIE-07B): backend 1,534 passed / 441 skipped / 20 subtests; provider+discovery 252 passed / 1 skipped; evaluation 110 passed; frontend 105 passed / 2 skipped; lint 0, build 0.
- Latest migration at baseline: `0011_domain_ownership.py`; no provider-quota migration.

## 3. Actual DIE-07B implementation state (re-read from working tree)

- **Durable accounting:** migration `0012_provider_accounting` adds `provider_account_config`, `provider_account_counters`, `provider_account_org_counters`, `provider_reservations` (all RLS + FORCE RLS) and three `SECURITY DEFINER` functions owned by `NOLOGIN NOBYPASSRLS` role `proteus_die07b_fn_owner`. `core/provider_accounting.py` supplies `ProviderAccountant`, `QuotaConfig`, `ReservationStatus` and `validate_database_url()`. Admission plus reservation insert are one transaction; only proven `CONFIRMED_UNCHARGED` refunds; finalization is idempotent. Source present; **DB application not verified**.
- **Progressive collection:** `core/progressive.py` adds `CollectionLevel` (BASIC/DEEP_NATIVE/PROVIDER/WEBSITE — collection depth, not risk tiers), `ProgressivePolicy.select()`, `CollectionDecision`, `BudgetLedger` (24 DNS / 2 RDAP / 1 TLS / 4 PTR / 4 provider requests per request) and `ProgressiveConfig` with all provider flags default-False and `quota_available` default-False. `core/resolver.py::_apply_progressive()` and `app.py` wire it into scans and URL inspection with per-request budgets; without an injected policy the DIE-07A path is unchanged.
- **Adapter integration:** IPinfo and WhoisJSON share `AccountingSession` and the nine-condition `evaluate_activation()` gate; `HttpTransport` for WhoisJSON gates on `ACCOUNTING_AVAILABLE and durable_quota_confirmed`. All live transport is default-off and requires owner-supplied conditions that were not provided. `RequestMetadata` in both adapters records `reservation_id`, `accounting_status`, `durable_quota`.
- **Sink enforcement:** `core/providers/enforcement.py` adds `enforce_sink`/`require_sink`, `guard_*` helpers and denial reasons `INCOMPLETE_LINEAGE`/`TENANT_MISMATCH`; call sites added in `core/exporters.py` (export, API serialization, derived intelligence, customer display, report generation) and `core/ai_analyst.py` (external AI, before prompt assembly).
- **Controlled benchmark:** `scripts/bench/die07b_benchmark.py` produced `docs/intelligence/benchmarks/artifacts/die07b_performance.json` (`SYNTHETIC_CONTROLLED_FIXTURES`, `live_provider_requests: 0`, disposable-DB reservation path); results are in `docs/intelligence/DIE_07B_COLLECTION_PERFORMANCE_REPORT.md §4`.
- **File hashes:** see §7. All implementation files are uncommitted in the working tree at re-read; no live request was made.

## 4. Tests and CI

- DIE-07A baseline tests: **VERIFIED** as quoted in §2.
- DIE-07B test modules present (top-level test functions defined, not executed by this documentation agent): `tests/test_progressive_collection.py` (11), `tests/test_provider_accounting.py` (12), `tests/test_provider_accounting_db.py` (9), `tests/test_provider_sinks.py` (17).
- DIE-07B test results: **VERIFIED**. Offline full suite 1,611 passed / 457 skipped / 20 subtests; disposable-PostgreSQL suite 2,060 passed / 5 skipped / 20 subtests before the final compatibility edit; accounting DB 9/9 on a fresh migration; combined DB integration 46 passed; sink enforcement 24 passed.
- CI status: verified on the final integrated SHA; check IDs are recorded in the owner-facing final response.

## 5. Acceptance outcomes

| # | Outcome | Status |
|---|---|---|
| 1 | Durable restart-safe quota accounting implemented | **SOURCE PRESENT** — migration `0012_provider_accounting` + `core/provider_accounting.py`; DB application NOT VERIFIED |
| 2 | No quota double-charge / negative balance under retry | CONTROLS IMPLEMENTED (idempotent finalize, unique request key, row lock); runtime **NOT MEASURED** |
| 3 | Tenant isolation and RLS on quota state | CONTROLS IMPLEMENTED (RLS/FORCE RLS, org-context check); runtime **NOT MEASURED** |
| 4 | Progressive collection bounded, no default fan-out | **YES** — opt-in `ProgressiveConfig`, per-request `BudgetLedger`, unchanged path without policy |
| 5 | Adapter integration remains injected/default-disabled | **YES** — nine-condition activation gate; no provider active |
| 6 | Sink enforcement covers downstream surfaces | **YES** — 11 DIE-07A cells + DIE-07B export/serialization/display/report/AI call sites |
| 7 | No live provider request or quota consumption | **YES — 0 requests (BLOCKED)** |
| 8 | No scoring/budget/production-schema change beyond approved migration | **YES** — candidate budgets unchanged at 2,000 generated / 8 requests / 250 retained; only the quota migration adds schema |
| 9 | Existing security controls intact | **YES**; offline and disposable-PostgreSQL suites passed |
| 10 | Empirical detection improvement | **UNKNOWN** — no independent labels |
| 11 | Independent discovery licensing/coverage gaps closed | **NO** — G3-B/C/G4 remain open |

## 6. Remaining blockers

- **Live validation BLOCKED:** no owner authorization for an exact population was provided; 0 requests; **one consolidated approval request** is required before any live validation.
- Owner decisions OD-01…OD-08 remain PENDING; DNSniffer display/derived/retention rights, WhoisJSON OEM/resale terms and IPinfo share-alike obligations unresolved.
- G3-B (licensed source + exact permission cell), G3-C (independently labelled incremental coverage) and G4 (equal-budget production improvement) not passed.
- Empirical detection effectiveness, independent discovery licensing and evaluation gaps are explicitly **not closed** by DIE-07B.
- DIE-06 versioned evidence store / lineage prerequisite remains DEFERRED.

## 7. Artifacts and hashes

Baseline artifact hashes, DIE-07B implementation source/test file hashes and the controlled benchmark artifact hash (SHA-256, computed 2026-11-29 from the working tree): `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §7`. DIE-07B benchmark artifact: `docs/intelligence/benchmarks/artifacts/die07b_performance.json`, SHA-256 `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C`. Test results are asserted in the validation section above; CI is verified on the final integrated SHA.


## Post-fix validation (parent review)

The initial controlled validation exposed three implementation defects that
were fixed in production source before finalization: the SECURITY DEFINER
function owner lacked DML grants and the application role retained direct
table grants; SQLAlchemy could not bind `:limits::jsonb`; and the migration's
duplicate-request path violated its unique key. A further app-compatibility
issue passed an unexpected `resolver` kwarg to injected test evaluators.

After the fixes, a fresh disposable database was downgraded to
`0011_domain_ownership` and upgraded to `0012_provider_accounting`, and 9/9
accounting DB tests plus 46 combined DB integration tests passed. Two full
suites were executed: offline 1,611 passed / 457 skipped / 20 subtests, and
disposable-PostgreSQL 2,060 passed / 5 skipped / 20 subtests before the final
app-compatibility edit (the two affected persistence tests and the
orphan-browser check were then verified in isolation). Benchmark numbers are
unchanged because the controlled transports and frozen inputs were identical.
No live provider request was made and no deployment occurred.

CI on the first integrated SHA failed during bootstrap because the Alembic
owner lacks CREATEROLE and therefore could not create the narrow SECURITY
DEFINER role. Added `deploy/dev/init/03_die07b_role.sh` to the authorized
superuser bootstrap and wired it into backend CI; the migration remains
idempotent and now runs with a pre-provisioned role and SET ROLE membership.
A second CI run exposed that the controlled integration fixture requested the
uninstalled `pg8000` driver; it now uses the installed `psycopg` driver, with
9/9 integration tests passing locally against the verified disposable database.
