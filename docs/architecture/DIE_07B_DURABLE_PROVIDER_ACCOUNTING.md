# DIE-07B — Durable Provider Accounting Architecture

**Baseline:** `22fbef2cfa711437262931f07238cc51340b5944` (owner prefix `22fbef2c…`; full SHA verified from the DIE-07B benchmark artifact)
**Status (this document):** architecture and status record; no code, test, CI, account or live-request change is made by this document.
**Date:** 2026-11-29

DIE-07B is the operational-enrichment step after the DIE-07A enrichment foundation. Its accounting subject is the **quota ledger for provider requests**: reservations must survive process restart and replica replacement before any blocked live transport may be considered. This document records the consolidated checkpoint sequence, superseded terminology, preserved historical gates, and the actual accounting implementation observed in the repository.

## 1. Consolidated checkpoint sequence (owner-specified, exact)

The authoritative sequence is the one supplied by the owner for DIE-07B. It supersedes the shorter DIE-01…DIE-12 table in `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §2`, which is retained as a historical record (§3).

| # | Checkpoint | Owner-specified scope label |
|---|---|---|
| 1 | DIE-01 | audit |
| 2 | DIE-02 | scientific evaluation |
| 3 | DIE-03 | identity/evidence |
| 4 | DIE-04 | pipeline integrity/ownership |
| 5 | DIE-05A/B/R | experimental discovery/provider evaluation |
| 6 | DIE-05C | comparative independent discovery |
| 7 | DIE-06 | production independent discovery/scheduling |
| 8 | DIE-07A | enrichment foundation |
| 9 | DIE-07B | operational enrichment/durable quotas |
| 10 | DIE-08 | visual/behavioural |
| 11 | DIE-09 | temporal evidence |
| 12 | DIE-10 | unified risk/calibration |
| 13 | DIE-11 | campaign |
| 14 | DIE-12 | continuous monitoring |
| 15 | DIE-13 | evidence-grounded AI |
| 16 | DIE-14 | analyst lifecycle |
| 17 | DIE-15 | reports/SOC |
| 18 | DIE-16 | acceptance pilot |

No checkpoint in this sequence is authorized by this document. DIE-07B does not pass G3-B, G3-C or G4, and does not close the empirical detection-effectiveness or independent-discovery/licensing gaps.

## 2. Concise mapping of superseded terminology

| Earlier term (historical document) | Current term (§1) | Note |
|---|---|---|
| DIE-07 “correlation and dedup with source attribution” (roadmap §2) | DIE-07A + DIE-07B | Split into foundation and operational/durable-quota steps; the handoff remains documentation-only. |
| DIE-05BR “real-provider evaluation / licensing matrix” | DIE-05A/B/R | Retained as the provider-evaluation branch, not a new checkpoint. |
| DIE-05C “comparative real-data evaluation and source selection” | DIE-05C | Unchanged label; still not gated. |
| DIE-06 “production discovery architecture and intelligent scheduling” | DIE-06 | Unchanged label; still deferred. |
| DIE-08 “analyst decision lifecycle” (old roadmap §2) | DIE-14 | Old DIE-08 label is superseded; gap-register annotations already used DIE-08 for visual work. |
| DIE-09 “watchlist and stored scan/domain diff” (old roadmap §2) | DIE-12 (continuous monitoring) | Old DIE-09 was explicitly “not continuous monitoring until old DIE-11”. |
| DIE-10 “provenance-preserving investigation report” | DIE-15 (reports/SOC) | Reporting belongs to the later SOC step. |
| DIE-11 “minimal alerting and one opt-in connector” | DIE-12 (continuous monitoring) | Alerting alone did not complete the monitoring claim. |
| DIE-12 “design-partner pilot and promotion review” | DIE-16 (acceptance pilot) | Pilot/PMF review moved to the final checkpoint. |
| “Visual intelligence / brand DNA” (gap register DIE-08 annotations) | DIE-08 | Aligned with the owner's new DIE-08 label. |
| “Durable temporal evidence store” (gap register DIE-09 annotations) | DIE-09 | Aligned with the owner's new DIE-09 label. |
| “Dual scoring unification / calibration” (gap register scoring IDs) | DIE-10 | Unified risk/calibration. |
| “AI grounding / prompt injection” work | DIE-13 | Evidence-grounded AI. |
| “Analyst lifecycle” (old DIE-08) | DIE-14 | Explicit lifecycle checkpoint. |

## 3. Historical gate definitions (preserved verbatim, unchanged)

These definitions are retained from `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§2–3` and its decompositions. DIE-07B neither redefines nor passes them.

| Gate | Historical definition |
|---|---|
| G0 | “benchmark credible before any detection claim” (DIE-02). |
| G1 | “contract/lineage stable” (DIE-03). |
| G2 | “owner signs inventory and safety review” (DIE-04). |
| G3 | “licensed source and measured incremental coverage before any discovery claim” (DIE-05). |
| G3-A | “experimental readiness; no empirical effectiveness claim” (DIE-05A). |
| G3-B | “source/license approval” (DIE-05B). |
| G3-C | “incremental coverage measured with independent labels” (DIE-05C). |
| G4 | “equal-budget production improvement” (DIE-05 decomposition); the §2 row also states “lineage/idempotency verified”. Both historical wordings are preserved; the stricter reading applies. |
| G5 | “closed-loop UX” (DIE-08 historical). |
| G6 | “report acceptance” (DIE-10 historical). |
| G7 | “pilot PMF evidence before enterprise/continuous marketing or paid-provider expansion” (DIE-12 historical). |

## 4. Accounting model and invariants

### 4.1 Baseline (DIE-07A, verified at `82f914d8…` / `22fbef2c…`)

Read from `core/providers/whoisjson.py` and `core/providers/ipinfo.py`:

- `QuotaLedger` is explicitly **in-memory and shared**, not restart-safe; its `report()` emits `"scope": "shared_monthly_in_memory"` and `"restart_safe": False`.
- `REQUIRES_DURABLE_QUOTA = True`, `DURABLE_QUOTA_AVAILABLE = False`; `HttpTransport.__init__` refuses construction unless both durable quota availability and an explicit confirmation flag are true.
- WhoisJSON Basic-plan bounds are enforced: 1,000 requests/month shared, 20/minute, 3.1 s minimum interval, 3-hour cache, forced refresh (2×) disabled, lock-guarded reservation, `Remaining-Requests` reconciliation by minimum, stop-on-exhaustion, no hidden retries or refunds.
- IPinfo Lite uses conservative 20/scan and 60/minute caps; live transport requires `enabled=True`, non-empty `owner_authorization`, and `enable_live_transport=True` (`core/providers/orchestration.py`).
- No migration for provider quota existed in `migrations/versions/` at baseline (latest revision `0011_domain_ownership.py`).

### 4.2 DIE-07B target invariants

1. A reservation is durable and tenant-scoped before transport; it is not a process-local counter.
2. Reservation, commit, release and reconciliation are idempotent; a retry cannot double-charge or create a negative balance.
3. Row-level security and the existing `db_safety.py` boundary apply; no provider key, credential path or secret reaches the ledger.
4. A denied policy cell, unknown runtime mode or missing durable store fails closed — no transport is attempted.
5. Native collectors are unaffected; no scoring weight, budget (2,000 generated / 8 requests / 250 retained) or production schema outside the approved quota migration is changed by DIE-07B.
6. Live validation stays **BLOCKED with 0 requests** until one consolidated owner approval covering the exact population is granted (§6).

### 4.3 Actually implemented state (re-read from working tree, uncommitted)

**Migration revision:** `0012_provider_accounting` (`down_revision = "0011_domain_ownership"`), file `migrations/versions/0012_provider_accounting.py`.

- Four RLS-enabled, FORCE-RLS tables: `provider_account_config` (per-provider minute/day/month ceilings, per-scan and per-investigation caps, account daily ceiling, reconciled `reported_remaining`), `provider_account_counters` (minute/day/month attempted, charged, succeeded, failed, uncertain, cancelled, confirmed_uncharged, transport_started), `provider_account_org_counters` (additional fairness cap, never a replacement for the account allowance), and `provider_reservations` (status, `request_key_hash`, `duplicate_of`, proof fields, finalization/window timestamps).
- Three `SECURITY DEFINER` functions with pinned `search_path`, owned by a `NOLOGIN … NOBYPASSRLS` role `proteus_die07b_fn_owner`; the application role `proteus_app` receives `EXECUTE` only, `PUBLIC` is revoked. A cluster-wide `CREATE ON SCHEMA public` grant is temporary and revoked on exit. Functions: `reserve_provider_accounting(uuid, text, text, interval, text, boolean, timestamptz, jsonb)`, `finalize_provider_accounting(uuid, text, integer, boolean, boolean, text)`, `provider_accounting_report(text, uuid)`.
- Admission and reservation insert occur in one transaction; one row lock per credential serializes decisions for the account. Caller-supplied limits can only tighten database defaults. Cache hits and duplicate request keys are recorded with `debit = 0`; unknown/inconsistent Remaining-Requests tighten rather than loosen. Refunds occur only for explicit `CONFIRMED_UNCHARGED` with a transport-not-started proof; timeouts, parse failures, cancellation and worker death remain charged (`UNCERTAIN` unless proven otherwise). Finalization is idempotent and never refunds twice. Cross-tenant calls are denied by comparing `public.current_organization_id()`.
- Seeded conservative account-wide defaults: WhoisJSON 20/minute, 1,000/day, 1,000/month, 20 per scan; IPinfo/IPinfo Lite 60/minute, 10,000/day, 100,000/month, 20 per scan. No key, endpoint body or registrant data is stored.
- `core/provider_accounting.py` provides `ProviderAccountant` (synchronous SQLAlchemy facade), `QuotaConfig`, `ReservationStatus`, `Reservation`, and `validate_database_url()` (db_safety-equivalent: sync PostgreSQL driver only, localhost/127.0.0.1/::1, non-protected port, database `proteus`, role `proteus_app`, no external/Neon endpoint, no ambient owner credential read). Request keys are SHA-256 domain-separated digests.
- `core/providers/ipinfo.py` adds `AccountingSession` (single reserve → `TRANSPORT_STARTED` → terminal-status seam shared by both adapters), `ActivationDecision` and `evaluate_activation()` with nine `ACTIVATION_CONDITIONS` (explicit capability enablement, valid runtime classification, verified provider policy, explicit owner authorization, valid credential, durable backend available, request budget available, permitted target scope, secure transport). A live transport only accepts the real durable backend; if it is unavailable, `AccountingUnavailable` is raised before any transport is built. `core/providers/whoisjson.py` imports the same seam and uses it for WHOIS fallback; `HttpTransport` now gates on `ACCOUNTING_AVAILABLE and durable_quota_confirmed` (the legacy constant `DURABLE_QUOTA_AVAILABLE = False` remains defined but is no longer the live gate). `RequestMetadata` in both adapters carries `reservation_id`, `accounting_status` and `durable_quota`.
- **Live transport remains disabled by default.** All observed verification is offline/controlled; **0 live requests**. Activation requires owner-supplied conditions that were not supplied in DIE-07B, so no provider is active. The migration has not been applied to a database by this documentation work; applied-revision status is **NOT VERIFIED**.

## 5. Relationship to progressive collection, adapters and sinks

- **Progressive collection:** `core/progressive.py` adds `CollectionLevel` (BASIC=1, DEEP_NATIVE=2, PROVIDER=3, WEBSITE=4 — collection depth, not risk tiers), `ProgressivePolicy.select()` and an explainable `CollectionDecision` with disjoint executed/skipped/denied/unavailable/deferred/budget_exhausted buckets. `BudgetLedger` caps dns_queries 24, rdap_requests 2, tls_connections 1, ptr_lookups 4, provider_requests 4 per request; a fresh ledger is built per scan/URL evaluation in `app.py`. All provider flags and `PROTEUS_ENABLE_*` opt-ins default to False; `quota_available` defaults to `lambda: False`. `DynamicResolver._apply_progressive()` only merges native results into uncollected fields, preserves CNAME/IP ceilings, and contains every collector failure with an explicit reason code. With no injected `ProgressivePolicy`, the resolver keeps its exact DIE-07A path.
- **Adapter integration:** enrichment remains an injected, default-disabled callback (`DynamicResolver(provider_enricher=...)`). `app.py::_build_provider_enricher()` constructs it only when the IPinfo flag, a non-empty owner authorization and a true durable-quota decision are all present; a credential alone never activates a provider. The same resolver construction path is shared by scans and URL inspection.
- **Sink enforcement:** `core/providers/enforcement.py` keeps the eleven DIE-07A cells and adds `enforce_sink()`/`require_sink()` plus per-operation `guard_*` helpers, with new denial reasons `INCOMPLETE_LINEAGE` and `TENANT_MISMATCH`. `core/exporters.py` calls `require_sink` at CSV/JSON export, API serialization, derived-intelligence, customer-display (facts view) and report generation; `core/ai_analyst.py::explain_domain()` calls it for `EXTERNAL_AI` before prompt assembly. Identity is still resolved from provenance/licence metadata only. External-AI forwarding is denied by an explicit guard.

## 6. Live validation status — BLOCKED, 0 requests

No owner authorization for an exact live population was provided in DIE-07B. Therefore:

- All live provider validation is **BLOCKED**; **0 live requests** were made by DIE-07B documentation work.
- DNSniffer, WhoisJSON, IPinfo Lite, WhoisFreaks and all reputation/CT providers are **not active** and must not be described as active. WhoisFreaks remains deferred (credits 0); Google Web Risk remains excluded.
- One consolidated approval request covering the exact population, provider, purpose, retention and display rights must be submitted before any live validation; separate per-provider requests are not created here.

## 7. Artifact links and hashes

Baseline artifacts used as evidence (SHA-256, first 16 hex characters; computed 2026-11-29 from the working tree):

| Artifact | SHA-256 (prefix) |
|---|---|
| `docs/intelligence/benchmarks/artifacts/die07a_ipinfo_adapter_metrics.json` | `A4A0BCC7CF62373A` |
| `docs/intelligence/benchmarks/artifacts/die07a_whoisjson_adapter_metrics.json` | `299079F24388E8EE` |
| `docs/intelligence/benchmarks/artifacts/die05br_dnsniffer_results.json` | `D3DC83BF726C2DDE` |
| `docs/intelligence/benchmarks/artifacts/die05br_whoisjson_results.json` | `906E17D11ABA969E` |
| `docs/intelligence/benchmarks/artifacts/die05br_ipinfo_results.json` | `AA6F1D6C8A8DA4A6` |
| `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json` | `DD2C5DDD568D07BA` |

DIE-07B implementation files in the working tree at final re-read (SHA-256 prefixes, computed 2026-11-29; uncommitted and therefore subject to change on commit):

| File | SHA-256 (prefix) |
|---|---|
| `migrations/versions/0012_provider_accounting.py` | `8F53DA0BD270CBCB` |
| `core/provider_accounting.py` | `A46324FA99D24C06` |
| `core/progressive.py` | `B0C96CFC426DCC14` |
| `core/providers/ipinfo.py` | `D9C93936E24A3D8A` |
| `core/providers/whoisjson.py` | `45C58BCA63C65891` |
| `core/providers/orchestration.py` | `DBEA51D3B33DF1AC` |
| `core/providers/enforcement.py` | `58DC78A633E0EB5E` |
| `core/resolver.py` | `07FDE6F3550366CF` |
| `core/exporters.py` | `D9F8B1A93D464BA5` |
| `core/ai_analyst.py` | `4103C32665806CC2` |
| `app.py` | `5E170C9B896848F4` |
| `core/deployment.py` | `895E23CC52E9EA5E` |
| `scripts/bench/die07b_benchmark.py` | `A274E337F0184FE5` |
| `tests/test_progressive_collection.py` | `C57CF0E793C160E4` |
| `tests/test_provider_accounting.py` | `21B44BCCF590A1BD` |
| `tests/test_provider_accounting_db.py` | `3506C6A8F68DC59D` |
| `tests/test_provider_sinks.py` | `2E094DE20CABC328` |
| `tests/test_die07b_integration.py` | `D6E8DCBD38B21014` |
| `tests/test_provider_durable.py` | `E57AD63AD77CC7EF` |

DIE-07B controlled benchmark artifact: `docs/intelligence/benchmarks/artifacts/die07b_performance.json`, SHA-256 `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C` (`live_provider_requests: 0`, synthetic controlled fixtures). Fresh disposable-PostgreSQL verification: downgrade to 0011 then upgrade head succeeded and 9/9 provider accounting DB tests passed; 46 combined DB integration tests passed. CI is verified on the final integrated SHA.
