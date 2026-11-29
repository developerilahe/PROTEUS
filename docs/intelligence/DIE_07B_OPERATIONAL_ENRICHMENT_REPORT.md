# DIE-07B — Operational Enrichment Report

**Baseline:** `22fbef2cfa711437262931f07238cc51340b5944` (owner prefix `22fbef2c…`) · **Date:** 2026-11-29
**Status:** status/report documentation only; no code, test, CI, account or live-request change.

DIE-07A delivered the enrichment foundation (default-disabled adapters, evidence projection, policy gates). DIE-07B makes that foundation operational: **progressive native collection**, **adapter integration into the real resolver/evidence paths**, and **durable quota** linkage. This report records what is actually present in the repository, with every unmeasured item named explicitly.

## 1. Actually verified operational path (DIE-07A baseline)

Read from `core/providers/orchestration.py`, `core/resolver.py`, `core/enrichment/*` and `core/exporters.py`:

1. `DynamicResolver(provider_enricher=...)` accepts an optional callback; default `None`. A configured credential alone never enables collection.
2. `IpinfoProviderEnricher` requires `enabled=True`, non-empty `owner_authorization` and (for live transport) `enable_live_transport=True`; caps addresses at 8.
3. `WhoisJsonFallbackEnricher` is default-disabled; RDAP stays primary; fallback occurs only on RDAP failure/unsupported, genuinely missing important fields, or a permitted corroboration request.
4. Provider labels flow through `_live_facts()`/`observations_from_enrichment()` into `project_infrastructure()` and DIE-03 observations; native registration values are never placed in `provider_labels`.
5. `core/providers/enforcement.py` checks eleven downstream operations against independent licence cells; identity is resolved from `provenance`/`license_ref`, never generic values.
6. Budgets unchanged: `LIVE_CAP = 8`, `IP_CAP = 4`, `LIVE_SCAN_BUDGET`, `LIVE_DOMAIN_BUDGET`, 2,000 generated / 8 request / 250 retained candidates.

## 2. Progressive collection

Baseline behavior (verified): native DNS collection has two distinct paths — `lookup_dns()` preserves the original six-query scan behavior, while `collect_native_dns()` performs bounded collection (11 base queries, bounded CNAME traversal, 64 records/query, 16 KB response, 8-hop chain, 24 queries/candidate, 4 concurrent queries, 8 s runtime) and is **not enabled in the default scan path**. RDAP distinguishes authoritative not-found from outage/unsupported; `compare_registration_dates()` retains both raw values. TLS adds fingerprint/serial/chain when actually supplied; `collect_live_certificate()` is opt-in and `reconcile_certificates()` preserves conflicting SAN sets.

DIE-07B behavior (re-read from `core/progressive.py` and `core/resolver.py`): a deterministic `ProgressivePolicy.select()` chooses among four **collection levels** — `BASIC` (1), `DEEP_NATIVE` (2), `PROVIDER` (3), `WEBSITE` (4). These are collection-depth labels, **not risk tiers**. Escalation requires a need signal (missing important evidence, stale evidence with explicit TTLs — DNS 300 s, registration 86,400 s, certificate 604,800 s — or degraded native DNS), a per-step permission, a budget reservation and, for provider/TLS steps, explicit authorization. `BudgetLedger` caps per request: 24 DNS queries, 2 RDAP requests, 1 TLS connection, 4 PTR lookups, 4 provider requests; `DynamicResolver._apply_progressive()` records every executed/skipped/denied/unavailable/deferred/budget-exhausted step in an explainable `CollectionDecision` and contains collector failures without dropping existing evidence. Without an injected policy the resolver keeps the exact DIE-07A basic path; no default query fan-out is enabled.

## 3. Adapter integration

Baseline: IPinfo Lite and WhoisJSON adapters are production-capable but default-disabled; DNSniffer commercial integration is disabled; WhoisFreaks is deferred (credits 0); Google Web Risk is excluded; ThreatFox, AbuseIPDB, OTX and SSLMate rights are unresolved. No adapter is described as active.

DIE-07B changes: `app.py` builds one `ProgressiveConfig` and `ProgressivePolicy` per process and a fresh `BudgetLedger` per scan/URL evaluation; `_build_provider_enricher()` constructs the optional IPinfo seam only when the IPinfo flag, a non-empty owner authorization and a true `quota_available()` decision are all present. Both IPinfo and WhoisJSON adapters now use a shared `AccountingSession` and a nine-condition `evaluate_activation()` gate; live transport additionally requires a verified policy permit, valid credential, durable backend, available budget, permitted target scope and secure transport. Every flag defaults to disabled and a credential on disk never activates collection.

## 4. Durable quota linkage

`migrations/versions/0012_provider_accounting.py` (revision `0012_provider_accounting`, down-revision `0011_domain_ownership`) adds the durable account-wide ledger described in `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §4.3`; `core/provider_accounting.py` supplies the synchronous `ProviderAccountant`. WhoisJSON `HttpTransport` now gates on `ACCOUNTING_AVAILABLE and durable_quota_confirmed` rather than the legacy `DURABLE_QUOTA_AVAILABLE=False` constant, but live transport still requires explicit owner conditions that were not supplied. **The migration has not been applied by documentation work; applied-revision status is NOT VERIFIED.** No live request was made.

## 5. Evidence rules carried forward

- Every correlation edge names the observations and sources that produced it; edges are association, never maliciousness.
- `PROVIDER_REPORTED` requires entity, observation time and collection time; unknown observation time stays `UNKNOWN`/`None`, never silently upgraded.
- `NO_THREAT_VERDICT` is not a benign verdict; reputation no-match never raises confidence or creates corroboration.
- Provider no-match is never an authoritative negative; conflicting values are preserved (`PRESERVED_BOTH`).
- Fixture/synthetic observations remain labelled and are never mixed with live evidence; cache/dedup preserves original observation time and source.
- External-AI forwarding of provider records is denied before prompt construction; benchmark publication of raw/derived provider data remains a separate unresolved activity.

## 6. Live validation — BLOCKED, 0 requests

No owner authorization for an exact population was supplied in DIE-07B. All live provider validation is **BLOCKED with 0 live requests**, pending **one consolidated approval request** covering exact population, provider, purpose, retention and display/export rights. No blocked provider is active. No key, account, purchase, sample download or quota consumption was made.

## 7. Acceptance outcomes and unmeasurable items

| Outcome | Status |
|---|---|
| Enrichment calls are injected and default-disabled | YES (baseline and DIE-07B source verified) |
| Native DNS/RDAP/TLS semantics preserved | YES (baseline and DIE-07B containment verified) |
| Downstream sinks independently policy-gated | YES (DIE-07A cells + DIE-07B `require_sink` call sites) |
| Durable restart-safe quota source implemented | YES — migration `0012_provider_accounting` and `core/provider_accounting.py` present; DB application NOT VERIFIED |
| Progressive collection staged behavior | IMPLEMENTED (deterministic `ProgressivePolicy`, per-request `BudgetLedger`); runtime timing NOT MEASURED |
| Adapter integration with nine-condition activation gate | IMPLEMENTED — DEFAULT DISABLED |
| Empirical detection effectiveness / precision / recall | UNKNOWN — no independent labels; not closed by DIE-07B |
| Independent discovery licensing and coverage gaps | OPEN — G3-B/C/G4 not passed |
| Live provider validation | BLOCKED — 0 requests |

## 8. Artifacts

See `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §7` for baseline and DIE-07B source/test file hashes. Controlled benchmark artifact: `docs/intelligence/benchmarks/artifacts/die07b_performance.json`, SHA-256 `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C` (`live_provider_requests: 0`); results are in `docs/intelligence/DIE_07B_COLLECTION_PERFORMANCE_REPORT.md §4`. Live/production performance remains NOT MEASURED.
