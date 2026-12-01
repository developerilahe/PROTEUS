# DIE-07B — Collection Performance Report

**Baseline SHA:** `22fbef2cfa711437262931f07238cc51340b5944` (owner prefix `22fbef2c…`)
**Date:** 2026-11-29
**Status:** measurement report only; no code, test, CI, account or live-request change.

This report separates **measured controlled-synthetic results** from **unmeasured live/production performance**. All figures below are from `docs/intelligence/benchmarks/artifacts/die07b_performance.json`; none are inferred from source code alone.

## 1. Evidence classification

| Evidence class | Status | Basis |
|---|---|---|
| DIE-07B progressive/adapter/accounting benchmark | **MEASURED — CONTROLLED SYNTHETIC ONLY** | `die07b_performance.json`, `fixture_classification: SYNTHETIC_CONTROLLED_FIXTURES`, `network_policy: no_live_provider_or_dns_requests; deterministic controlled transports` |
| Durable reservation path | **EXERCISED — DISPOSABLE DB** | `database_identity_classification: DISPOSABLE_POSTGRESQL_VERIFIED_BY_CALLER`; per-scenario `durable_accounting: true` |
| DIE-07A offline adapter contract tests | VERIFIED (baseline) | `docs/validation/DIE_07A_IMPLEMENTATION_REPORT.md` |
| Live provider success/error rate and latency | **BLOCKED — 0 requests** | no owner authorization for an exact population |
| Production wall-clock / cache-hit / contention figures | **NOT MEASURED** | no deployed instrumentation |
| Empirical detection effectiveness (precision/recall/calibration) | **UNKNOWN** | no independent labels; never `0` |

## 2. Benchmark artifact

- Path: `docs/intelligence/benchmarks/artifacts/die07b_performance.json`
- SHA-256: `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C`
- Frozen input / config hash: `a01c5219b3ee66de952b427761af83593892f7bd6d3638157f7a01dd396d39fb`
- Artifact `implementation_sha`: `22fbef2cfa711437262931f07238cc51340b5944` (baseline prefix; changes are uncommitted at measurement)
- `request_accounting`: `ai_quota_requests: 0`, `credentials_read: 0`, `live_provider_requests: 0`, `provider_bodies_recorded: 0`
- Simulated primitive latencies (seconds, fixed, not measured network time): DNS 0.001, provider 0.004, PTR 0.001, RDAP 0.002, TLS 0.003.

## 3. Implemented bounds (design limits, not measurements)

- Per-request `BudgetLedger`: 24 DNS queries, 2 RDAP requests, 1 TLS connection, 4 PTR lookups, 4 provider requests. Collection levels BASIC 1 → DEEP_NATIVE 2 → PROVIDER 3 → WEBSITE 4; escalation requires a need signal, per-step permission and budget reservation.
- Freshness TTLs: DNS 300 s, registration 86,400 s, certificate 604,800 s; missing timestamps are recorded as `*_TIME_UNKNOWN`.
- Durable seed ceilings: WhoisJSON 20/minute, 1,000/day, 1,000/month, 20 per scan; IPinfo/IPinfo Lite 60/minute, 10,000/day, 100,000/month, 20 per scan plus optional organization fairness cap.
- Reservation statuses: `RESERVED`, `TRANSPORT_STARTED`, `SUCCESS`, `FAILED_UNCHARGED`, `UNCERTAIN`, `CANCELLED`, `CONFIRMED_UNCHARGED`; refund only on proven `CONFIRMED_UNCHARGED`.

## 4. Controlled benchmark results

Baseline profile: all progressive/provider flags false (experimental). Progressive profile: `progressive_native`, `extended_dns`, `native_tls`, `ipinfo` true (experimental). Wall/cpu seconds are measured in-process with fixed simulated primitive latencies; they are **not** production latency estimates.

| Scenario | Baseline wall s | Progressive wall s | Baseline levels | Progressive levels | Progressive calls / observations |
|---|---|---|---|---|---|
| single_candidate | 0.018156 | 0.057788 | BASIC ×1 | PROVIDER ×1 | dns 2, rdap 2, tls 2, ptr 1, provider 1, reservations 1 |
| eight_candidates | 0.147185 | 0.338881 | BASIC ×8 | PROVIDER ×8 | dns 16, rdap 16, tls 12, ptr 8, provider 8, reservations 8, deduped addresses 8; 4 × `TLS_CONNECTION_BUDGET` |
| multiple_ips_per_candidate | 0.082898 | 0.262650 | BASIC ×4 | PROVIDER ×4 | dns 8, rdap 8, tls 8, ptr 8, provider 8, reservations 12, deduped 8; `PTR_LOOKUP_BUDGET` |
| shared_ips_across_candidates | 0.168536 | 0.297149 | BASIC ×8 | PROVIDER ×8 | dns 16, rdap 16, tls 12, provider 2, reservations 16, cache hits 6, deduped 2; TLS/PTR budget reasons |
| rdap_failure | 0.084321 | 0.223561 | BASIC ×4 | PROVIDER ×4 | provider 4, reservations 4, partial_failures 4 (both profiles) |
| provider_timeout | 0.071513 | 0.184577 | BASIC ×4 | PROVIDER ×4 | provider 4, reservations 0 (finalized charged/uncertain), 4 × `PROVIDER_TIMEOUT` |
| quota_exhaustion | 0.221216 | 0.464122 | BASIC ×8 | PROVIDER ×8 | provider 0, reservations 0, `PROVIDER_QuotaDenied` + TLS budget reasons |
| cancellation_restart | 0.069909 | 0.118304 | BASIC ×2 | BASIC ×1, PROVIDER ×1 | provider 1, reservations 1, `CANCELLED_BEFORE_CANDIDATE_2` |
| concurrent_scans (4) | 0.257205 | 0.425839 | per-scan detail not emitted | per-scan detail not emitted | wall/cpu only |

Interpretation: progressive escalation does more bounded work and is slower in this synthetic harness; budgets and activation/quota gates visibly suppress or defer steps. No claim of detection improvement follows from these timings or call counts.

## 5. NOT MEASURED / UNKNOWN

| Metric | Status |
|---|---|
| Production latency and cache-hit rate | NOT MEASURED |
| Live provider error rate / response time | BLOCKED — 0 requests |
| Restart/replica quota correctness under real deployment | NOT MEASURED (controlled disposable DB only) |
| DIE-07B test results and CI | Offline suite 1,611 passed / 457 skipped; disposable-DB suite 2,060 passed / 5 skipped; CI verified on final SHA |
| Incremental coverage from providers | UNKNOWN — 113 matcher-relevant candidates not independently validated |
| Precision / recall / calibration | UNKNOWN — no labelled held-out set |

## 6. Interpretation limits

- Field coverage is not detection improvement; a populated ASN/country field does not demonstrate a true positive.
- D0/D1/D2 used different schedulers; they are not an equal-budget comparison and do not pass G4.
- `NO_THREAT_VERDICT` is not a benign verdict; provider no-match is not authoritative.
- No figure here authorizes provider activation, scoring tuning or a product claim.

## 7. Live validation — BLOCKED, 0 requests

All live provider validation is **BLOCKED with 0 requests**, pending one consolidated owner approval for the exact population. No provider is active; no quota was consumed.

## 8. Artifacts

See `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §7` for implementation source/test file hashes. DIE-07B metrics artifact: `die07b_performance.json`, SHA-256 `A4FB8DBDF54C2B8079D52D83C155B4B34D0F5F0AE05D007C9EA5DBF95EB0481C`.
