# DIE-07C — Operational Closure Report

**Status:** documentation/status reconciliation only. No code, test, CI, account, credential, purchase, deployment or live request was made by this document.
**Repository baseline at writing:** `452529e557a3ee9b9881e88e2fec135aacbd1483` (current `HEAD`, 2026-11-29). **Date:** 2026-11-29.
**Authority:** this report and `docs/security/DIE_07C_ACCOUNTING_AND_PROVIDER_SECURITY_REPORT.md` correct stale DIE-07B prose. Historical DIE-07B documents are preserved as written; where they conflict, the JSON artifacts and the hashes recorded below are authoritative.

## 1. Closure outcome

DIE-07B operational enrichment is **documentationally closed**: source, controlled benchmark and disposable-database verification were reviewed. No promotion gate passes. Live validation remains **BLOCKED — 0 live requests**; no blocked provider is active. Empirical detection effectiveness, independent discovery licensing and evaluation gaps remain **OPEN**. G3-B, G3-C and G4 are **NOT PASSED**.

## 2. Artifact inventory — current SHA-256 (computed 2026-11-29 from the working tree)

| Artifact | Current SHA-256 | Notes |
|---|---|---|
| `docs/intelligence/benchmarks/artifacts/die07b_performance.json` | `9C0D0FFFF169563FEA4749D48B6ED81CDB8475265495B7812E66AA8DB684FAED` | 10 scenarios × 2 profiles; `live_provider_requests: 0` |
| `docs/intelligence/benchmarks/artifacts/die07b_validation.json` | `81BDC2FB141804C0812317ECD600909CC6B364182641E11AA6D11FD23F729349` | post-fix resolution and measured verification record |
| `migrations/versions/0012_provider_accounting.py` | `0C0E8A528704AE479456F96D035AEDDE70A0BF475EEB1F46B83A2A786A01CC88` | committed fix differs from earlier uncommitted hash |
| `core/provider_accounting.py` | `A4A2042C8E4BF2CF6586D0BBAFD4DCA54EE420B9BBCBC6EB54010BEB272F5D0D` | ditto |
| `core/providers/ipinfo.py` | `40159A11120799C7C158E18D612C5C4FB637A9BF069A9D1AD8F458CEADAD01C1` | ditto |
| `core/providers/whoisjson.py` | `5325FE6C4FEC1401EAC10B1B85419A835D90247B2EB2D7AD0D524D42D9EB4288` | ditto |
| `app.py` | `A935BD419CFBD7A6DB1EB51AC6FC0DE5686086B6CC5312086B1B52108BF3949C` | ditto |
| `scripts/bench/die07b_benchmark.py` | `50F6425CD5B8E6B8E3598613D6E7055297AD7D491406DD3EA1882F3157F14003` | `execution_sha256` in artifacts still names the earlier harness |
| `tests/test_provider_accounting_db.py` | `0A3B71B80B22FAA426EA7D358AF907EAA022DCD2B9535AAA71047E74C427369E` | ditto |
| `tests/test_die07b_integration.py` | `5C275D9CA6C90F573382967B81F0D8BBED2F85CD868E29536FE64530E9798E03` | ditto |

Unchanged prefixes from `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §7` (`core/progressive.py` `B0C96CFC…`, `core/providers/orchestration.py` `DBEA51D3…`, `core/providers/enforcement.py` `58DC78A6…`, `core/resolver.py` `07FDE6F3…`, `core/exporters.py` `D9F8B1A9…`, `core/ai_analyst.py` `4103C326…`, `core/deployment.py` `895E23CC…`, `tests/test_progressive_collection.py` `C57CF0E7…`, `tests/test_provider_accounting.py` `21B44BCC…`, `tests/test_provider_sinks.py` `2E094DE2…`, `tests/test_provider_durable.py` `E57AD63A…`) still match; the changed files above do not. Hashes are evidence of state, not a gate pass.

## 3. Discrepancies corrected

| # | Stale claim | Correction |
|---|---|---|
| 1 | DIE-07B reports quote benchmark wall times that do not match the artifact (e.g. `single_candidate` 0.018156 / 0.057788 s). | JSON artifact is authoritative. Section 4 below uses its values throughout. |
| 2 | “Ten scenarios” vs a nine-row markdown table. | Artifact contains **10** named scenarios; the markdown table omitted `dns_timeout`. `die07b_validation.json` outcome 5 (“10 scenarios × 2 profiles”) is consistent with the artifact. |
| 3 | `implementation_sha: 22fbef2cfa711437262931f07238cc51340b5944` in both artifacts, described as the implementation SHA in reports. | That value is the **pre-DIE-07B baseline commit**, not the implementation SHA. DIE-07C documentation baseline / reviewed committed implementation is `452529e557a3…`. The artifacts do not record an independent implementation SHA; module hashes in `die07b_validation.json` were taken from an earlier uncommitted tree. |
| 4 | Three different hashes for `die07b_performance.json`: `A4FB8DBD…` in DIE-07B prose, `94B38F7A…` in `die07b_validation.json::owned_file_sha256`, and the current file. | Current SHA-256 is `9C0D0FFF…` (§2). The earlier two are historical/stale; no new measurement is implied by the hash change. |
| 5 | “Migration 0012 applied-revision status NOT VERIFIED” in DIE-07B operational/architecture/implementation reports. | **VERIFIED on disposable PostgreSQL** (mode B, loopback, no Neon): downgrade to `0011_domain_ownership` then upgrade head succeeded; 9/9 provider-accounting DB tests and 46 combined DB integration tests passed. Replica/multi-worker behaviour remains NOT MEASURED. |
| 6 | Pre-fix defects described as resolved on the basis of the old suite numbers. | Only the clean post-fix artifact (`die07b_validation.json::post_fix_resolution`, §5) is cited. The 2,060 passed / 5 skipped / 3 failed full DB run preceded the app-compatibility fix; it is **not** a clean pass. No clean full post-fix CI result was located in the reviewed artifacts. |
| 7 | DIE-05B Stage 1 described as “IN PROGRESS / acceptance PENDING final SHA” in the roadmap. | Updated only where factually supported (final SHA `6526d1fb…`, suites, equivalence); no G3-A/G3-B/G3-C/G4 pass asserted. Historical Stage 1 artifacts are preserved. |

## 4. Authoritative controlled benchmark results (JSON `wall_seconds`)

Synthetic controlled fixtures, fixed simulated primitive latencies (DNS 0.001 s, RDAP 0.002 s, TLS 0.003 s, PTR 0.001 s, provider 0.004 s); **not** production latency estimates.

| Scenario | Baseline wall s | Progressive wall s |
|---|---:|---:|
| single_candidate | 0.017608 | 0.045909 |
| eight_candidates | 0.145351 | 0.322665 |
| multiple_ips_per_candidate | 0.082940 | 0.244151 |
| shared_ips_across_candidates | 0.153063 | 0.245572 |
| rdap_failure | 0.078431 | 0.181134 |
| provider_timeout | 0.072960 | 0.177543 |
| quota_exhaustion | 0.164560 | 0.253096 |
| cancellation_restart | 0.037687 | 0.063580 |
| concurrent_scans (4) | 0.235145 | 0.372674 |
| dns_timeout | 0.065281 | 0.094706 |

Progressive escalation performs more bounded work and is slower in this harness; these numbers imply **no** detection improvement, no production latency estimate and no provider activation.

## 5. Clean post-fix verification that may be cited

From `die07b_validation.json::post_fix_resolution` (artifact SHA §2):

- Fresh disposable PostgreSQL: downgrade to `0011_domain_ownership`, upgrade head; **9/9** accounting DB tests passed.
- **46** combined DB integration tests passed (DIE-07B integration, DIE-07A integration, provider accounting offline + DB).
- After the app-compatibility fix: **2/2** persistence tests and **1/1** orphan-browser test passed in isolation.
- Benchmark numbers unchanged under equivalent controlled transports; no live request; no deployment.
- CI: the first integrated SHA failed during bootstrap (Alembic owner lacked `CREATEROLE`); a later run exposed a missing `pg8000` driver in the controlled fixture, corrected to the installed `psycopg` driver. A clean post-fix CI pass is **not recorded** in the reviewed artifacts — do not claim one.

Not measured / unknown: production latency, cache-hit rate, replica quota correctness, live provider error rate, precision/recall/calibration, independently validated incremental coverage.

## 6. Live validation — one consolidated approval request

All live provider validation is **BLOCKED with 0 live requests, 0 AI quota requests, 0 credentials read, 0 provider bodies recorded**. No account, key, purchase, sample download, deployment or Neon access was made. No blocked provider is active.

Before any live work the owner must answer **one consolidated request**, not per-provider requests, specifying: (a) exact population — candidate count, domains/hostnames, time window, brand scope and identity layer; (b) provider — named service and exact endpoints, with the exact permission cell; (c) purpose — bounded experiment vs evaluation, and what decision it supports; (d) retention — raw-body location, TTL, deletion proof and normalized-observation retention; (e) display/export rights — customer display, report, CSV/JSON/MISP export, derived intelligence, benchmark publication and external-AI forwarding. Silence is not approval; unresolved rights stay blocked.

## 7. Authoritative next order (from `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`)

**DIE-07C → DIE-05C → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.** DIE-06 promotion remains gated on licensed sources, independently labelled incremental coverage and measured equal-budget value (G3-B/C/G4); no empirical discovery gap is closed by DIE-07C.

## 8. Final closure addendum (post-fix evidence)

All parallel tracks completed and their artifacts were re-read after regeneration:

- **Clean accounting:** unmodified migration 0012, production SQL without rewriting, datetime-correct timestamps and per-organization/investigation request keys verified. `tests/test_die07c_accounting_clean.py`: **10 passed** against the verified disposable database (0 xfail). The previous duplicate-request defect was fixed in both adapters: a zero-debit duplicate reservation now suppresses the second transport, so two adapter instances produce **one** transport and **one** charge.
- **Clean benchmark regenerated** with the fixed production code: **0 integrity errors**, **63 charged**, **27.399 s** wall across 32 independent processes; artifacts `die07c_clean_performance.json` and `die07c_clean_validation.json` were rewritten with a new execution SHA. Simulated primitive latencies (1–4 ms) remain separate from measured wall time.
- **WhoisJSON application path:** real scan/URL wiring verified with 13 passing tests (1 DB skip offline); successful RDAP does not trigger fallback; policy denial, quota exhaustion, timeout, conflicts and missing fields covered.
- **Real-browser E2E:** after fixing provider lineage in the results DTO and frontend attribution/provenance rendering, the Playwright test passes all 15 checks against real FastAPI + Vite + disposable PostgreSQL (login, investigation creation/completion, intelligence display, ASN/country semantics, attribution, refresh, foreign-tenant denial). Artifact status `PASSED`.
- **Provider policy:** four narrow fail-closed fixes; 17 new tests. A final regression surfaced when adding explicit provider lineage to facts: an empty `provider_labels` mapping masked flat `license_ref`/`attribution` fields in `infrastructure_facts_view`. `provider_labels_from()` now treats an empty mapping as "no explicit labels", restoring lineage for historical and flat records; all 52 affected semantics/sink/policy tests pass.
- **Budget discrepancy:** explained as benchmark-only ledger scope (8 RDAP/4 TLS/8 PTR/8 provider ceilings) plus baseline certificate observations counted in the TLS counter; no production limit was raised and no implementation defect was found.

Live validation remains **BLOCKED — 0 requests** pending the single consolidated approval request in section 7. No blocked provider is active.
