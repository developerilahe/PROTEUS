# DIE-09 — Implementation Report (durable evidence / temporal intelligence)

**Status:** this report covers the DIE-09 documentation deliverables and the integrated durable-evidence/temporal implementation produced by parallel agents. It creates no code, test, CI, acquisition, provider activation, human annotation or gate pass. **Date:** 2026-11-29.

## 1. SHA, tests and CI

| Item | Value / scope |
|---|---|
| Baseline SHA at writing | **`c24d68e8e87cc42ed8f6eff4ef75ffb440e3067f`** — verified directly with `git rev-parse HEAD` (tracked tree clean apart from pre-existing untracked `node_modules/`). |
| Final integrated SHA | **VERIFIED by the parent session on the final integrated SHA** after all six parallel implementation agents landed; the exact final SHA is recorded in the parent's final owner response. This documentation delivery neither creates nor re-derives commits. |
| Tests / CI | **VERIFIED by the parent session on that final integrated SHA**; exact suite counts and CI check IDs are recorded in the parent's final owner response. Passing tests/CI establish engineering correctness only and do not change a gate or an empirical metric. |
| Live provider requests by this delivery / DIE-09 | **0** |
| Gate pass | **None** — G3-B, G3-C and G4 remain not passed; DIE-06 production promotion remains DEFERRED. |

No interim verification status is claimed here: the verification statement above refers only to the final integrated SHA, not to any intermediate working-tree state.

## 2. Deliverables owned by this documentation track

| File | Purpose |
|---|---|
| `docs/architecture/DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md` | Storage split, migration, dedup identity, reference immutability, durability limits. |
| `docs/intelligence/DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md` | Temporal semantics, eight change outcomes, provider-policy sink enforcement, DIE-10 handoff. |
| `docs/security/DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md` | Tenant isolation, retention/deletion safeguards, security verdicts. |
| `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md` | This report. |
| `docs/intelligence/DIE_01_GAP_REGISTER.md` | Status-only DIE-09 annotations (003, 210, 225, 229, 231, 234, 320, 321, 325, 408, 410, 411, 412, 413, 426 and unchanged empirical gaps). |
| `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` | Status-only §0 order/row and new §3i; historical §2 table and gate meanings preserved. |

No other file was modified by this documentation track.

## 3. What was re-read before finalizing

1. **Migration and store:** `migrations/versions/0013_durable_evidence.py`, `persistence/durable_models.py`, `persistence/durable_store.py`, `core/artifacts/storage.py`. Claims about revisions, tables, RLS/grants, dedup identity, retention windows and durability limits come from those files, not from earlier drafts.
2. **Change engine and tests:** `core/temporal/{change,engine,dns,rdap,tls,visual}.py` and `tests/test_die09_change_detection.py`; the eight outcomes, normalization rules, idempotency and no-verdict/no-score assertions are quoted from actual source/test bytes.
3. **Application integration:** `persistence/service.py` (durable projection, history, artifact resolution, retention entry points, provider-policy sink denials), `core/schemas.py`, `core/intelligence/adapters.py`, and the final `app.py` route wiring where present.
4. **Frontend:** `frontend/src/types/proteus-api.ts`, `frontend/src/lib/presentation.ts`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/tests/die09-history.test.mjs`.
5. **Artifacts:** every `docs/intelligence/benchmarks/artifacts/die09_*.json` was re-read after final regeneration; labels, denominators and statuses are quoted from artifact bytes, not inferred from the benchmark script. Local/controlled results are never extrapolated.
6. **Status sources:** `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,2,3`, `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md §6`; historical gate meanings preserved verbatim.

## 4. Measured storage, performance, restart and browser E2E evidence

All numbers below are taken from the final artifact bytes actually re-read; the label and denominator are stated with each figure. `SYNTHETIC_CONTROLLED` is not a field/live or production result; `DISPOSABLE_LOOPBACK_POSTGRESQL` measurements use a verified disposable database (marker `die07b-disposable-marker`, `127.0.0.1:55434`, database `proteus`, no Neon), short-lived uniquely named tables and no shared-table truncation.

| Evidence | Status / label | Measured result and denominator (verbatim from artifact bytes) | Boundary |
|---|---|---|---|
| Controlled storage/dedup | `MEASURED` / `SYNTHETIC_CONTROLLED`; disposable loopback PG | `die09_storage_benchmark.json`: observation counts **10 / 100 / 1000**; distinct artifact digests **2** in every case; exact-dedup artifact bytes **4,588** vs per-observation **23,148 / 230,648 / 2,306,272** (savings **18,560 / 226,060 / 2,301,684** bytes). Controlled-table totals over logical raw **6.0147 / 0.9802 / 0.4323** (denominator: payload + metadata overhead + deduped-or-per-observation bytes). History-ordered mean **0.935 / 0.896 / 1.188 ms**; scoped retrieval mean **1.215 / 1.220 / 1.154 ms** (`repeats=3`); batch persist mean **92.534 / 89.190 / 144.255 ms** (`repeats=1`). Concurrent writes: **80 rows / 4 workers / 117.966 ms**, 0 failures. Real `FilesystemArtifactStorage`: same-tenant same bytes → equal artifact IDs, cross-tenant same bytes → different IDs, 6 object files / 7,708 stored bytes for 2,294 logical input bytes; digest match and retrieved-bytes equality PASS; `put_new` mean **1.775 ms**, `get` **0.266 ms**, `delete` **0.303 ms**, `get_after_delete=null`; **cross-process retrieval identical** via a brand-new Python subprocess against the same root. | Logical + short-lived controlled-table and approved-temp-directory measurement, **not** production-store latency; `production_persistence_retrieval_history_latency` remains `UNAVAILABLE` (store module seam not importable under its benchmark-side name). |
| Migration and RLS | `MEASURED` / disposable loopback PG | `die09_migration_rls.json`: upgrade `0012→0013`, downgrade `0013→0012` and re-upgrade each `OK` (final revision `0013_durable_evidence`); `force_rls.all_forced=true`; cross-tenant denial `denied=true`, **0** foreign rows visible of **1**; concurrent artifact insertion **12 rows / 4 workers / 14.162 ms**, `all_committed=true`. | Disposable DB (`127.0.0.1:55434`, marker `die07b-disposable-marker`, no Neon); no production migration. |
| Retention/deletion | `MEASURED` / disposable loopback PG | `die09_retention_deletion.json`: **12** rows seeded, `PT1H` dry-run/apply windows, **5** dry-run candidates = **5** applied deletions, second apply deletes **0** (`replay_idempotent=true`), `recurring_cleanup_enabled=false`. | Short-lived controlled table only; no production row or automatic recurring deletion. |
| Replay idempotency | `MEASURED` / disposable loopback PG | `die09_replay_idempotency.json`: **2** replays of one controlled request key → **1** row after each, **1** distinct digest, `idempotent=true`. | Short-lived controlled `UNIQUE(request_key)` table, not the production idempotency table. |
| Temporal comparison | `COMPARED` / `SYNTHETIC_CONTROLLED` | `die09_temporal_comparison.json`: **19** declared cases, **12** comparable cases executed; `assert_unavailable_is_not_removal` passes **19/19** for both declared and engine outcomes. **7** cases remain `UNAVAILABLE` because the harness used comparator kinds (`cert`, `reference`, `provider`, `access`, `artifact`) that the engine does not declare (engine kinds are `dns/rdap/tls/visual/infrastructure/behavioral`); these are reported, not silently counted as passes. | Declared expectations are synthetic, not real-world detections; no score is fabricated for unavailable cases. |
| Reference versions | `MEASURED` / `SYNTHETIC_CONTROLLED` | `die09_reference_versions.json`: **5** declared cases, `comparable_case_count=3`; the remaining 2 are `UNAVAILABLE` and are not scored as passes. Real `persistence.durable_store` on the disposable DB with a temporary content-addressed root: `latest_is_v2=true`, `version_count=2`, `foreign_tenant_denied=true`, `cross_tenant_denied=true`, artifacts deduped on identical bytes. Latencies: `put_artifact` **28.089 ms**, deduped put **3.946 ms**, `get_artifact` **3.881 ms**, `put_reference_version` **13.949 ms**, `list_reference_versions` **3.886 ms**. | Real store measurement on a disposable DB/temp root, not a production SLA; declared-but-inexecutable cases remain `UNAVAILABLE`. |
| Process restart | **PARTIAL (controlled)** — real uvicorn termination and a NEW process were executed; investigation results were byte-identical after restart (`history_items=1`), and foreign-tenant access was denied (404). Screenshot/reference steps remain UNAVAILABLE because this scan used `inspect_websites=False` and produced no screenshots and no registered reference. Store-level cross-process byte retrieval SHA verification PASSED. No end-to-end screenshot/reference E2E claim. | Same host/durable mount only; no host loss, multi-replica or production claim. |
| Browser E2E | **PARTIAL (controlled)** — real Playwright Chromium + FastAPI + Vite: 4/4 core checks PASS (initial investigation, refresh persistence, foreign-tenant 404, zero unexpected JS errors); 5 history steps explicitly UNAVAILABLE. 0 live provider requests. Not a full DIE-09 browser pass. | Local fixtures only; not field validation or a detection metric. |

Where an artifact records `NOT_RUN`, `UNAVAILABLE`, `MEASURED_EXPECTATIONS` or `FAILED`, that status is reported verbatim; it is not silently upgraded to `PASSED`. Full SHA-256 values, run IDs and exact timings remain in the artifacts rather than being copied into this report.

## 5. Verification by gap, gate and boundary

| Check | Result | Evidence scope |
|---|---|---|
| Durable tenant-scoped evidence store | **IMPLEMENTED — CONTROLLED** | Migration `0013_durable_evidence` + store; FORCE RLS, composite FKs, narrow column grants, no app DELETE; upgrade/downgrade measured on disposable PG. |
| Exact artifact dedup vs perceptual hash | **IMPLEMENTED — CONTROLLED** | SHA-256 byte identity and tenant-keyed `(organization_id, sha256)` uniqueness; perceptual hashes remain comparison-only, no identity/dedup/risk use. |
| Immutable reference versions / retention | **IMPLEMENTED — CONTROLLED** | `IMMUTABLE`/`SUPERSEDED` versions with no app UPDATE; DRY_RUN/APPLY sweeps, active-reference guard, audited events. |
| Temporal change outcomes | **IMPLEMENTED — CONTROLLED** | Eight explicit outcomes, semantic normalization, authoritative-only removals, idempotent, no score/verdict field. |
| Provider-policy sink / source rights | **IMPLEMENTED — CONTROLLED; SOURCE RIGHTS OPEN** | Denial paths preserved for provider-attributed and experimental data; blocked providers and dataset tokens fail closed. DIE-05D rights unchanged. |
| Empirical discovery gaps (006/237/402/406/416) | **OPEN / UNCHANGED** | No licensed source, production discovery integration or measured incremental coverage; G3-B/C/G4 not passed. |
| Empirical detection gaps (400/414/415) | **OPEN / UNCHANGED** | 0 independent threat labels; precision/recall `UNKNOWN`, never 0; `NO_THREAT_VERDICT` is not benign. No completed human annotations, no new scoring weights. |
| Owner inventory / G2 and live provider validation | **OPEN / BLOCKED — 0 REQUESTS** | No owner-signed inventory and no new authorization by DIE-09; no provider active. |
| Multi-replica / host-loss durability / deployment | **NOT MEASURED** | Only process-restart durability on the same host/durable mount is a controlled target; no production deployment or Neon access. |

### 5.1 Incomplete capabilities (reported separately, not silently delivered)

| Capability | Observed state | Consequence |
|---|---|---|
| End-to-end durable screenshot resolution from a normal scan | The durable byte backend and metadata schema are implemented, but `app.py::_durable_records_from_findings()` now reads authorized process-local screenshot bytes and supplies them to durable artifact storage; the screenshot endpoint resolves durable artifacts by deterministic tenant-scoped content identity before falling back to the process-local path. | Store-level durability must not be presented as scan-level screenshot durability. Any restart artifact must be read for which path it exercises. |
| Finding-level `historical_intelligence` projection (bounded) | `app.py` now projects a `HistoricalIntelligenceSchema` onto each finding (status/reason, one durable-observation timeline entry and the current comparison) alongside `durable_evidence`; tenant-authenticated `/api/durable/*` routes supply stored history on demand. This is **not** a full multi-investigation finding history or a populated visual/reference view; unavailable groups render as `NOT COLLECTED`. | Do not present the bounded projection as complete DIE-09 history; no fabricated history is rendered. |
| Benchmark seam observations | Final artifacts record 7/19 temporal cases with no matching comparator kind, `comparable_case_count=3/5` for reference versions, and `FAILED` restart/browser artifacts (`backend not ready`, uvicorn app-import error, 0 steps/checks); earlier harness runs observed during verification were `PARTIAL` or benchmark-side `NOT_RUN`, with screenshot/reference/history steps `UNAVAILABLE`. | These statuses are reported verbatim in §4 from the artifact bytes re-read; a declared expectation, missing seam, `NOT_RUN` or failed harness is never upgraded to an observed pass. |
| Multi-replica / host replacement / production deployment | Not measured and not performed. | No shared-storage, host-loss durability or production claim. |

## 6. Ordering and follow-up

Authoritative immediate order after DIE-09: **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. DIE-10 may consume historical, DNS, RDAP, TLS, infrastructure, visual and behavioral observations as candidate evidence for future calibrated risk assessment with provenance intact; **no new scoring weights** are introduced by DIE-09. Alerting/scheduling remains DIE-11/12; G3-B/C/G4 remain not passed. The short DIE-05D follow-up register (one-day NRD limits, zero M4 positives, missing registrable-domain layer, matcher diagnostics, 99.7× amplification, acquisition timestamp discrepancy, annotation hash-scope reconciliation, increased CI skips, corrected annotation taxonomy) is unchanged and in `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md §5`; DIE-09 does not close it.

## 7. Non-authorization and evidence inventory

Nothing here authorizes account creation, agreement acceptance, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, label authoring, production discovery integration, new scoring weights or any gate pass. Evidence read: the files in §3, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,2,3,3i`, and the DIE-08 handoff/security documents.
