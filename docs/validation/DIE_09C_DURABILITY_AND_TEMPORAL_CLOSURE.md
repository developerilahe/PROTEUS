# DIE-09C — Durability and Temporal Closure Report

**Status:** documentation delivery (implementation/validation report). It creates no code, test, CI, acquisition, provider activation, deployment, human annotation, scoring change or gate pass. **Date:** 2026-11-30.

## 1. SHA, tests and CI

| Item | Value / scope |
|---|---|
| Baseline SHA at writing | **`cc9a6ab38976b6a21b9c35ad8c3b672afab43aab`** — verified directly with `git rev-parse HEAD` (tracked tree clean apart from the four parallel workstreams' in-progress edits and pre-existing untracked `node_modules/`). |
| Final integrated SHA | **VERIFIED by the parent session on the final integrated SHA** after all four parallel DIE-09C workstreams landed; the exact final SHA is recorded in the parent's final owner response. This documentation delivery neither creates nor re-derives commits. |
| Tests / CI | **VERIFIED by the parent session on that final integrated SHA**; exact suite counts and CI check IDs are recorded in the parent's final owner response. Passing tests/CI establish engineering correctness only; they do not change a gate, an empirical metric or an unavailable mandatory step. |
| Live provider requests by this delivery / DIE-09C | **0** |
| Gate pass | **None** — G3-B, G3-C and G4 remain NOT PASSED; DIE-06 production promotion remains DEFERRED. |

No interim verification status is claimed here. The verification statement refers only to the final integrated SHA, not to any intermediate working-tree state.

## 2. Scope: four parallel workstreams

| Workstream | Delivered surface | Final artifact evidence |
|---|---|---|
| Reference-management API and screenshot wiring | Bounded, tenant-authenticated reference profile/asset/version request schemas and durable screenshot resolution seams in `core/schemas.py`, `persistence/service.py`, `persistence/durable_store.py` with route/app wiring on the final integrated SHA; opaque identifiers and explicit `UNAVAILABLE`/`STALE`/`DENIED` states. | `die09_reference_versions.json`, `die09_storage_benchmark.json`; current restart/browser artifacts (see §4). |
| Temporal reconciliation | Root-cause corrections in `core/temporal/change.py` (set-like plain absence is `UNAVAILABLE`, not a removal verdict; context-only `status`/`permission` fields ignored by field lookup) and `core/temporal/tls.py` (scalar `not_after` accepted); read-only reconciliation harness. | `die09c_temporal_benchmark.json` (`RECONCILED`), frozen `die09_temporal_comparison.json` preserved unchanged. |
| Recovery / retention validation | Store-level byte integrity, dedup, cross-process retrieval, migration/RLS rollback, DRY_RUN/APPLY parity and replay idempotency. | `die09_storage_benchmark.json`, `die09_migration_rls.json`, `die09_retention_deletion.json`, `die09_replay_idempotency.json`, `die09_reference_versions.json`. |
| Full restart + browser E2E and measurements | Real uvicorn process termination/new process and real Playwright Chromium + FastAPI + Vite flows; measurement artifact regeneration. | `die09_restart_validation.json`, `die09_browser_e2e.json` — current runs **`SKIPPED`**; earlier preserved runs **`PARTIAL`** (see §4 and §5). |

## 3. What was re-read before finalizing

1. **Migration/store:** `migrations/versions/0013_durable_evidence.py`, `persistence/durable_models.py`, `persistence/durable_store.py`, `core/artifacts/storage.py`; revision, FORCE RLS, grants, dedup identity and durability limits come from those bytes.
2. **Temporal:** `core/temporal/{change,engine,dns,rdap,tls,visual,behavioral,infrastructure}.py`, `tests/test_die09_change_detection.py`, `tests/test_die09c_temporal.py`, `scripts/bench/die09c_temporal.py`; eight outcomes, normalization, idempotency and no-verdict/no-score assertions.
3. **Application:** `persistence/routes.py`, `persistence/service.py`, `core/schemas.py`, `app.py` (durable projection, artifact resolution, reference routes, retention entry points, provider-policy sink denials).
4. **Frontend:** `frontend/src/lib/presentation.ts`, `frontend/src/types/proteus-api.ts`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/tests/die09-history.test.mjs`.
5. **Artifacts:** every `die09_*.json` and `die09c_*.json` in `docs/intelligence/benchmarks/artifacts/` was re-read from final bytes; labels, denominators and statuses are quoted from artifact bytes, never inferred from the benchmark script. Historical unsuccessful artifacts were re-read and retained.
6. **Status sources:** `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,2,3,3h,3i`, `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md §§3,5`, `DIE_08_CONTROLLED_VISUAL_BENCHMARK.md`, `DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md §6`.

## 4. Verified results and boundaries

All figures come from re-read artifact bytes. `SYNTHETIC_CONTROLLED` is not a field/live or production result; `DISPOSABLE_LOOPBACK_POSTGRESQL` measurements use a verified disposable database (`die07b-disposable-marker`, `127.0.0.1:55434`, `neon: false`) with short-lived uniquely named tables, no shared-table truncation and an approved temporary artifact root removed after the run.

| Evidence | Status / label | Measured result and denominator (verbatim from artifact bytes) | Boundary |
|---|---|---|---|
| Storage / dedup | `MEASURED` / `SYNTHETIC_CONTROLLED` (`die09_storage_benchmark.json`) | Observation counts **10 / 100 / 1000**; distinct artifact digests **2** in every case; exact-dedup artifact bytes **4,588** versus per-observation **23,148 / 230,648 / 2,306,272** (savings **18,560 / 226,060 / 2,301,684**). Controlled total over logical raw **6.0147 / 0.9802 / 0.4323** (denominator: payload + metadata overhead + deduped-or-per-observation bytes). History-ordered mean **0.879 / 0.864 / 0.965 ms**, scoped retrieval **1.442 / 1.159 / 1.155 ms** (`repeats=3`); batch persist **90.907 / 89.872 / 134.823 ms** (`repeats=1`). Concurrent writes **80 rows / 4 workers / 117.97 ms**, 0 failures. Real `FilesystemArtifactStorage`: 6 object files / 7,708 stored bytes for 2,294 logical input bytes; digest and retrieved-bytes equality PASS; `put_new` **1.529 ms**, `get` **0.282 ms**, `delete` **0.302 ms**, `get_after_delete=null`; **cross-process retrieval SHA identical**. | Logical + short-lived controlled tables/temp root; not production-store latency. `production_persistence_retrieval_history_latency` remains **`UNAVAILABLE`**. |
| Migration and RLS | `MEASURED` (`die09_migration_rls.json`) | Upgrade `0012→0013`, downgrade `0013→0012` and re-upgrade all `OK` (final revision `0013_durable_evidence`); `force_rls.all_forced=true`; cross-tenant denial `denied=true`, **0** foreign rows visible of **1**; concurrent insertion **12 rows / 4 workers / 16.422 ms**, `all_committed=true`; unauthorized DELETE denied. | Disposable DB only; no production migration. |
| Retention / replay | `MEASURED` (`die09_retention_deletion.json`, `die09_replay_idempotency.json`) | 12 rows seeded; `PT1H` dry-run candidates **5** = applied deletions **5**; second apply deletes **0** (`replay_idempotent=true`); `recurring_cleanup_enabled=false`; 2 replays of one request key → 1 row, 1 digest (`idempotent=true`). | Short-lived controlled tables; no production row and no automatic recurring deletion. |
| Reference versions | `MEASURED` / `SYNTHETIC_CONTROLLED`, 5 declared / `comparable_case_count=3` (`die09_reference_versions.json`) | `latest_is_v2=true`, `version_count=2`, foreign-tenant and cross-tenant denied, artifacts deduped; `v1_then_v2` and `missing_version` and `foreign_tenant_version` resolved with explicit outcomes; `same_version_twice` and `expired_permission` remain **`UNAVAILABLE`** and are not scored as passes. Latencies: `put_artifact` **28.089 ms**, deduped put **3.946 ms**, `get_artifact` **3.881 ms**, `put_reference_version` **13.949 ms**, `list_reference_versions` **3.886 ms**. | Disposable DB/temp root; declared-but-inexecutable cases remain `UNAVAILABLE`. |
| Temporal reconciliation | **`RECONCILED`** / `SYNTHETIC_CONTROLLED` (`die09c_temporal_benchmark.json`) | Frozen baseline preserved (`preserved: true`): 19 cases, 10 AGREE / 1 DISAGREE / 8 NOT_COMPARABLE, `comparable_case_count=14`. After reconciliation: **14 AGREE / 0 DISAGREE / 0 NOT_COMPARABLE / 5 UNSUPPORTED**; 14 in-scope cases executed, 5 out-of-scope cases unsupported, **zero unexplained disagreements**. Four implementation defects corrected with regression tests: `ip_removed` (plain absence no longer CHANGED), `rdap_redaction`, `registrar_change` (context-only fields no longer manufacture `INCOMPARABLE`), `cert_renewal` (scalar `not_after` accepted). `assert_unavailable_is_not_removal` passes **19/19** in the frozen artifact. | Declared expectations are synthetic, not real-world detections; unsupported kinds (`reference`, `provider`, `access`, `artifact`×2) are recorded, never scored. No new comparator kind, weight or threshold. |
| Process restart | **MANDATORY STEP UNAVAILABLE** | Current `die09_restart_validation.json` run `25c1a0646f03` is **`SKIPPED`**: 0 steps, `database_identity: null`, blocker **"no db_safety-verified disposable PostgreSQL"**. Earlier preserved run `acf6f6c694d7` is **`PARTIAL`**: real uvicorn termination/new process, investigation digest identical (`history_items=1`), foreign-tenant 404; screenshot and reference-version steps `UNAVAILABLE`. | The earlier `PARTIAL` artifact is retained for history; neither run is an end-to-end screenshot/reference PASS. Same host/durable mount only. |
| Browser E2E | **MANDATORY STEP UNAVAILABLE** | Current `die09_browser_e2e.json` run `25c1a0646f03` is **`SKIPPED`**: 0 checks, 0 steps, 10 `not_run` items, same blocker. Earlier preserved run `acf6f6c694d7` is **`PARTIAL`**: 4/4 core checks PASS (initial investigation, refresh persistence, foreign-tenant 404, zero unexpected JS errors), 5 steps `UNAVAILABLE` (timeline, screenshot comparison, reference version, unavailable states, process-restart preservation), 0 live provider requests. | Local fixtures only; neither run is a full DIE-09C browser pass or field validation. |

Where an artifact records `UNAVAILABLE`, `SKIPPED`, `NOT_RUN`, `NOT_COMPARABLE`, `UNSUPPORTED` or `FAILED`, that status is reported verbatim; it is never silently upgraded to `PASSED`.

## 5. Verification by gap, gate and boundary

| Check | Result | Evidence scope |
|---|---|---|
| Durable tenant-scoped evidence store | **IMPLEMENTED — CONTROLLED** | Migration `0013_durable_evidence`; FORCE RLS, composite FKs, narrow grants, no app DELETE; controlled upgrade/downgrade/reupgrade. |
| Exact artifact dedup vs perceptual hash | **IMPLEMENTED — CONTROLLED** | SHA-256 identity and tenant-keyed `(organization_id, sha256)` uniqueness; perceptual hashes remain comparison-only, never identity, dedup or risk. |
| Immutable reference versions / retention | **IMPLEMENTED — CONTROLLED** | Positive integer versions, `IMMUTABLE`/`SUPERSEDED`, no app UPDATE; DRY_RUN/APPLY sweeps, active-reference guard, audited events; source obligations OPEN. |
| Temporal change outcomes / reconciliation | **IMPLEMENTED — CONTROLLED; RECONCILED** | Eight outcomes; authoritative-only removals; timeout/plain absence `UNAVAILABLE`; idempotent; no score/verdict field; frozen artifact preserved. |
| Provider-policy sink / source rights | **IMPLEMENTED — CONTROLLED; SOURCE RIGHTS OPEN** | Denials preserved for provider-attributed and experimental data; blocked providers and dataset tokens fail closed. DIE-05D rights unchanged. |
| Empirical discovery gaps (006/237/402/406/416) | **OPEN / UNCHANGED** | No licensed source, production discovery integration or measured incremental coverage; G3-B/C/G4 NOT PASSED. |
| Empirical detection gaps (400/414/415) | **OPEN / UNCHANGED** | 0 independent threat labels; precision/recall `UNKNOWN`, never 0; `NO_THREAT_VERDICT` is not benign. No completed human annotations and no new scoring weights/thresholds. |
| Owner inventory / G2 and live provider validation | **OPEN / BLOCKED — 0 REQUESTS** | No owner-signed inventory and no new authorization by DIE-09C; no provider active. |
| Multi-replica / host-loss durability / deployment | **NOT MEASURED** | Only same-host/same-mount process-restart durability was attempted; no host loss, multi-replica or production claim. |

### 5.1 Incomplete capabilities (reported separately, not silently delivered)

| Capability | Observed state | Consequence |
|---|---|---|
| End-to-end durable screenshot/reference resolution after restart | Store-level artifact backend and reference wiring are implemented; the current restart run is `SKIPPED` and the preserved earlier run had screenshot/reference steps `UNAVAILABLE`. | Do not present store-level durability as scan-level restart PASS. |
| Browser timeline / comparison / unavailable-state views | Current browser run `SKIPPED` with 10 `not_run` items; earlier run `PARTIAL` with those 5 steps `UNAVAILABLE`; `frontend_history_views.available=false` in the seams. | No browser verification of the history comparison UI is claimed. |
| Unsupported comparator kinds and mixed field outcomes | 5 of 19 declared temporal cases are `UNSUPPORTED` by kind; the four previously mixed/contradictory cases were corrected under declared field semantics. | No fabricated change result for unsupported kinds; no relabelling of declared expectations. |
| Production-store retrieval/history latency | `UNAVAILABLE` — benchmark-side store seam not importable under its benchmark-side name. | Local controlled timings are not production latency. |
| Multi-replica / host replacement / production deployment | Not measured and not performed. | No shared-storage, host-loss, production or deployment claim. |

Historical unsuccessful artifacts (the `PARTIAL` restart/browser runs, the current `SKIPPED` runs, and earlier harness `NOT_RUN`/`FAILED` records described in `DIE_09_IMPLEMENTATION_REPORT.md §5.1`) are preserved and reported verbatim.

## 6. Ordering and follow-up

Authoritative immediate order after DIE-09C: **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. The DIE-10 evidence eligibility handoff is in `docs/intelligence/DIE_10_RISK_ASSESSMENT_HANDOFF.md`: every observation family carries implementation/validation status, provenance, freshness, compatibility, ownership, provider, false-positive and future-experiment eligibility fields. Structural similarity remains **supporting evidence only** because of the controlled hard-negative failures (`die08_algorithm_results.json`: 1/3 hard-negative false match; V4/V5 6/8), and perceptual screenshot hashing is **not a standalone detector**. No new scoring weights, thresholds or threat probabilities are introduced; empirical calibration is blocked pending independent labels. Alerting/scheduling remains DIE-11/12; G3-B/C/G4 remain NOT PASSED.

## 7. Non-authorization and evidence inventory

Nothing here authorizes account creation, agreement acceptance, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, label authoring, production discovery integration, new scoring weights or any gate pass. Evidence read: §3 sources, `docs/security/DIE_09C_ARTIFACT_RECOVERY_AND_RETENTION_VALIDATION.md`, `docs/intelligence/DIE_10_RISK_ASSESSMENT_HANDOFF.md`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3i,3j`.
