# DIE-11 — Implementation and Validation Report

**Status:** controlled, additive, shadow/experimental implementation. No gate pass, no promotion, no campaign attribution, no continuous monitoring, no provider activation, no live request, no acquisition and no deployment. **Date:** 2026-11-30.

## 1. Baseline, final SHA, tests and CI

| Item | Value |
|---|---|
| Implementation baseline (pre-DIE-11 working tree) | `1a67d8325236488085beb1c623d63bd6a653e803` |
| Final integrated SHA | Verified by the parent session on the final integrated SHA; the exact SHA and CI check IDs are recorded in the parent's final owner response. Passing tests/CI establish engineering readiness only, not campaign attribution, empirical calibration or policy promotion. |
| Full integrated suite / CI | **NOT MEASURED by this documentation agent**; parent to record from the final integrated SHA. No CI result is claimed in the DIE-11 artifacts. |
| Curated DIE-11 test matrix | `31 passed / 24 skipped`, exit code 0 (`die11_test_execution_matrix.json`, disposable PostgreSQL `127.0.0.1:55434`, marker `die07b-disposable-marker`); skip is never counted as pass. |
| Migration/RLS test | `8 passed`, overall `PASS` (`die11_migration_rls.json`) |
| Frontend unit tests | `frontend/tests/die11-relationships.test.mjs` authored (8 cases); result recorded by the parent on the final integrated SHA. |
| Real application/browser E2E | `PARTIAL — 12 PASS / 8 UNAVAILABLE / 0 FAIL` (`die11_browser_e2e.json`); no UNAVAILABLE step is counted as PASS. |

## 2. What was delivered

- `core/relationships/` — versioned contract (`die11-relationships-v1`, `SHADOW_EXPERIMENTAL`), 14-type relationship taxonomy with ceilings and forbidden claims, DIE-10-reuse eligibility gate, conservative correlation grouping, bounded typed resource graph, stable-identity clusterer with version/merge/split lineage, and an offline deterministic engine. No score, probability, verdict or common-control claim.
- `migrations/versions/0014_relationship_intelligence.py`, `persistence/relationship_models.py`, `persistence/relationship_store.py` — five FORCE-RLS tables, composite tenant FKs, narrow grants, no app DELETE, idempotent edges, historical observations, versioned clusters and change events.
- `app.py`, `core/schemas.py`, `core/exporters.py`, `core/ai_analyst.py`, `persistence/routes.py`, `persistence/service.py` — additive relationship observation projection, eight tenant-authenticated read routes, bounded response models, export/AI read-back with server-generated-only explanations; legacy score/tier/gates unchanged.
- Frontend — additive Relationships tab with graph and table fallback, filters, hub hiding, historical/current views and explicit unavailable wording; no shadow value feeds a production decision.
- `scripts/eval/die11_benchmark.py` and ten frozen artifacts (six benchmark: controlled cases, C0–C6 comparison, hard negatives, hub/weak bridge, cluster stability, performance; plus migration/RLS, browser E2E, test execution matrix, export validation); `tests/test_relationship_engine.py`, `tests/test_relationship_persistence.py`, `tests/test_die11_integration.py`, `tests/test_die11_export.py`, `tests/evaluation/test_die11_relationships.py`, `tests/test_die11_browser_e2e.py`, `frontend/tests/die11-relationships.test.mjs`.

All artifacts are authoritative for their own numbers; markdown summaries never override JSON. `die11_export_validation.json` is `COMPLETE_CONTROLLED` and records 0 live requests, 0 provider activations, 0 scoring changes and 0 new external AI calls.

## 3. Test execution matrix (authoritative artifact)

| Mandatory file | Outcome | Count |
|---|---|---|
| `tests/test_relationship_engine.py` | PASSED | 14 |
| `tests/test_relationship_persistence.py` | PASSED | 8 |
| `tests/test_die10_integration.py` | PASSED | 9 |
| `tests/test_tenancy_rls.py` | SKIPPED | 7 |
| `tests/test_persistence_rls.py` | SKIPPED | 5 |
| `tests/test_die09_migration_rls.py` | SKIPPED | 12 |
| `tests/test_die11_browser_e2e.py` | PARTIAL (see §5) | 1 |

Artifact summary: `PASSED 3 / SKIPPED 3 / PARTIAL 1`, 31 passed / 24 skipped, rc 0. The 24 skips are DB-marker/port conditions, not passes: CI provisions PostgreSQL on `127.0.0.1:55433` with a different marker, so `ci_skip_delta.status = PREDICTED_FROM_CONFIG_NOT_CI_OUTPUT`; provisioning DIE-11 URLs/marker in CI is required before those rows count. Separate targeted results in `die11_export_validation.json`: `tests/test_die11_integration.py` **13 passed**, `tests/test_die11_export.py` **6 passed**, and a broader targeted run of 117 passed / 36 skipped across the relationship engine, persistence, evaluation and DIE-10 integration suites. That artifact also notes one earlier Python 3.14 event-loop failure (`test_concurrent_cluster_updates_do_not_corrupt_state`) in a concurrently authored file, which was not modified by this work; the final matrix records the persistence file as 8 PASSED. No CI result is claimed by any artifact.

## 4. Controlled benchmark (summary)

92 frozen cases (56 hard negatives, 20 positive, 16 structural), partitions 50/17/25, leakage pass, 34 expected supported / 86 expected forbidden pairs. C0→C6 controlled precision rises 34/86 → 34/34 by suppressing unsupported pairs (numerator constant at 34); recall 34/34 on every arm; cluster merges 98 → 0; duplicate edges 22/86 → 0/34; temporal-incompatible edges 4/86 → 0/34; stability 92/92 and full traceability on every arm; 0 safety failures. Legacy-vs-full: 52 material disagreements, 0 unexplained; 552/552 safety invariants. Hub cases 38, weak-bridge cases 2, 0 hub edges and 0 weak-bridge merges at C6. Performance: 12 scenarios over 100/1,000/10,000 entities, 0/12 errors, 2 byte-identical replays; slowest local scenario ~13.68 s / ~65.8 MB peak. **Backend cross-check `NOT_RUN` (`AVAILABLE_ADAPTER_NOT_COUPLED`)** — the frozen reference policy is not the shipped engine. See `DIE_11_CONTROLLED_RELATIONSHIP_BENCHMARK.md`.

## 5. Real application/browser E2E and export validation

Real FastAPI uvicorn + real Vite React + real Playwright Chromium on the db_safety-verified disposable loopback PostgreSQL (`127.0.0.1:55434`, database `proteus`, marker `die07b-disposable-marker`, environment `disposable-test`) with controlled local fixtures; no mocked fetch, hand-built payload, live provider or Neon. Artifact: `docs/intelligence/benchmarks/artifacts/die11_browser_e2e.json`.

**PARTIAL — 12 PASS / 8 UNAVAILABLE / 0 FAIL.** PASS includes real login, controlled investigation (6 findings, 6 durable observations), screenshot/refresh flow, foreign-tenant results denial (404) with no owner DTO in the foreign response, bounded JSON export with provenance label (200, 120,408 bytes), zero unexpected JS errors, 7 external browser requests aborted and 0 external responses. Denominators: 2 browser pages, 3 export routes attempted, 7 external requests observed, 6 findings, 0 relationship envelopes.

**8 UNAVAILABLE steps:** `distinct_shared_relationship_investigation`, `related_entity_display`, `relationship_explanation`, `evidence_references`, `shared_infrastructure_safeguards`, `cdn_hard_negative`, `historical_cluster_update`, `stable_identity_version`. Exact blocker: real scan results carried no `relationship_intelligence` DTO (`relationship_envelopes = 0`, `edge_count = 0`, `graph_nodes = 0`, `relationship_dto_in_schema = false`) even though eight relationship API paths were discovered in OpenAPI (61 paths). No end-to-end populated relationship UI claim is made. Export: `/api/export/csv` 200 without provenance label and `/api/takedown/{domain}` 422; no sensitive token hits in any response — provenance survival is asserted for JSON only.

## 6. Boundaries and DIE-10 follow-up

DIE-10 §8 handoff is implemented: eligible evidence only, canonical entity relationships, conservative correlation groups, shared-infrastructure limits, independent-evidence requirements and common-control restrictions. Legacy authority preserved; no new weight, threshold, probability, calibration result, alert, campaign, connector, provider activation or deployment.

DIE-10 export follow-up: `die11_export_validation.json` reproduces and explains the earlier authorized-export read timeout — nested screenshot timestamps serialized in Python mode caused a JSON `TypeError`, and an undrained uvicorn stdout pipe amplified it into apparent timeouts on every route. JSON-mode projection plus a narrow JSON default (still raising on unknown objects) fixed it without extending timeouts; a controlled probe returned JSON 200 / CSV 200 / takedown 200 / health 200. The DIE-10 browser export step is recorded PASS at HTTP level with provenance and shadow markers, while the committed DIE-10 artifacts retain their historical UNAVAILABLE report. Three legacy defects E1–E3 in `risk.py`/`scoring.py`/`impact.py` were inspected and deliberately not modified (out of scope; legacy remains authoritative); no cluster-size-derived risk points or held-out tuning were added.

Empirical discovery/detection gaps remain OPEN; 0 independent threat labels; precision/recall UNKNOWN (never 0); no attacker attribution, common-control probability or campaign detection rate. G3-B, G3-C and G4 remain NOT PASSED; DIE-06 promotion DEFERRED; replica/host-loss behaviour NOT MEASURED.

## 7. DIE-12 handoff

Stable entity and cluster identities with versions/lineage; historical observations and cluster change events; idempotent investigation execution; resource limits; ownership/permission boundaries; and monitoring prerequisites are handed to DIE-12. **No continuous monitoring is implemented.** Immediate order: **DIE-12 → DIE-13–16**.
