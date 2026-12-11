# PROTEUS PIC-05 — Historical Intelligence and Relationship Integrity

**Branch:** `feature/pic-05-historical-intelligence` (from PIC-04 `4b6774af`)
· **Expenditure: $0** · Disposable local PostgreSQL 16 (Docker, port 55433,
CI-identical provisioning) only; no production DB, no external collection,
no AI inference, no push/deploy. PIC-02/PIC-04 corrections preserved.

**Reproduce:**

```
python -m evaluation.pic05_replay --phase before   # pre-fix temporal engine (11/12 pure)
python -m evaluation.pic05_replay --phase after    # fixed engine (12/12) + disposable-DB replay
python -m pytest tests/test_pic05_replay.py -q
```

## Owner summary (§14)

1. **What works?** Durable observation ingestion → normalization →
   persistence → temporal comparison → history retrieval → alert/case
   stores, all through existing production interfaces. The eight DIE-16A
   relationship assertions remain covered by their suites.
2. **Defects corrected?** One engine defect: out-of-order observations were
   compared as if current (`CHANGED`). One stale test constant: monitoring
   fixture asserted migration head 0024 vs actual 0025. One regenerated
   benchmark hash (implementation_sha256 only; outcomes identical).
3. **Can analysts retrieve durable history?** Yes — when evidence is ingested
   through `prepare_durable_evidence`, `entity_observation_history` returns
   it, tenant-isolated, after engine/session restart (DB replay: 2 DNS
   observations before and after restart, 0 leaked to other tenant).
4. **Relationships traceable?** Yes — shared-IP edges are LIMITED_ASSOCIATION
   with explanations carrying no forbidden ownership claims; duplicate
   replays do not corroborate.
5. **Recorded changes without unsupported conclusions?** Yes — outcomes are
   ADDED/CHANGED/UNCHANGED/UNAVAILABLE/STALE/CONFLICTED/INCOMPARABLE with
   lineage (prev/current ids, timestamps, sources); infra changes carry
   "no threat verdict" reasons.
6. **Alert→case preserves evidence?** Alert occurrence recording is
   idempotent (repeat → same occurrence_id, count 1); case linkage covered
   by the DIE-14 DB suite (green in this run).
7. **Blocked by unavailable real observations?** Operational monitoring
   effectiveness and visual history: no real historical population held;
   synthetic replay only. Effectiveness NOT EVALUABLE.

## Verdicts (§15)

| Dimension | Verdict |
|---|---|
| Historical observation correctness | **PASS** (12/12 pure replay scenarios after fix; 11/12 before) |
| Temporal comparison correctness | **PASS after fix** — out-of-order defect corrected |
| Durable persistence | **PASS** — ingest/dedup/history/restart/tenant isolation on disposable PG |
| Relationship integrity | **PASS** — association-only semantics verified; DIE-16A suites green |
| Alert and case integrity | **PASS** — idempotent alerts probed; DIE-14 case suite green |
| Downstream compatibility | **PASS** — schema/report/AI-context suites green; snapshots additive-only |
| Controlled replay readiness | **READY** — deterministic harness committed |
| Operational monitoring readiness | **NOT ESTABLISHED** — synthetic replay only; external monitoring disabled |
| Historical / prospective effectiveness | **NOT EVALUABLE** |

## 1. Baseline (§4)

Disposable PG provisioned exactly as CI (postgres:16, init roles scripts,
disposable marker, `alembic upgrade head` → 0025). Note: the owner's
uncommitted `0011` migration edit grants a Neon-only role; the disposable
container got a local `neondb_owner` role so migrations could run — repo
file untouched. Existing suites at baseline: temporal/relationship pure
65 passed; DB suites pass except the head-constant fixture (below) and
shared-state rate limiting (environmental, cleared by truncating
`rate_limit_counters` in the disposable DB only).

**Why demo timelines were empty:** demo data were saved/embedded outputs,
never ingested through `prepare_durable_evidence` into that DB. Persistence
itself is sound (proven by replay); the gap was fixture ingestion, not a
persistence or presentation defect.

## 2. Defect corrected: out-of-order temporal comparison (§6/§7)

- **Fixture:** previous obs 2026-02-01 IPs {203.0.113.10}; "current"
  obs 2026-01-01 IPs {203.0.113.99}.
- **Before:** outcome `CHANGED` — older evidence silently treated as newer.
- **Root cause:** `core/temporal/change.py:compare_fields` never compared
  observation timestamps.
- **Fix:** when both `observed_at` parse and current < previous, every field
  emits `INCOMPARABLE` ("out-of-order observation…not treated as newer").
  Equal timestamps unaffected; timestamp-less observations keep caller ordering.
- **After:** `INCOMPARABLE`; in-order change detection unchanged.
  Regression: `tests/test_pic05_replay.py` (S7 + equal-timestamp guard).
- DIE-09C benchmark regenerated: outcomes identical (agree=14/disagree=0/
  not_comparable=0/unsupported=5), only `implementation_sha256` changed
  (1 line in `die09c_temporal_benchmark.json`).

## 3. Before/after measurements (§12, same replay corpus)

| Metric | Before | After |
|---|---:|---:|
| Pure scenarios passing (of 12) | 11 | **12** |
| Out-of-order handled correctly | 0/1 | **1/1** |
| False change events (unchanged/duplicate replays) | 0 | 0 |
| Observations submitted (DB replay) | — | 3 (v1, dup v1, v2) |
| Unique DNS observations persisted | — | 2 (duplicate collapsed) |
| Retrieved after restart | — | 2 (identical) |
| Cross-tenant items leaked | — | 0 |
| Conflicts preserved (S8) | CONFLICTED ✓ | CONFLICTED ✓ |
| Provider-unavailable misread as removal | 0 (S9 UNAVAILABLE) | 0 |
| Stale treated as fresh | 0 (S10 STALE) | 0 |
| Unsupported ownership assertions (S11) | 0 | 0 |
| Alert duplication on replay | 0 (same occurrence_id) | 0 |

## 4. Relationship & downstream (§8/§11)

RelationshipEngine probe: two domains sharing an IP produce only
association-grade edges (≤ LIMITED_ASSOCIATION), no ownership types, no
forbidden claims in explanations; the eight DIE-16A assertion names
(distinct_shared_relationship_investigation … stable_identity_version) are
covered by `test_relationship_engine.py` + `test_relationship_persistence.py`
(both green against disposable PG). Downstream: history retrieval via the
production service, schema round-trip of observations, report/AI-context
suites green; durable writes are additive — saved snapshots are not
rewritten by later observations.

## 5. Validation (§13)

Final runs (disposable PG fixture env; see report commands):

- `tests/test_pic05_replay.py` + temporal/relationship/discovery-history/
  monitoring-engine pure suites — green (incl. regenerated DIE-09C artifact test)
- DB suites: `test_monitoring_persistence` (after REVISION 0024→0025 test
  constant fix), `test_relationship_persistence`, `test_die14_cases`,
  `test_persistence`, `test_persistence_rls` — green; 8 skips are
  pre-existing DB/env-gated; one initial `test_persistence` 429 failure was
  shared disposable-DB rate-limit state, cleared by truncating the
  disposable `rate_limit_counters` table (12/12 then passed) — environmental,
  not a regression.
- PIC-01/02/03/04/05 + temporal/relationship/report/AI-context batch — **154 passed**;
  `tests/evaluation` — **219 passed**.

No migration was added (none required). No frontend/API contract changed,
so no frontend suite run was needed; `test_frontend_dossier` remains the
known retired-contract failure from PIC-04.

## 6. Files changed

- `core/temporal/change.py` (out-of-order guard)
- `docs/intelligence/benchmarks/artifacts/die09c_temporal_benchmark.json` (hash-only regeneration)
- `tests/test_monitoring_persistence.py` (REVISION constant → actual head 0025)
- `evaluation/pic05_replay.py`, `tests/test_pic05_replay.py` (new)
- `docs/validation/PIC_05_HISTORICAL_INTELLIGENCE_REPORT.md`, `docs/validation/pic-05/*`

**Total expenditure: $0.** Stopping for owner review; PIC-06 not begun,
monitoring remains disabled, nothing pushed/deployed.
