# PROTEUS PIC-07 — Resource Efficiency and Controlled Operational Validation

**Branch:** `feature/pic-07-resource-efficiency` (from PIC-06 `f53c71ea`)
· **Expenditure: $0** · Disposable local PostgreSQL (Docker, CI-identical
provisioning) + offline synthetic workloads only. No provider activation,
no external collection, no budget/scheduling changes, no push/deploy.

**Reproduce:**

```
python -m evaluation.pic07_benchmark --phase before   # pre-fix code
python -m evaluation.pic07_benchmark --phase after    # fixed code
python -m pytest tests/test_pic07_perf.py -q          # DB case needs disposable-PG env (see PIC-05 recipe)
```

## Owner summary (§16)

1. **Confirmed inefficiencies:** (a) `correlate()` re-normalized scope keys
   (IDNA encodes) for every observation pair — 98% of pure processing time
   at 500 records; (b) independence scan compared every pair across all
   domains. (c) Repeated scan-loop assessment exists but measured negligible.
2. **Corrected:** (a)+(b) — per-observation scope/usability caching in
   `conflicts.analyze_conflicts` + scope-bucketed independence candidates
   in `evidence.correlate`. Semantics, ordering, and counts unchanged.
3. **Measurable gains:** 500-record pure workload **5,578.78 → 250.6 ms
   median (22.3×)**; correlation stage **5,490 → 156 ms (35×)**. Identical
   observation/correlation counts at every size. DB persist/retrieve flat
   (~260 ms/~13 ms median, loopback overhead-bound) — unchanged, as expected.
4. **Capacity actually tested:** pure workloads 10–500 records (×5 repeats,
   median/min/max) and DB persist/retrieve at same sizes (×3), duplicate
   full-batch replays, multi-tenant isolation — local only, no hosted claim.
5. **Limited by external request policies:** coverage (117/120 unlimited,
   2/120 budget-8 full-corpus; dev 78/80, 2/80) is untouched by design —
   local efficiency does not change verification budgets.
6. **Pilot prerequisites:** PIC-04 list stands (owner-gated activation,
   attribution surfacing, GDPR handling, quota budget, one bounded live
   contract check). Live readiness remains **NOT ESTABLISHED**.

## Verdicts (§17)

| Dimension | Verdict |
|---|---|
| Resource accounting | **PASS** — submitted/persisted/duplicates/deferred distinguishable; no fabricated values |
| Local processing efficiency | **PASS** — 22.3× at 500 records, reproducible medians |
| Evidence reuse correctness | **PASS** — dedup by fingerprint+identity; history unchanged on replay; tenant-safe |
| Duplicate processing correctness | **PASS** — collapsing preserves provenance/conflicts; distinct timestamps stay distinct |
| Investigation lifecycle reliability | **PASS** — existing claim/recovery/terminal-state suites green; no lifecycle defect confirmed |
| Persistence and recovery | **PASS** — disposable-PG suites green incl. restart retrieval (PIC-05) |
| Controlled capacity validation | **PASS within tested bounds** (≤500-record local workloads) |
| Provider operational readiness | **NOT ESTABLISHED live** — safeguards code-verified offline (PIC-04 carried forward) |
| External monitoring readiness | **NOT ESTABLISHED** — disabled by design |
| Detection effectiveness | **NOT EVALUABLE** (unchanged) |

## 1. Defect & fix (§12)

- **Original behaviour:** `correlate()` on 500 records (1,000 observations)
  took 5.49 s of 5.58 s total; cProfile: 1,006,000 `normalize_scope_key`
  calls → IDNA `encode` dominating (130M calls under profiler).
- **Root cause:** `analyze_conflicts` called `same_scope()` (→
  `normalize_scope_key` → `to_ascii`/IDNA) per pair, and `correlate`'s
  independence check scanned all observations per observation.
- **Fix:** cache usable-flag + normalized scope key per observation in
  `analyze_conflicts` (pair order/counts identical); bucket independence
  candidates by normalized scope in `correlate` (independence requires
  same scope, so cross-bucket candidates can never qualify).
- **Regression:** `tests/test_pic07_perf.py` (500-record correlate < 2 s
  guard vs 5.5 s baseline; semantics on mixed batch; DB duplicate replay).
- **Not implemented (measured negligible):** app.py repeated assessment
  (PIC01-B07) — ~44 ms per 78 records offline; restructuring risk > benefit.

## 2. Measurements (§5/§12)

Pure path medians (5 repeats; full min/max in JSON artifacts):

| Records | Before total | After total | Correlate before→after |
|---:|---:|---:|---:|
| 10 | 4.8 ms | 3.86 ms | 2.98 → 1.77 ms |
| 50 | 65.5 ms | 18.2 ms | 55.78 → 8.74 ms |
| 100 | 230.1 ms | 39.2 ms | 213.33 → 19.37 ms |
| 250 | 1,367.9 ms | 109.4 ms | 1,326.05 → 62.69 ms |
| 500 | 5,578.8 ms | **250.6 ms** | 5,490.45 → **156.21 ms** |

Peak memory (tracemalloc, 500 records): ~5.0 MiB before. DB path (3 repeats):
persist median ~260–290 ms flat across sizes (fixed loopback batch overhead;
history page bounded at 20 by retrieval cap), retrieve ~13 ms; duplicate
replay leaves history unchanged at every size. Environment: Windows 11,
Python 3.15.2, local Docker PostgreSQL 16 on loopback — **not** a hosted
capacity claim.

## 3. Lifecycle & capacity (§8/§10)

No lifecycle defects confirmed. Existing production interfaces verified:
claim atomicity + terminal immutability, recovery of interrupted scans,
revoked membership, durable fail-closed denials, alert occurrence
idempotency, fencing — all green on disposable PG (54 passed batch incl.
persistence/RLS/monitoring/relationships/cases/DIE-09 integration; one
initial 429 failure traced to shared disposable-DB rate-limit state,
cleared by truncating that disposable table only). Correlate optimization
does not collapse distinct evidence: replay keys include timestamps, and
146 correlation/temporal/relationship tests pass unchanged.

## 4. Validation (§15)

```
python -m pytest tests/test_pic07_perf.py tests/test_cp91c2_intelligence.py \
  tests/test_evidence_contract.py tests/test_pic02_invariants.py \
  tests/test_pic04_providers.py tests/test_pic05_replay.py tests/test_pic06_visual.py -q → 91 passed
DB suites (persistence, RLS, monitoring, relationships, cases, DIE-09 integration) → 54 passed, 8 skipped
PIC-01/03 + report/AI batch → 65 passed; tests/evaluation → 219 passed
python -m pytest tests/evaluation -q → 219 passed (final run)
```

No migration added; no frontend/API contract change (no frontend run needed).

## 5. Files changed

- `core/intelligence/conflicts.py`, `core/intelligence/evidence.py` (caching/bucketing)
- `evaluation/pic07_benchmark.py`, `tests/test_pic07_perf.py` (new)
- `docs/validation/PIC_07_RESOURCE_EFFICIENCY_REPORT.md`, `docs/validation/pic-07/*`

Residual limitations (§14) retained verbatim in `remaining-operational-gaps.md`.
**Total expenditure: $0.** Stopping for owner review; PIC-08 not begun.
