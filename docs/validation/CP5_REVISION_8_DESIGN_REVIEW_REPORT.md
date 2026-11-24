# CP5 Revision 8 — Design Review Report

## 1. Revision identifier and date

- **Revision:** CP5 Rev 8
- **Date:** 2026-11-23
- **Status:** **DESIGN ONLY — PENDING OWNER APPROVAL**
- **Baseline branch/HEAD:** `main` @ `bc245cd06d1a372671845616279dc95bcb2e400f` (unchanged during this task)

## 2. Baseline and resulting hashes

| Artifact | SHA-256 |
|---|---|
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev7 baseline, before Rev8) | `d88a007f2f0f26ff487fd3b303aa95d9db66f2a619935e4b8921ae7bab5094bb` |
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev8 result) | `6b431cd5a0922eb299f6ac3a1ea20097c75c210df2af8c76b1694f89cb92acb9` |

## 3. Exact files changed

| File | Action |
|---|---|
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` | Modified (design-only Rev8 correction) |
| `docs/validation/CP5_REVISION_8_DESIGN_REVIEW_REPORT.md` | Created (this report) |

No application code, frontend, migration, database, infrastructure, environment, or configuration files were changed.

## 4. Root cause of the Rev7 reservation defect

Rev7 §3.9.1 defined a single CTE reservation statement with two intended paths:

- **Path A (new key):** `decision.action='insert'`.
- **Path B (expired eligible reuse):** `decision.action='reuse_expired_terminal'`, to be handled by `ON CONFLICT DO UPDATE`.

The INSERT candidate source was:

```sql
FROM input i
JOIN decision d ON d.action = 'insert'
```

but the conflict update predicate required:

```sql
WHERE (SELECT action FROM decision) = 'reuse_expired_terminal'
```

This is logically incompatible. When the precomputed decision is `reuse_expired_terminal`, the INSERT CTE produces no row, so PostgreSQL never attempts the INSERT and never reaches `ON CONFLICT DO UPDATE`. As a result, Path B was unreachable. Expired eligible T1–T6 reservations could not be reused by the documented SQL, contradicting the stated behavior table and allowlist.

A second risk was present: the conflict predicate trusted a precomputed decision CTE. Even if the INSERT source had been fixed, a precomputed decision is not sufficient as the sole conflict-time safety check under PostgreSQL READ COMMITTED snapshot semantics and concurrent event-state transitions. Rev8 removes this trust model.

## 5. Before/after explanation of the corrected reservation algorithm

### Before (Rev7, defective)

- Single CTE statement with precomputed `decision`.
- INSERT source filtered to `action='insert'`.
- ON CONFLICT DO UPDATE guarded by precomputed decision = `reuse_expired_terminal`.
- Path B unreachable.
- Conflict-time safety not independently revalidated against locked current rows.

### After (Rev8, corrected)

- **Transaction-level algorithm** (not a single contradictory CTE).
- **Step 1:** `SELECT ... FROM ai_idempotency_records WHERE key... FOR UPDATE` locks the exact idempotency row if present.
- **Step 2A:** if no row, attempt `INSERT ... ON CONFLICT (org,user,hash) DO NOTHING RETURNING`. RETURNING row => `reserved=true`.
- **Step 2B:** if insert lost conflict, re-read and lock the conflicting row; fall through to classification. If row missing after conflict loss, fail closed (`40001`/tx error mapping).
- **Step 3:** if locked row has `expires_at >= clock_timestamp()` (equality included), return `conflict_active`.
- **Step 4:** if strictly expired, lock linked `ai_usage_events` row `FOR UPDATE` for same request/org. Missing => `preserve_missing_event`.
- **Step 5:** independently evaluate exact T1–T6 tuple. Non-allowlisted => `preserve_unresolved`.
- **Step 6:** atomically `UPDATE ai_idempotency_records` only where same key, same `request_id`, and `expires_at < clock_timestamp()` still hold at write time; RETURNING => `reserved=true`.
- **Step 7:** any race/lost update/tx error => fail closed. No admission, no quota increment, no attempt insertion, no provider call.

This makes both Path A and Path B executable and makes write-time eligibility independent of the precomputed decision.

## 6. Complete corrected SQL / transaction pseudocode

The complete corrected transaction-level algorithm is in `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` §3.9.1 under "Reservation algorithm (Rev8 — corrected, transaction-level, PostgreSQL 16)". It includes:

- Canonical T1–T6 SQL predicate fragment.
- Step 1–7 transaction pseudocode/SQL.
- Authoritative behavior contract table.
- Concurrency/lock-order analysis.
- Invariants.
- 20-case implementation-gate matrix.

Key corrected write paths (excerpt):

```sql
-- Path A
INSERT INTO ai_idempotency_records (...)
VALUES (:org,:user,:hash,:new_request_id,NULL,clock_timestamp(),clock_timestamp()+:ttl)
ON CONFLICT (organization_id, user_id, idempotency_key_hash) DO NOTHING
RETURNING request_id;

-- Path B (only after Steps 1,3,4,5 pass under locks)
UPDATE ai_idempotency_records r
SET previous_request_id = r.request_id,
    request_id = :new_request_id,
    created_at = clock_timestamp(),
    expires_at = clock_timestamp() + :ttl
WHERE r.organization_id = :org
  AND r.user_id = :user
  AND r.idempotency_key_hash = :hash
  AND r.request_id = :r_request_id
  AND r.expires_at < clock_timestamp()
RETURNING r.request_id;
```

## 7. PostgreSQL 16 concurrency reasoning

### Established by static reasoning

- **Path A reachability:** new-key insert is no longer gated by `decision='insert'`; it is attempted when Step 1 finds no row.
- **Path B reachability:** expired eligible reuse performs an UPDATE after independent checks; it does not depend on an INSERT candidate row.
- **Strict expiry:** reuse requires `expires_at < clock_timestamp()` in classification and rechecked in Step 6 UPDATE WHERE; equality returns `conflict_active`.
- **Authoritative result:** only RETURNING row yields `reserved=true`.
- **Fail-closed:** missing row after conflict loss, failed reuse UPDATE, SQL error, or tx rollback => no admission/provider/quota side effects.
- **No broad predicate:** eligibility remains exact T1–T6.

### PostgreSQL-specific cautions (implementation-gate, not statically proven)

- **READ COMMITTED snapshot behavior:** statements see committed rows at statement start. The Rev8 algorithm mitigates this by taking row locks and performing fresh checks in subsequent statements; however, actual behavior must be tested on PostgreSQL 16.
- **ON CONFLICT concurrency:** `INSERT ... ON CONFLICT DO NOTHING` conflict behavior under concurrent first inserts must be tested, including re-read/lock of the conflicting row.
- **Lock order/deadlocks:** reservation locks idempotency then usage_event; cleanup locks idempotency then evaluates event; reconciliation/finalization locks usage_event. Compatible lock ordering or bounded deadlock/serialization retry must be verified.
- **Cleanup/reservation races:** `SKIP LOCKED` avoids blocking but does not prove correctness; tests must confirm no eligible row is deleted while a successful reuse is in progress, and no reuse occurs on a row cleanup legitimately deleted.
- **Event-state transition races:** concurrent finalize/reconcile may change usage_event tuples; Step 5/6 must be tested against commit ordering.

**Conclusion from static reasoning:** the Rev7 logical defect is corrected in the design, and the Rev8 algorithm is *structured* to be safe under the documented PostgreSQL concurrency model. It is **not** claimed as proven correct by execution. PostgreSQL 16 implementation-gate tests are required before implementation.

## 8. 20-case implementation-gate matrix

The complete 20-case matrix is included in design doc §3.9.1 and reproduced here in summary form. No case is marked passed.

| # | Scenario | Expected reserved/outcome | Admission allowed | Quota/provider side effects |
|---:|---|---|---:|---:|
| 1 | New key, no competitor | `true/reserved` | Yes | Only after admission tx |
| 2 | Two simultaneous first reservations | one `true/reserved`, one `false/conflict_active` | Winner only | Loser: none |
| 3 | Active reservation | `false/conflict_active` | No | None |
| 4 | Expired T1 reservation | `true/reserved` | Yes | Only after admission tx |
| 5 | Expired T2 reservation | `true/reserved` | Yes | Only after admission tx |
| 6 | Expired T3 reservation | `true/reserved` | Yes | Only after admission tx |
| 7 | Expired T4 reservation | `true/reserved` | Yes | Only after admission tx |
| 8 | Expired T5 reservation | `true/reserved` | Yes | Only after admission tx |
| 9 | Expired T6 reservation | `true/reserved` | Yes | Only after admission tx |
| 10 | Expired unresolved provider outcome (N1) | `false/preserve_unresolved` | No | None |
| 11 | Expired accounting-incomplete (N2) | `false/preserve_unresolved` | No | None |
| 12 | Expired pending admission (N3) | `false/preserve_unresolved` | No | None |
| 13 | Expired pending provider execution (N4) | `false/preserve_unresolved` | No | None |
| 14 | Missing linked event (N5) | `false/preserve_missing_event` | No | None |
| 15 | Linked event mismatched organization | `false/preserve_missing_event` | No | None |
| 16 | Two simultaneous reuse attempts, same expired eligible key | one `true/reserved`, one `false/conflict_active` | Winner only | Loser: none |
| 17 | Expiry boundary equality | `false/conflict_active` | No | None |
| 18 | Reservation transaction failure | SQL/tx error, fail-closed | No | None |
| 19 | Concurrent cleanup worker vs reservation reuse | winner `true/reserved` or fail-closed; no unsafe admission | Only successful reservation winner | None for fail-closed |
| 20 | Concurrent event-state transition/reconciliation vs reuse | `true/reserved` only if independent T1–T6 still holds; else `false/preserve_unresolved` or fail-closed | Only if `true/reserved` | None unless `true/reserved` |

## 9. Cleanup race analysis

Design doc §3.9.2 and §10.1.1 now document:

- Reservation and cleanup use identical T1–T6 predicate and strict expiry `< clock_timestamp()`.
- Cleanup selects candidates with `FOR UPDATE OF r SKIP LOCKED`; reservation locks exact key row with `FOR UPDATE`.
- Compatible lock order: idempotency row first, then usage-event evaluation. No opposing order introduced.
- If reservation holds lock, cleanup skips; later cleanup re-evaluates.
- If cleanup wins and deletes a T1–T6-eligible expired row, a concurrent reservation attempting reuse after deletion gets no row/error and must fail closed (no admission).
- `SKIP LOCKED` is not sufficient for correctness; eligibility requires canonical predicate and strict expiry against locked/current rows.
- Concurrent usage-event transitions remain implementation-gate tests (case 20 and cleanup/reconcile races).

## 10. Independent review findings

| ID | Severity | Area | Finding | Disposition |
|---|---|---|---|---|
| R8-R1 | Low | §10.1.1 heading | Heading still reads "Rev7 B2/B3/B4"; content is compatible with Rev8 but version label is stale. | Recorded only; no direct contradiction. Can be relabeled in a later editorial pass. |
| R8-R2 | Low | §14 concurrency scenarios 1-3 | Pre-Rev8 summary scenarios overlap with the new 20-case matrix. | Recorded only; not contradictory because scenario 19 references the authoritative matrix. |
| R8-R3 | Medium (implementation-gate) | Lock order deadlock risk | Reservation takes idempotency then usage_event lock; reconciliation/finalization may lock usage_event in other flows. | Documented in §3.9.1 and §23 as implementation-gate/retry-policy requirement; no unsafe design claim made. |
| R8-R4 | None | State 11 / constraints / attempt lifecycle / definer search_path / UTC / denominator / TTL / pricing / partial tokens / derived-only counters / quota-denied tx / auth matrix | Reviewed for direct contradictions introduced by Rev7/Rev8. | No direct contradiction found requiring design change in this pass. |

No additional blocking design contradiction was fixed beyond the reservation defect and required consistency updates.

## 11. Remaining owner decisions

| # | Decision | Status |
|---|---|---|
| 1 | Separate definer owner roles (3 NOLOGIN NOBYPASSRLS roles) | Pending owner approval |
| 2 | Maintenance identity Option 1 vs 2 | Pending owner approval |
| 3 | `finalize_ai_usage_accounting` phase 2 vs MVP derived-only | Pending owner approval |
| 4 | Per-attempt timeout retune (12s proposed) | Pending owner approval |
| 5 | Idempotency TTL 24h / optional key / 409 no-replay | Pending owner approval |
| 6 | Deadlock/serialization retry policy for reservation/reconciliation races | Implementation-gate; owner/product sign-off if policy needs to be fixed |

## 12. Explicit limitations

- **No SQL executed.**
- **No database tests run.**
- **No PostgreSQL concurrency behavior proven by execution.**
- **No implementation, migration, frontend, config, or infrastructure changes made.**
- The 20-case matrix is an implementation-gate requirement only; all cases remain untested.
- Static reasoning supports the corrected design, but PostgreSQL 16 lock/snapshot/deadlock behavior must be validated before implementation.

## 13. Confirmation that existing working tree was preserved

- Git working tree before/after: only expected untracked CP5 docs present; no unrelated files modified, staged, committed, reset, stashed, or discarded.
- Pre-existing untracked CP5 docs (`CP5_REVISION_3/4/5/6/7` reports, Rev7 ledger, CP5 design doc) remained present; Rev8 report added.