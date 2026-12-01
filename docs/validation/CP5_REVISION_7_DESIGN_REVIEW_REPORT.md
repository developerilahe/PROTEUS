# CP5 Revision 7 — Design Review Report

## 1. Revision identifier and date

- **Revision:** CP5 Rev 7
- **Date:** 2026-11-23
- **Status:** **DESIGN ONLY — PENDING OWNER APPROVAL**
- **Baseline:** `main` @ `bc245cd06d1a372671845616279dc95bcb2e400f` (branch `main`, in sync with `origin/main` at inspection time)

## 2. Files modified

| File | Change | SHA-256 (post-Rev7) |
|---|---|---|
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` | Targeted Rev7 corrections B1–B7, I1–I7; Rev7 history/status/acceptance/matrices/confirmations | `d88a007f2f0f26ff487fd3b303aa95d9db66f2a619935e4b8921ae7bab5094bb` |

## 3. Files inspected read-only

- `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (pre-Rev7 baseline, SHA-256 `085cb47b686ef74b8b4355d2f0f002897e31e6d49a01a4fc28f7ef050d37e1f6`)
- `docs/validation/CP5_REVISION_6_DESIGN_REVIEW_REPORT.md` (context only)
- `core/ai_analyst.py` (verified timeout/fallback behavior: default timeout 30s, fallback model, two-attempt flow)
- `core/ai_limits.py`, `core/ratelimit.py` (timeout/rate-limit context)
- `frontend/src/components/DomainAiPanel.tsx` (verified 28s `AbortController` timeout)
- `frontend/src/components/FloatingAiAssistant.tsx` (verified 28s `AbortController` timeout)
- `tenancy/service.py`, `tenancy/db_context.py` (CP3 tx/context compatibility, read-only)
- `db/config.py`, `migrations/versions/0004_tenancy.py`, `migrations/versions/0005_persistent_intelligence.py` (role/RLS/definer precedent, read-only)
- Git state: `git status --short`, branch/HEAD inspection

No source code, migrations, tests, frontend behavior, config, or infrastructure files were modified.

## 4. Summary of changes

Rev7 is a targeted design correction pass over the Rev6 CP5 design. It makes the design internally consistent without changing CP5 scope or authorizing implementation.

- **B1:** Replaced mixed attempt status model with authoritative lifecycle `started/succeeded/failed/unavailable`; moved timeout/malformed/provider errors to `failure_category`; defined `usage_event_id` + denormalized `organization_id` composite FK and RLS parent-join rule.
- **B2:** Replaced duplicated/contradictory state summaries with one canonical 11-state table (§5.3.1). Added state 11 for marker-commit pre-provider persistence failure (T3). Enforced `provider_started_at` NOT NULL iff provider may have occurred/confirmed; removed Rev6 "set or NULL*" allowance.
- **B3:** Enforced strict expiry `expires_at < clock_timestamp()`; equality is active conflict. Reservation SQL now returns authoritative `reserved` from `RETURNING` only and maps insert-loser to `reserved=false, conflict_active`. Documented concurrent first-insert case. Unified T1–T6 allowlist across reservation, cleanup, and state table.
- **B4:** Completed definer contracts for every SECURITY DEFINER function: per-domain NOLOGIN NOBYPASSRLS owners, table/column privileges, explicit RLS policies, FORCE RLS, EXECUTE grants, PUBLIC revoke, context validation, failure behavior, caller roles. Added cleanup `UPDATE(expires_at)` lock-only privilege/policy for `FOR UPDATE`.
- **B5:** Standardized all definers to `SET search_path = pg_catalog, proteus_app`; removed `pg_catalog, public`; documented public CREATE revocation, schema qualification, no dynamic SQL.
- **B6:** Defined canonical UTC `timestamptz` expressions for day/month/window boundaries; forbade `timestamp without time zone` assignment forms; specified non-UTC session timezone validation.
- **B7:** Made rate-limit window validation structurally safe by guarding denominator with `CASE WHEN window_seconds > 0 ...`; invalid windows produce no upsert, no counter write, `valid_window=false`, fail-closed 500. Tests specified for 0, -1, 60, 900, 3600.
- **I1:** Added coherent timing budget: 12s/attempt, 2 attempts, 2s overhead, 26s logical deadline < 28s frontend abort; reconciliation threshold = logical deadline + 120s grace. Reconciliation SQL/contract uses logical deadline, not per-attempt timeout.
- **I2:** Derived TTL floor from logical deadline + reconciliation grace + safety margin; documented that unresolved expired records remain non-reusable.
- **I3:** Pricing selected as-of `attempt.started_at` with immutable persisted pricing reference; config changes during request do not reprice started attempts.
- **I4:** Defined field-level token completeness; partial attempt is `partial` (not `unavailable`) and contributes known fields; aggregate completeness is per-field.
- **I5:** Made MVP decision explicit: token/cost counters derived from `ai_provider_attempts`, not maintained. Phase 2 finalization function contract fully specified if enabled.
- **I6:** Documented quota-denied persistence as separate tx after admission rollback; failure returns 429/503 with no side effects and records persistence-failure metric; no guarantee every denied request has persisted row.
- **I7:** Selected single authoritative written predicate (T1–T6) duplicated verbatim in reservation/cleanup SQL with shared validation test; no DB helper added.

## 5. B1–B7 resolution matrix

| ID | Design sections | Original contradiction/defect | Exact correction | Why resolved | Remaining assumption/limitation |
|---|---|---|---|---|---|
| B1 | §3.1, §3.8, §5.3.2, §6.1, §10.3 | Attempt statuses mixed lifecycle and failure categories; `usage_event_request_id` inconsistent; tenant consistency unclear. | Statuses `started/succeeded/failed/unavailable`; failures in `failure_category`; parent `usage_event_id` + denormalized `organization_id` with composite FK to `ai_usage_events(id,organization_id)`; RLS validates parent; adapter never returns `started`. | One lifecycle enum, one parent key, one tenant-integrity rule. | Denormalized org is integrity-only. |
| B2 | §3.1, §5.3.1–§5.3.3, §10.1.2 | Provider execution states allowed NULL marker; marker-commit failure invalid/unmapped; summary table contradicted constraints. | Single canonical 11-state table; CHECK `provider_started_at IS NOT NULL iff provider_outcome in ('unknown','succeeded','failed')`; state 11/T3 maps marker-commit failure to `failed/not_called/finalized/persistence_error,NULL`. | Every tuple is valid, constrained, and represented once. | No SQL executed; constraints are design-only. |
| B3 | §3.9.1, §3.9.2 | Active check used `>` allowing equality ambiguity; insert-loser could be misread; predicate drift. | Strict reuse requires `expires_at < clock_timestamp()`; `>=` is conflict. `reserved` true only when RETURNING row exists; insert-loser returns `reserved=false, conflict_active`; concurrent first-insert case documented. T1–T6 identical everywhere. | Equality never reusable; no admission/provider call without reservation. | Depends on PostgreSQL unique/locking behavior as specified. |
| B4 | §10.1.1–§10.3 | Definer privileges incomplete; cleanup needed FOR UPDATE privilege; single owner combined domains. | Per-domain NOLOGIN NOBYPASSRLS owners; full privilege/RLS/EXECUTE/PUBLIC/context/failure matrix; cleanup gets `UPDATE(expires_at)` lock-only + restrictive RLS policy; no RLS bypass assumption. | Least privilege is explicit and reviewable. | Single-role fallback not pre-approved. |
| B5 | §10.1.2, §10.1.3, §10.3 | `pg_catalog, public` vs `pg_catalog, proteus_app` contradiction. | All definers `SET search_path = pg_catalog, proteus_app`; public CREATE revoked; schema-qualified refs; no dynamic SQL. | One hardened search-path policy. | Requires controlled `proteus_app` schema. |
| B6 | §3.10, §7.3, §8.2 | Mixed `timestamp`/`timestamptz` UTC expressions caused session-TZ risk. | Canonical `utc_now/day_start/month_start/window_start/window_end` returning `timestamptz`; forbidden timestamp form documented; non-UTC TZ validation required. | Boundaries are session-TZ independent. | Validation not executed. |
| B7 | §8.2 | CTE filter not structurally safe; invalid window could divide or write. | Denominator guarded by `CASE WHEN window_seconds > 0 THEN ... ELSE NULL`; invalid window => no upsert, no counter write, `valid_window=false`, fail-closed 500. Tests 0,-1,60,900,3600. | Unsafe arithmetic/counter writes impossible for invalid windows. | App must map invalid result to 500. |

## 6. I1–I7 resolution matrix

| ID | Design sections | Original contradiction/defect | Exact correction | Why resolved | Remaining assumption/limitation |
|---|---|---|---|---|---|
| I1 | §5.2, §5.3.4, §10.1.2 | Two 30s attempts exceeded 28s frontend abort; reconciliation used per-attempt timeout. | 12s/attempt ×2 + 2s overhead = 26s logical deadline < 28s frontend abort; reconciliation uses `logical_deadline + 120s grace`; SQL/signature updated. | Coherent end-to-end budget; active fallback not stale-classified early. | Needs timeout retune approval/config change. |
| I2 | §3.9 | TTL floor not tied to complete logical deadline+grace. | TTL >= logical deadline + reconciliation grace + safety margin (180s floor, 24h default); unresolved expired records remain non-reusable. | TTL cannot authorize reuse of unresolved requests. | 24h remains product default. |
| I3 | §3.6, §3.8, §6.4 | Pricing as-of finalization; mutable during request. | Select price where `effective_from <= attempt.started_at`; persist immutable pricing reference on attempt; config changes affect only later attempts. | Reproducible cost from persisted data. | Price rows must exist for model/provider. |
| I4 | §3.8, §6.2, §6.3 | Partial token attempts could become unavailable; aggregates ambiguous. | Field-level `token_source`; per-field aggregate completeness; partial contributes known values and never becomes unavailable. | Partial data preserved accurately. | No token estimation in MVP. |
| I5 | §3.4, §7.3, §7.6, §10.3 | Finalization/counter maintenance ambiguous. | MVP: token/cost counters derived from attempts, not maintained; requests counter only. Phase 2 function fully specified (idempotent, single tx, retry-safe, no partial mutation, no invented values). | No half-maintained state. | Phase 2 owner decision required. |
| I6 | §5.1 | Quota-denied persistence implied guaranteed audit row. | Separate tx C after B rollback; tx C failure => 429/503, no side effects, persistence-failure metric; explicitly not guaranteed for every denied request. | No false durability claim. | Observability gap accepted/metric required. |
| I7 | §3.9.1, §3.9.2, §10.1.1 | Reservation/cleanup predicates could drift. | Single authoritative written T1–T6 predicate duplicated verbatim in reservation and cleanup SQL; shared validation test required; divergence is blocking. No DB helper added. | One source specification, two identical implementations. | Requires disciplined review/test enforcement. |

## 7. Remaining unresolved decisions or risks

| # | Decision/risk | Why unresolved | Owner action required |
|---|---|---|---|
| 1 | Separate definer owner roles | Security/ops role provisioning is deployment-specific; single-role fallback not pre-approved. | Approve creation/management of three CP5 definer roles. |
| 2 | Maintenance identity (Option 1 vs 2) | Cross-org reconciliation needs an approved operational identity. | Choose Option 1 dedicated maintenance identity or Option 2 approved org-scoped path. |
| 3 | Per-attempt timeout retune | Current code/default is 30s; design proposes 12s to fit 28s frontend abort. | Approve config/behavior retune. |
| 4 | `finalize_ai_usage_accounting` phase 2 | MVP is derived-only by design. | Decide whether/when to enable phase 2 counter maintenance. |
| 5 | Idempotency key optionality / TTL | Product semantics and defaults affect client behavior. | Confirm optional key, 24h TTL, 409 no-replay. |
| 6 | SQL not executed | Documentation-only task; PostgreSQL behavior/RLS/locking untested. | Run implementation-gate PG16 tests before any migration/implementation. |

## 8. Confirmation

- **No implementation, migration, frontend, configuration, or infrastructure changes were made.** Confirmed.
- **No Git commit, reset, stash, or destructive operation was performed.** Confirmed.
- **Existing working-tree changes were preserved.** Confirmed; pre-existing dirty/untracked files remain untouched. Rev7 changes are limited to the CP5 design doc and this report.

## 9. Validation note

This is a design-only, static review. No SQL was executed, no migrations were run, no database state was changed, and no application/runtime tests were performed. Compatibility observations are based on read-only inspection of current repository files.