# CP5 Rev 7 — Change Ledger (Before / After)

**Status:** DESIGN ONLY — PENDING OWNER APPROVAL  
**Date:** 2026-11-23  
**Scope:** Targeted Rev6 review corrections B1–B7, I1–I7 applied to `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`.

## Baseline / evidence

| Item | Value |
|---|---|
| Pre-Rev7 design doc SHA-256 | `085cb47b686ef74b8b4355d2f0f002897e31e6d49a01a4fc28f7ef050d37e1f6` |
| Post-Rev7 design doc SHA-256 | `d88a007f2f0f26ff487fd3b303aa95d9db66f2a619935e4b8921ae7bab5094bb` |
| Rev7 report | `docs/validation/CP5_REVISION_7_DESIGN_REVIEW_REPORT.md` |
| Git state | No commit/reset/stash/push; existing working-tree changes preserved. |

> Note: The pre-Rev7 design doc was an untracked working-tree file (not a git-tracked baseline), so this ledger records the explicit before/after text blocks applied during Rev7. It is intended to make review possible without uploading the full prior document.

---

## Change 1 — Header/status/date

**Before**
```md
**Date:** 2026-11-22  
**Status:** **DESIGN ONLY — PENDING APPROVAL.** No CP5 code, migration, table, infrastructure, or frontend change has been made.  
```

**After**
```md
**Date:** 2026-11-23  
**Status:** **DESIGN ONLY — PENDING OWNER APPROVAL (Rev 7).** No CP5 code, migration, table, infrastructure, or frontend change has been made.  
```

## Change 2 — Revision history

**Before**
```md
| Rev 6 | 2026-11-22 | Targeted remediation B1-B4/I1-I7: canonical idempotency T1-T5 predicate shared by reservation/cleanup; RLS-safe cleanup definer model; provider attempt/state/marker/constraint consistency; complete definer privilege/RLS matrix and trusted search_path; quota reservation bound to pending usage event; UTC timestamptz convention; logical-request fallback deadline; rate-limit window validation before arithmetic; authoritative API authz matrix; exactly-once terminology corrected. | Current (DESIGN ONLY — PENDING APPROVAL) |
```

**After**
```md
| Rev 6 | 2026-11-22 | Targeted remediation B1-B4/I1-I7: canonical idempotency T1-T5 predicate shared by reservation/cleanup; RLS-safe cleanup definer model; provider attempt/state/marker/constraint consistency; complete definer privilege/RLS matrix and trusted search_path; quota reservation bound to pending usage event; UTC timestamptz convention; logical-request fallback deadline; rate-limit window validation before arithmetic; authoritative API authz matrix; exactly-once terminology corrected. | Superseded |
| Rev 7 | 2026-11-23 | Rev6 review remediation B1-B7/I1-I7: single provider-attempt lifecycle (`started/succeeded/failed/unavailable`) with `failure_category`; canonical usage-event state table incl. pre-provider persistence-failure state; strict `expires_at < clock_timestamp()` reuse with authoritative insert-loser outcome; per-domain definer owners and full privilege/RLS contract incl. `FOR UPDATE` privileges; single `pg_catalog, proteus_app` search_path; canonical UTC bucket expressions; structurally guarded rate-limit denominator; timeout/fallback/frontend budget; TTL vs deadline; pricing as-of attempt start; field-level partial token aggregation; derived token/cost accounting in MVP; quota-denied persistence failure documented; predicate single-source strategy fixed. | Current (DESIGN ONLY — PENDING OWNER APPROVAL) |
```

## Change 3 — Usage-event indexes / composite FK target (B1)

**Before**
```md
Indexes: `(organization_id, created_at DESC)`, `(user_id, created_at DESC)`, `(outcome)`, `(provider_outcome, accounting_state)`, unique `request_id`.
```

**After**
```md
Indexes: `(organization_id, created_at DESC)`, `(user_id, created_at DESC)`, `(outcome)`, `(provider_outcome, accounting_state)`, unique `request_id`, unique `(id, organization_id)` (composite FK target for `ai_provider_attempts`).
```

## Change 4 — Usage-event state model summary removed; constraints made authoritative (B2)

**Before**
```md
**State model (Rev4, Finding B/C):** Canonical tuples and transitions are defined in §5.3.1–§5.3.2. Summary:

| # | State | outcome | provider_outcome | accounting_state | provider_started_at | finalized_at |
|---|---|---|---|---|---|---|
| 1 | Admitted, provider not started | `pending` | `not_called` | `admitted` | NULL | NULL |
| 2 | Provider call started, outcome unknown | `pending` | `unknown` | `admitted` | set | NULL |
| 3 | Provider success, accounting persisted | `succeeded` | `succeeded` | `finalized` | set* | set |
| 4 | Provider success, accounting finalization failed | `accounting_incomplete` | `succeeded` | `finalization_failed` | set* | set (best-effort) |
| 5 | Provider failure confirmed, accounting finalized | `failed` | `failed` | `finalized` | set* | set |
| 6 | Provider outcome unknown after crash/stale provider execution | `provider_outcome_unknown` | `unknown` | `finalized` | set | set |
| 7 | Input refused before provider call | `refused_input` | `not_called` | `finalized` | NULL | set |
| 8 | Provider unavailable/not configured before call | `not_configured` | `not_called` | `finalized` | NULL | set |
| 9 | Quota denied before provider call | `quota_denied` | `not_called` | `finalized` | NULL | set |
| 10 | Admitted, provider never started, abandoned | `abandoned_pre_provider` | `not_called` | `finalized` | NULL | set |

Transitions are monotonic/idempotent; never mark confirmed provider success as failure; never invent tokens/cost; never refund quota on accounting failure; never create a second logical event.
```

**After**
```md
**State model (Rev7 B2):** The single authoritative tuple/transition table is §5.3.1. This section intentionally keeps no second copy, because duplicated state tables were the source of the Rev6 contradictions. The database CHECK constraints above are derived from that table, and reservation/cleanup allowlists (§3.9.1) reference the same terminal tuples.

Transitions are monotonic/idempotent; never mark confirmed provider success as failure; never invent tokens/cost; never refund quota on accounting failure; never create a second logical event.
```

## Change 5 — Usage-event DB constraints (B1/B2)

**Before**
```md
**Required DB constraints (Rev6 B4, implementation gate):** CHECK/outcome enums for `outcome, provider_outcome, accounting_state, failure_category`; CHECK `provider_started_at IS NULL` for pre-provider terminal states (7,8,9,10,1) and NOT NULL for states where provider may have started/confirmed (2,3,4,5,6); CHECK `finalized_at IS NOT NULL` when `accounting_state IN ('finalized','finalization_failed')`; CHECK `completed_at IS NOT NULL` when finalized terminal; CHECK `quota_reserved_at IS NULL OR quota_reserved_at >= started_at`; nonnegative token/cost fields; FK/unique constraints as specified; attempt status enum includes `started,succeeded,failed,timeout,malformed_response`; attempt `usage_event_request_id`/org consistent with parent event.
```

**After**
```md
**Required DB constraints (Rev7 B1/B2, implementation gate).** The canonical tuple table in §5.3.1 is the single source; these constraints are its SQL projection.

- Enum CHECKs: `outcome IN ('pending','succeeded','accounting_incomplete','failed','provider_outcome_unknown','refused_input','not_configured','quota_denied','abandoned_pre_provider')`; `provider_outcome IN ('not_called','unknown','succeeded','failed')`; `accounting_state IN ('admitted','finalized','finalization_failed')`; `failure_category IN ('quota','rate_limit','input_refused','timeout','provider_http','malformed_response','persistence_error','interrupted','not_configured','abandoned')` or NULL.
- Provider-start marker: `CHECK ((provider_outcome IN ('unknown','succeeded','failed')) = (provider_started_at IS NOT NULL))`. No provider execution state may exist with a NULL marker; no pre-provider state may carry a marker. This replaces the Rev6 "set or NULL" allowance.
- Pre-provider terminal persistence failure is its own canonical state: `outcome='failed' AND provider_outcome='not_called' AND accounting_state='finalized' AND failure_category='persistence_error' AND provider_started_at IS NULL`.
- Outcome/provider consistency: `provider_outcome='succeeded'` requires `outcome IN ('succeeded','accounting_incomplete')`; `outcome='accounting_incomplete'` requires `provider_outcome='succeeded' AND accounting_state='finalization_failed' AND failure_category='persistence_error'`; `provider_outcome='failed'` requires `outcome='failed' AND accounting_state='finalized' AND failure_category IN ('timeout','provider_http','malformed_response')`; `provider_outcome='unknown'` requires either (`outcome='pending' AND accounting_state='admitted' AND finalized_at IS NULL`) or (`outcome='provider_outcome_unknown' AND accounting_state='finalized' AND failure_category='interrupted'`).
- Terminal timestamps: `accounting_state='admitted'` implies `outcome='pending' AND finalized_at IS NULL AND completed_at IS NULL`; `accounting_state IN ('finalized','finalization_failed')` implies `finalized_at IS NOT NULL AND completed_at IS NOT NULL`.
- Ordering: `quota_reserved_at IS NULL OR quota_reserved_at >= started_at`; `provider_started_at IS NULL OR provider_started_at >= started_at`; `completed_at IS NULL OR completed_at >= started_at`.
- Nonnegative token/cost fields on events and attempts.
- `ai_provider_attempts`: `status IN ('started','succeeded','failed','unavailable')`; `status='started'` implies `completed_at IS NULL`; terminal status implies `completed_at IS NOT NULL AND completed_at >= started_at`; `status='succeeded'` implies `failure_category IS NULL`; `status IN ('failed','unavailable')` implies `failure_category IN ('timeout','provider_http','malformed_response','persistence_error','interrupted','not_configured')`; `failure_category` is never present on `succeeded`. `timeout` and `malformed_response` are failure categories, never statuses.
- Parent/tenant binding: `ai_provider_attempts` stores `usage_event_id` and denormalized `organization_id`, with `FOREIGN KEY (usage_event_id, organization_id) REFERENCES ai_usage_events(id, organization_id) ON DELETE CASCADE`. The denormalized `organization_id` is constraint-enforcement only; it is never trusted as an authorization source, and the RLS policy still validates the parent event.
```

## Change 6 — MVP token/cost counters derived, not maintained (I5)

**Before**
```md
- `reserved_*` supports phase-2 token/cost enforcement; MVP only increments/checks `requests`, while finalization stores token/cost consumption for visibility.
```

**After**
```md
- Token/cost columns are **not maintained in MVP** (Rev7 I5). `requests` is the only counter mutated by `reserve_ai_request_quota`. `reserved_tokens`, `reserved_cost_micros`, `consumed_tokens`, and `consumed_cost_micros` stay `0` and exist for phase 2 token/cost enforcement. MVP usage visibility is **derived at query time** from `ai_provider_attempts` (§6.3); the counters must never be presented as if they were maintained. No half-maintained state is permitted.
```

## Change 7 — Pricing as-of attempt start (I3)

**Before**
```md
- A price update is a new row/version, never an edit of historical pricing; cost rows retain `pricing_version`.
```

**After**
```md
- A price update is a new row/version, never an edit of historical pricing; cost rows retain `pricing_version`, `pricing_effective_from`, and `pricing_model`.
- **Price selection is as-of the provider attempt's `started_at`** (Rev7 I3): the applicable row is the one with the greatest `effective_from <= attempt.started_at`. A price row created during a logical request therefore never reprices an attempt that already started. Each attempt stores its own immutable pricing reference, so cost is reproducible from persisted data alone (see §6.4).
```

## Change 8 — Provider attempt schema/lifecycle (B1)

**Before**
```md
One row per provider attempt (primary or fallback) per logical request. Preserves per-attempt pricing and usage independently.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `usage_event_id` | uuid NOT NULL | FK ai_usage_events(id) ON DELETE CASCADE |
| `attempt_number` | smallint NOT NULL | 1, 2, … |
| `provider` | varchar(32) NOT NULL | `Google Gemini` |
| `model` | varchar(128) NOT NULL | model used for this attempt |
| `fallback_used` | boolean NOT NULL | was this a fallback attempt? |
| `status` | varchar(24) NOT NULL | `succeeded`, `failed`, `unavailable` |
| `provider_request_id` | varchar(128) | provider request ID, if available |
| `duration_ms` | int | attempt duration |
| `started_at` | timestamptz NOT NULL | attempt start |
| `completed_at` | timestamptz | attempt end |
| `prompt_tokens` | int | provider-reported only |
| `candidate_tokens` | int | provider-reported only |
| `total_tokens` | int | provider-reported only |
| `token_source` | varchar(16) | `provider`, `partial`, `unavailable` |
| `pricing_version` | varchar(32) | version of the price row used for this attempt |
| `pricing_provider` | varchar(32) | provider of the price row |
| `pricing_model` | varchar(128) | model of the price row |
| `pricing_effective_from` | timestamptz | effective date of the price row |
| `estimated_cost_micros` | bigint | computed from this attempt's tokens × its price |
| `cost_source` | varchar(16) | `computed`, `unavailable` |

Indexes: `(usage_event_id, attempt_number)` unique; `(organization_id)` not needed (join via usage event).

**Important:** Each attempt independently preserves pricing version, provider, model, and cost. Aggregates are derived at query time.
```

**After**
```md
One row per provider attempt (primary or fallback) per logical request. Preserves per-attempt pricing and usage independently.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid NOT NULL | denormalized for tenant-consistency constraint only; never an authorization source |
| `usage_event_id` | uuid NOT NULL | parent logical request; composite FK `(usage_event_id, organization_id)` → `ai_usage_events(id, organization_id)` ON DELETE CASCADE |
| `attempt_number` | smallint NOT NULL | 1, 2, … |
| `provider` | varchar(32) NOT NULL | `Google Gemini` |
| `model` | varchar(128) NOT NULL | model used for this attempt |
| `fallback_used` | boolean NOT NULL | was this a fallback attempt? |
| `status` | varchar(24) NOT NULL | lifecycle only: `started`, `succeeded`, `failed`, `unavailable` |
| `failure_category` | varchar(32) NULL | `timeout`, `provider_http`, `malformed_response`, `persistence_error`, `interrupted`, `not_configured`; NULL for `started`/`succeeded` |
| `provider_request_id` | varchar(128) | provider request ID, if available |
| `started_at` | timestamptz NOT NULL | attempt start (durable pre-call insert) |
| `completed_at` | timestamptz | attempt end; NOT NULL once terminal |
| `duration_ms` | int | attempt duration |
| `prompt_tokens` | int | provider-reported only |
| `candidate_tokens` | int | provider-reported only |
| `total_tokens` | int | provider-reported only |
| `cached_tokens` | int | provider-reported only, when exposed |
| `token_source` | varchar(16) | `provider`, `partial`, `unavailable` (field-level, §6.3) |
| `pricing_version` | varchar(32) | version of the price row selected as-of `started_at` |
| `pricing_provider` | varchar(32) | provider of the price row |
| `pricing_model` | varchar(128) | model of the price row |
| `pricing_effective_from` | timestamptz | effective date of the selected price row |
| `estimated_cost_micros` | bigint | computed from this attempt's tokens × its selected price |
| `cost_source` | varchar(16) | `computed`, `partial`, `unavailable` |

Indexes: unique `(usage_event_id, attempt_number)`; index `(usage_event_id, organization_id)` for the composite FK/RLS parent join. No standalone `organization_id` index is needed.

**Lifecycle (Rev7 B1):** `started` is written in the same transaction as the provider-start marker, before external I/O. It is a persistence-only state; the provider adapter never returns it. Terminal statuses are `succeeded`, `failed`, `unavailable`; `timeout` and `malformed_response` are `failure_category` values, not statuses. A `started` row with no terminal update is not proof of failure; reconciliation of the parent event governs classification.

**Important:** Each attempt independently preserves pricing version, provider, model, and cost. Aggregates are derived at query time; no aggregate is stored on the parent event.
```

## Change 9 — Idempotency TTL aligned with logical deadline (I2)

**Before**
```md
**TTL default (proposed product decision):** `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS=24` (configurable). TTL must be >= `PROTEUS_AI_TIMEOUT_SECONDS + PROTEUS_AI_RECONCILIATION_GRACE_SECONDS + safety_margin`. TTL expiration does **not** prove the original provider call has stopped.
```

**After**
```md
**TTL default (proposed product decision):** `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS=24` (configurable). The minimum is derived from the complete logical-request budget, not a single provider attempt: `TTL >= logical_request_deadline + reconciliation_grace + safety_margin`, where `logical_request_deadline = max_attempts × attempt_timeout + fallback_overhead` (§5.2). With the proposed 2 × 12 s + 2 s = 26 s deadline, a 120 s reconciliation grace, and a 34 s margin, the floor is 180 s; the 24 h default is far above it. TTL expiration does **not** prove the original provider call has stopped, and it never authorizes reuse by itself: an expired record whose linked event is unresolved stays non-reusable under §3.9.1 until reconciliation classifies it.
```

## Change 10 — Canonical safe-reuse predicate and T1–T6 table (B3, I7)

**Before**
```md
**Safe-reuse allowlist (exact tuple match required):**

| Existing linked `ai_usage_events` state | Reuse allowed? | Reason |
|---|---|---|
| `outcome='succeeded', provider_outcome='succeeded', accounting_state='finalized'`, `finalized_at IS NOT NULL` | Yes, only if `expires_at <= clock_timestamp()` | Confirmed success and accounting finalized |
| `outcome='failed', provider_outcome='failed', accounting_state='finalized'`, `finalized_at IS NOT NULL` | Yes, only if expired | Confirmed provider failure and accounting finalized |
| `outcome='refused_input', provider_outcome='not_called', accounting_state='finalized'`, `finalized_at IS NOT NULL` | Yes, only if expired | Pre-provider terminal refusal |
| `outcome='not_configured', provider_outcome='not_called', accounting_state='finalized'`, `finalized_at IS NOT NULL` | Yes, only if expired | Pre-provider terminal config failure |
| `provider_outcome='unknown'` (any outcome/accounting) | **No** | Unresolved provider outcome |
| `accounting_incomplete` / `accounting_state='finalization_failed'` | **No** | Accounting unresolved/incomplete |
| `outcome='pending'` within active grace | **No** | May still be legitimately running |
| `outcome='pending'` beyond grace but not reconciled | **No** | Not safely classified; reconciliation must classify first |
| `provider_outcome_unknown` stale classified state (state 6) | **No** (default) | Unresolved external outcome; preserve for operator investigation/retention policy |
| Missing linked usage event | **No**; preserve/quarantine | Cannot prove safe |
| `quota_denied` | **No reservation should exist** | Tx B rollback removes reservation; if found, preserve+alert |

**No broad conditions.** The implementation MUST NOT use `outcome <> 'pending'`, `started_at < ...`, or any predicate that can admit unknown/incomplete/unclassified rows. Every non-allowlisted state preserves the existing reservation and returns 409.

**Canonical safe-reuse predicate (Rev6 B2 - single source of truth):**

A linked `ai_usage_events` row is reuse/cleanup eligible only when **all** of the following hold:
- `e.expires_at < clock_timestamp()` (caller checks TTL for cleanup; reservation checks via decision)
- `e.outcome/provider_outcome/accounting_state/failure_category/provider_started_at/finalized_at` match one allowlisted terminal tuple below
- linked event exists (missing/unresolvable => never eligible)

| # | Tuple (outcome, provider_outcome, accounting_state, failure_category, provider_started_at, finalized_at) | Reusable after TTL? | Cleanup eligible after TTL? | Active duplicate/otherwise? | Operator action |
|---|---|---:|---:|---|---|
| T1 | `succeeded, succeeded, finalized, NULL, IS NOT NULL, IS NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T2 | `failed, failed, finalized, IN(valid provider failure categories), IS NOT NULL, IS NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T3 | `refused_input, not_called, finalized, input_refused, IS NULL, IS NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T4 | `not_configured, not_called, finalized, not_configured, IS NULL, IS NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T5 | `abandoned_pre_provider, not_called, finalized, abandoned, IS NULL, IS NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T6 | `provider_outcome_unknown, unknown, finalized, interrupted, IS NOT NULL, IS NOT NULL` | **No** | **No** | 409/preserve | Investigate |
| T7 | `accounting_incomplete, succeeded, finalization_failed, persistence_error, IS NOT NULL, IS NOT NULL` | **No** | **No** | 409/preserve | Investigate/reconcile accounting |
| T8 | `pending, not_called, admitted, NULL, IS NULL, NULL` (state 1) | **No** | **No** | 409/preserve | Reconcile by admission grace |
| T9 | `pending, unknown, admitted, NULL, IS NOT NULL, NULL` (state 2) | **No** | **No** | 409/preserve | Reconcile by provider timeout+grace |
| T10 | missing/unresolvable linked event | **No** | **No** | 409/preserve/quarantine | Investigate |
| T11 | `quota_denied, not_called, finalized, quota, IS NULL, IS NOT NULL` | N/A - reservation must not exist; if found preserve+alert | No (preserve+alert) | 409/preserve | Investigate invariant violation |

Any tuple not matching T1-T5 exactly is non-eligible and must be preserved.
```

**After**
```md
**Strict expiry rule (Rev7 B3):** a reservation is reusable only when `expires_at < clock_timestamp()`. Equality (`expires_at = clock_timestamp()`) is **not** expired and is treated as active conflict. No other active check may be used as a substitute.

**Canonical safe-reuse predicate (Rev7 I7 — single authoritative specification):**

Strategy selected: **one written predicate specification, duplicated verbatim in the reservation and cleanup SQL, with a shared validation test.** No database helper is introduced, because a helper would add a fourth privileged definer surface with no correctness benefit. The predicate below is normative; both implementations must be textually identical after parameter substitution. A review or test that finds the two implementations disagreeing is a blocking defect, not a documentation bug.

```text
r.expires_at < clock_timestamp()
AND EXISTS (
  SELECT 1
  FROM ai_usage_events e
  WHERE e.request_id = r.request_id
    AND e.organization_id = r.organization_id
    AND e.accounting_state = 'finalized'
    AND e.finalized_at IS NOT NULL
    AND (
         (e.outcome = 'succeeded' AND e.provider_outcome = 'succeeded'
          AND e.failure_category IS NULL AND e.provider_started_at IS NOT NULL)
      OR (e.outcome = 'failed' AND e.provider_outcome = 'failed'
          AND e.failure_category IN ('timeout','provider_http','malformed_response')
          AND e.provider_started_at IS NOT NULL)
      OR (e.outcome = 'failed' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'persistence_error' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'refused_input' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'input_refused' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'not_configured' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'not_configured' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'abandoned_pre_provider' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'abandoned' AND e.provider_started_at IS NULL)
    )
)
```

| # | Tuple (outcome, provider_outcome, accounting_state, failure_category, provider_started_at, finalized_at) | Reusable after TTL? | Cleanup eligible after TTL? | Active duplicate? | Operator action |
|---|---|---:|---:|---|---|
| T1 | `succeeded, succeeded, finalized, NULL, NOT NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T2 | `failed, failed, finalized, IN('timeout','provider_http','malformed_response'), NOT NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T3 | `failed, not_called, finalized, persistence_error, NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None (provider never called) |
| T4 | `refused_input, not_called, finalized, input_refused, NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T5 | `not_configured, not_called, finalized, not_configured, NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None |
| T6 | `abandoned_pre_provider, not_called, finalized, abandoned, NULL, NOT NULL` | Yes | Yes | 409 if unexpired | None |
| N1 | `provider_outcome_unknown, unknown, finalized, interrupted, NOT NULL, NOT NULL` | **No** | **No** | 409/preserve | Investigate |
| N2 | `accounting_incomplete, succeeded, finalization_failed, persistence_error, NOT NULL, NOT NULL` | **No** | **No** | 409/preserve | Reconcile accounting |
| N3 | `pending, not_called, admitted, NULL, NULL, NULL` | **No** | **No** | 409/preserve | Reconcile by admission grace |
| N4 | `pending, unknown, admitted, NULL, NOT NULL, NULL` | **No** | **No** | 409/preserve | Reconcile by provider timeout+grace |
| N5 | missing/unresolvable linked event | **No** | **No** | 409/preserve/quarantine | Investigate |
| N6 | `quota_denied, not_called, finalized, quota, NULL, NOT NULL` | N/A — reservation must not exist | No (preserve+alert) | 409/preserve | Investigate invariant violation |

Any tuple not matching T1–T6 exactly is non-eligible and must be preserved. The older broad predicates (`outcome <> 'pending'`, age-based checks, `provider_outcome <> 'unknown'`) are forbidden.
```

## Change 11 — Reservation SQL, authoritative result, concurrent first-insert case (B3)

**Before** (summary of old behavior)
- Used `c.expires_at > clock_timestamp()` as active check.
- `decision_action` could be read as authoritative; `reserved` came from RETURNING but contract was ambiguous.
- Old T1–T5 allowlist in SQL included `persistence_error, interrupted` for failed/failed and missed T3 persistence-failure-not-called.
- No explicit concurrent first-insert analysis.

**After** (key changes)
- Active conflict: `x.expires_at >= clock_timestamp() THEN 'conflict_active'` (so equality is not expired/reusable).
- Reservation SQL uses T1–T6 canonical predicate, including T3 `failed/not_called/finalized/persistence_error,NULL`.
- Result: `reserved = (RETURNING count == 1)`; outcome is `reserved | preserve_missing_event | preserve_unresolved | conflict_active`; `reserved=false` is terminal for the request.
- Explicit concurrent first-insert case: both calculate insert, unique index serializes, loser ON CONFLICT WHERE reuse_expired_terminal is false, RETURNING empty => `reserved=false, conflict_active`, no admission/counters/provider call.

**After SQL (full)**
```sql
-- Inputs: :org, :user, :hash, :new_request_id, :ttl_interval
-- Runs in admission tx before provider call. DB time authoritative.
WITH input AS (
  SELECT :org::uuid            AS org,
         :user::uuid           AS usr,
         :hash::char(64)       AS hash,
         :new_request_id::uuid AS new_request_id,
         :ttl_interval::interval AS ttl
),
existing AS (
  SELECT r.request_id,
         r.expires_at,
         e.outcome,
         e.provider_outcome,
         e.accounting_state,
         e.failure_category,
         e.provider_started_at,
         e.finalized_at
  FROM ai_idempotency_records r
  LEFT JOIN ai_usage_events e
    ON e.request_id = r.request_id
   AND e.organization_id = r.organization_id
  WHERE r.organization_id = (SELECT org FROM input)
    AND r.user_id = (SELECT usr FROM input)
    AND r.idempotency_key_hash = (SELECT hash FROM input)
  FOR UPDATE OF r
),
decision AS (
  SELECT
    x.request_id AS old_request_id,
    x.expires_at,
    CASE
      WHEN x.request_id IS NULL THEN 'insert'
      WHEN x.expires_at >= clock_timestamp() THEN 'conflict_active'
      WHEN x.outcome IS NULL THEN 'preserve_missing_event'
      WHEN x.outcome = 'succeeded'
       AND x.provider_outcome = 'succeeded'
       AND x.accounting_state = 'finalized'
       AND x.failure_category IS NULL
       AND x.provider_started_at IS NOT NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      WHEN x.outcome = 'failed'
       AND x.provider_outcome = 'failed'
       AND x.accounting_state = 'finalized'
       AND x.failure_category IN ('timeout','provider_http','malformed_response')
       AND x.provider_started_at IS NOT NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      WHEN x.outcome = 'failed'
       AND x.provider_outcome = 'not_called'
       AND x.accounting_state = 'finalized'
       AND x.failure_category = 'persistence_error'
       AND x.provider_started_at IS NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      WHEN x.outcome = 'refused_input'
       AND x.provider_outcome = 'not_called'
       AND x.accounting_state = 'finalized'
       AND x.failure_category = 'input_refused'
       AND x.provider_started_at IS NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      WHEN x.outcome = 'not_configured'
       AND x.provider_outcome = 'not_called'
       AND x.accounting_state = 'finalized'
       AND x.failure_category = 'not_configured'
       AND x.provider_started_at IS NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      WHEN x.outcome = 'abandoned_pre_provider'
       AND x.provider_outcome = 'not_called'
       AND x.accounting_state = 'finalized'
       AND x.failure_category = 'abandoned'
       AND x.provider_started_at IS NULL
       AND x.finalized_at IS NOT NULL THEN 'reuse_expired_terminal'
      ELSE 'preserve_unresolved'
    END AS action
  FROM (SELECT 1) AS one
  LEFT JOIN existing x ON true
),
reservation AS (
  INSERT INTO ai_idempotency_records (
    organization_id, user_id, idempotency_key_hash,
    request_id, previous_request_id, created_at, expires_at
  )
  SELECT i.org, i.usr, i.hash, i.new_request_id, NULL,
         clock_timestamp(), clock_timestamp() + i.ttl
  FROM input i
  JOIN decision d ON d.action = 'insert'
  ON CONFLICT (organization_id, user_id, idempotency_key_hash)
  DO UPDATE SET
    previous_request_id = ai_idempotency_records.request_id,
    request_id = EXCLUDED.request_id,
    created_at = clock_timestamp(),
    expires_at = EXCLUDED.expires_at
  WHERE (SELECT action FROM decision) = 'reuse_expired_terminal'
  RETURNING request_id
)
SELECT
  (SELECT count(*) FROM reservation) = 1 AS reserved,
  CASE
    WHEN (SELECT count(*) FROM reservation) = 1 THEN 'reserved'
    WHEN (SELECT action FROM decision) = 'preserve_missing_event' THEN 'preserve_missing_event'
    WHEN (SELECT action FROM decision) = 'preserve_unresolved' THEN 'preserve_unresolved'
    ELSE 'conflict_active'
  END AS outcome,
  (SELECT old_request_id FROM decision) AS previous_request_id;
```

## Change 12 — Cleanup predicate aligned to T1–T6 (B3, I7)

**Before**
```sql
...
  WHERE e.accounting_state = 'finalized'
    AND e.finalized_at IS NOT NULL
    AND (
      (e.outcome='succeeded' AND e.provider_outcome='succeeded' AND e.failure_category IS NULL AND e.provider_started_at IS NOT NULL)
      OR (e.outcome='failed' AND e.provider_outcome='failed' AND e.failure_category IN ('timeout','provider_http','malformed_response','persistence_error','interrupted') AND e.provider_started_at IS NOT NULL)
      OR (e.outcome='refused_input' AND e.provider_outcome='not_called' AND e.failure_category='input_refused' AND e.provider_started_at IS NULL)
      OR (e.outcome='not_configured' AND e.provider_outcome='not_called' AND e.failure_category='not_configured' AND e.provider_started_at IS NULL)
      OR (e.outcome='abandoned_pre_provider' AND e.provider_outcome='not_called' AND e.failure_category='abandoned' AND e.provider_started_at IS NULL)
    )
...
```

**After**
```sql
...
  WHERE e.accounting_state = 'finalized'
    AND e.finalized_at IS NOT NULL
    AND (
         (e.outcome = 'succeeded' AND e.provider_outcome = 'succeeded'
          AND e.failure_category IS NULL AND e.provider_started_at IS NOT NULL)
      OR (e.outcome = 'failed' AND e.provider_outcome = 'failed'
          AND e.failure_category IN ('timeout','provider_http','malformed_response')
          AND e.provider_started_at IS NOT NULL)
      OR (e.outcome = 'failed' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'persistence_error' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'refused_input' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'input_refused' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'not_configured' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'not_configured' AND e.provider_started_at IS NULL)
      OR (e.outcome = 'abandoned_pre_provider' AND e.provider_outcome = 'not_called'
          AND e.failure_category = 'abandoned' AND e.provider_started_at IS NULL)
    )
...
```

## Change 13 — UTC timestamptz convention (B6)

**Before**
```md
All persisted timestamps are `timestamptz` (UTC). No implicit `timestamp without time zone` -> `timestamptz` dependence on session timezone. Authoritative DB-time convention:
- Current time: `clock_timestamp()` (transaction-visible real time) or `now()` where transaction-stable time is intended; for bucket/admission/reconciliation use `clock_timestamp()`.
- UTC day start: `date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'` cast to `timestamptz`.
- UTC month start: `date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'` cast to `timestamptz`.
- Window start: `to_timestamp(floor(extract(epoch from clock_timestamp()) / window_seconds) * window_seconds)::timestamptz`.
- `period_start/reset_at/window_start/window_end/expires_at/provider_started_at/created_at/finalized_at/started_at/completed_at` are all `timestamptz`.
Tests must run under non-UTC session timezones to confirm no boundary drift.
```

**After**
```md
All persisted timestamps are `timestamptz` (UTC). No implicit `timestamp without time zone` → `timestamptz` conversion may depend on session timezone. Authoritative DB-time convention:

```text
utc_now()              := clock_timestamp()
day_start(t)           := date_trunc('day',   t AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
month_start(t)         := date_trunc('month', t AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
window_start(t, w)     := to_timestamp(floor(extract(epoch FROM t) / w) * w)
window_end(t, w)       := window_start(t, w) + make_interval(secs => w)
```

- `t AT TIME ZONE 'UTC'` converts `timestamptz` → `timestamp without time zone` in UTC; `date_trunc` stays `timestamp`; the trailing `AT TIME ZONE 'UTC'` converts back to `timestamptz`. The complete expression is session-timezone independent.
- `day_start` and `month_start` are the **only** accepted period-boundary forms. The Rev6 variant `date_trunc('day', now() AT TIME ZONE 'UTC')` returns `timestamp without time zone` and is forbidden for assignment to any `timestamptz` column or comparison against one.
- `window_start`/`window_end` require `w > 0`; the denominator must be guarded structurally (B7, §8.2), not only by a CTE filter.
- `utc_now()` is used for admission, marker, finalization, reconciliation, expiry, and bucket capture. `now()` (transaction start time) is permitted only where transaction-stable time is explicitly intended, and is never used for TTL expiry, bucket math, or retry-after.
- `period_start`, `reset_at`, `window_start`, `window_end`, `expires_at`, `provider_started_at`, `started_at`, `completed_at`, `created_at`, `finalized_at`, `quota_reserved_at` are all `timestamptz`.
- Validation must run with `SET TIME ZONE 'America/New_York'` and `SET TIME ZONE 'Asia/Tokyo'` and confirm identical bucket/period boundaries; UTC-equality must not be assumed from a UTC CI default.
```

## Change 14 — Quota-denied persistence best-effort (I6)

**Before**
```md
**C. Quota-denied recording (separate short tx, only after B rollback):**
1. Insert a terminal `ai_usage_events` row with a new `request_id`: `outcome='quota_denied'`, `provider_outcome='not_called'`, `accounting_state='finalized'`, `failure_category='quota'`, `finalized_at=completed_at=clock_timestamp()`.
2. Do **not** create an idempotency record for this denied event; the client-supplied idempotency key remains reusable after quota resets.
3. Return `429` with `Retry-After` and quota headers. No provider call.

**Quota-denied transaction semantics (Finding E):**

| Record | Quota denied behavior | Guarantee |
|---|---|---|
| `ai_usage_events` | Admission pending row rolled back; separate terminal `quota_denied` event inserted in tx C | No orphaned pending event; denied request is auditable |
| Organization counters | No increment | Conditional upsert returned no row; tx B rolled back |
| User counters | No increment | Same tx B rollback |
| Idempotency record | Rolled back with tx B; not created in tx C | Key remains usable for retry after reset |
| Provider attempts | None | Never created |
| Provider call | Never executed | Happens only after successful tx B commit |

If tx C fails after tx B rollback, return `429`/`503` without creating an event; counters remain unchanged and no provider call occurs. This is a logging/observability gap, not a cost/quota corruption.
```

**After**
```md
**C. Quota-denied recording (separate short tx, only after B rollback; Rev7 I6):**
1. Admission tx B has already rolled back. In a **new, separate transaction**, insert a terminal `ai_usage_events` row with a new `request_id`: `outcome='quota_denied'`, `provider_outcome='not_called'`, `accounting_state='finalized'`, `failure_category='quota'`, `completed_at=finalized_at=clock_timestamp()`, `provider_started_at=NULL`.
2. Do **not** create an idempotency record for this denied event; the client-supplied idempotency key remains reusable after quota resets.
3. The denied HTTP response (`429` with `Retry-After` and quota headers) is sent regardless of whether step 1 commits. No provider call occurs in either case.
4. Quota-denied event persistence is therefore **best-effort, not guaranteed**. A crash, DB outage, or rollback in tx C can leave a denied request with no persisted row. This is not silent: the handler must emit a metric/log counter for persistence failure so the gap is observable, and the design must not describe every denied request as auditable.

**Quota-denied transaction semantics (Finding E):**

| Record | Quota denied behavior | Guarantee |
|---|---|---|
| `ai_usage_events` | Admission pending row rolled back; terminal `quota_denied` event inserted in separate tx C | No orphaned pending event; denied-event persistence is best-effort, not guaranteed |
| Organization counters | No increment | Conditional upsert returned no row; tx B rolled back |
| User counters | No increment | Same tx B rollback |
| Idempotency record | Rolled back with tx B; not created in tx C | Key remains usable for retry after reset |
| Provider attempts | None | Never created |
| Provider call | Never executed | Happens only after successful tx B commit |

If tx C fails after tx B rollback, return `429`/`503` without creating an event; counters remain unchanged, no provider call occurs, and a persistence-failure metric is recorded. This is a logging/observability gap, not a cost/quota corruption.
```

## Change 15 — Timing budget / frontend abort alignment (I1)

**Before**
```md
- **Logical request budget:** max attempts = 1 primary + 1 fallback (total 2, configurable but bounded); per-attempt timeout = 30s (existing/proposed config); fallback decision+execution budget included; total logical-request deadline = `provider_started_at + (max_attempts * per_attempt_timeout) + fallback_overhead_grace`. Reconciliation stale-provider timeout MUST be >= total logical-request deadline + grace; it must not mark active fallback sequence stale just because first attempt exceeded its individual timeout.
```

**After**
```md
- **Logical request budget (Rev7 I1):** the budget must fit inside the existing frontend abort, not the other way round.

  | Stage | Proposed value | Basis |
  |---|---:|---|
  | Frontend abort (`DomainAiPanel`, `FloatingAiAssistant`) | 28 s | verified in current code; unchanged |
  | Per-attempt provider timeout | 12 s | must satisfy `attempts × attempt_timeout + overhead < frontend abort` |
  | Max attempts | 2 | 1 primary + 1 fallback, bounded and configurable |
  | Fallback decision/overhead | 2 s | model switch, request rebuild |
  | Total server-side logical deadline | 26 s | `2 × 12 s + 2 s` from `provider_started_at` |
  | Reconciliation stale threshold | 146 s | logical deadline + 120 s grace |
  | Idempotency TTL floor | 180 s | deadline + grace + 34 s safety margin (§3.9) |

  The existing `PROTEUS_AI_TIMEOUT_SECONDS=30` cannot fit two attempts inside a 28 s frontend abort; it must be re-tuned at implementation (or the frontend abort raised). The design does not silently assume two 30 s attempts fit. Reconciliation uses the **total logical deadline**, not the per-attempt timeout, so an active fallback is never classified stale because the first attempt consumed its individual timeout.
- When the browser aborts at 28 s, the server request may still be in flight; the server does not treat the abort as a provider failure, and the event/attempt rows it writes remain authoritative. Reconciliation only acts after the full deadline plus grace.
```

## Change 16 — Canonical state table, marker rule, state 11 (B2)

**Before**
- Canonical tuples table had states 1–10 with `set or NULL*` for states 3–5 `provider_started_at`.
- Marker-commit failure finalized as `failed/not_configured` with `provider_outcome='not_called'`, but tuple was not in canonical state table.
- No explicit `Provider call may have occurred? / Terminal? / Reuse / Cleanup` columns.

**After** (canonical §5.3.1)
- 11 states total. States 3–5 require `provider_started_at` **set** (no NULL).
- New state 11: `failed, not_called, finalized, persistence_error, NULL, set, set` — pre-provider persistence failure; reuse/cleanup eligible as T3.
- Columns added: Provider call may have occurred? Terminal? Reservation reuse after TTL? Reconcile/cleanup eligible?
- Rules: marker required for `unknown/succeeded/failed`; marker-commit failure => state 11; `completed_at` NULL only for states 1–2.

(Full after table is in §5.3.1 of the design doc.)

## Change 17 — Provider-start marker/attempt same-tx, state 11 on failure (B1/B2)

**Before**
```md
2. Persist `ai_provider_attempts` placeholder/attempt record for the upcoming attempt in a short tx (or include in marker tx) with `status='started'`/equivalent, no fabricated usage.
3. Persist provider-start marker: `UPDATE ai_usage_events SET provider_outcome='unknown', provider_started_at=clock_timestamp(), updated_at=clock_timestamp() WHERE ... state 1 ...` and commit. Event becomes state 2.
4. Only after marker tx commit succeeds may external provider I/O begin.
5. If marker tx cannot be committed, **do not call provider**. Finalize event as `failed`/`not_configured`/safe pre-provider terminal with `provider_outcome='not_called'`, `provider_started_at NULL`, `failure_category='persistence_error'` or appropriate category; return 503. No external provider cost incurred.
```

**After**
```md
2. In the **same transaction as the marker**, insert the `ai_provider_attempts` row for the upcoming attempt with `status='started'`, `started_at=clock_timestamp()`, `completed_at=NULL`, no fabricated usage. The attempt insert and marker update commit or roll back together.
3. Persist provider-start marker: `UPDATE ai_usage_events SET provider_outcome='unknown', provider_started_at=clock_timestamp(), updated_at=clock_timestamp() WHERE ... state 1 ...` and commit. Event becomes state 2.
4. Only after marker tx commit succeeds may external provider I/O begin.
5. If the marker/attempt tx cannot be committed, **do not call provider**. Finalize the event as **state 11** (`outcome='failed'`, `provider_outcome='not_called'`, `accounting_state='finalized'`, `failure_category='persistence_error'`, `provider_started_at=NULL`, `completed_at=finalized_at=clock_timestamp()`) and return `503`. If even that update cannot commit, leave the event in state 1 for reconciliation; never fabricate a provider outcome and never leave a `started` attempt implying provider I/O. No external provider cost is incurred either way.
```

## Change 18 — Reconciliation threshold uses logical deadline (I1)

**Before**
```sql
AND provider_started_at <= clock_timestamp() - (:timeout_seconds + :grace_seconds) * interval '1 second'
```

**After**
```sql
AND provider_started_at <= clock_timestamp() - (:logical_deadline_seconds + :grace_seconds) * interval '1 second'
```

And definer contract signature changed from `p_provider_timeout_seconds, p_provider_grace_seconds` to `p_logical_deadline_seconds, p_grace_seconds`.

## Change 19 — Provider adapter/attempt fields (B1, I3, I4)

**Before**
```md
status: Literal["succeeded", "failed", "unavailable"]
usage: ProviderAttemptUsage | None
# Pricing resolved at finalization time
...
cost_source: Literal["computed", "unavailable"] = "unavailable"
```

**After**
```md
started_at: datetime
...
# Terminal status only. "started" exists in the DB but is never returned by the adapter.
status: Literal["succeeded", "failed", "unavailable"]
failure_category: Literal[
    "timeout", "provider_http", "malformed_response",
    "persistence_error", "interrupted", "not_configured",
] | None
usage: ProviderAttemptUsage | None
# Pricing selected as-of started_at and persisted with the attempt
...
cost_source: Literal["computed", "partial", "unavailable"] = "unavailable"
```

## Change 20 — Token aggregation field-level completeness (I4)

**Before**
- Aggregate usage summed only `token_source='provider'` attempts.
- Aggregate status complete/partial/unavailable by attempt token_source.
- Partial attempt semantics ambiguous.

**After**
- Aggregate usage sums every non-NULL value regardless of attempt token_source.
- Field-level completeness per aggregate field: complete/partial/unavailable by whether every/some/no attempt reports that field.
- Attempt token_source: all required fields present = `provider`; some but not all = `partial`; none = `unavailable`. Partial contributes known fields.

## Change 21 — Pricing as-of attempt start (I3)

**Before**
```md
- Each attempt's `estimated_cost_micros = round(prompt_tokens/1e6 * input_price + candidate_tokens/1e6 * output_price)` in integer micros, computed at finalization.
- Requires provider token counts and a matching `ai_model_prices` row for that attempt's provider+model; otherwise NULL and `cost_source='unavailable'`.
- Store `pricing_version`, `pricing_provider`, `pricing_model`, `pricing_effective_from` per attempt; price changes create new rows.
```

**After**
```md
- Each attempt's `estimated_cost_micros = round(prompt_tokens/1e6 * input_price + candidate_tokens/1e6 * output_price)` in integer micros. The arithmetic is executed at finalization, but the price is selected **as-of `attempt.started_at`**, so the result is deterministic and reproducible from the persisted attempt row (Rev7 I3).
- Price selection: the `ai_model_prices` row with the greatest `effective_from <= attempt.started_at` for the attempt's provider+model. If no such row exists, tokens/prices are unavailable → NULL and `cost_source='unavailable'`; never fall forward/backward to a different priced version.
- A price configuration change during a logical request affects only attempts that start after the new `effective_from`; already-started attempts keep their selected version. Cost is never recalculated from a newer price.
- Store `pricing_version`, `pricing_provider`, `pricing_model`, `pricing_effective_from` per attempt; these are the immutable reference needed to reproduce the calculation.
```

## Change 22 — Quota period_start UTC-safe expressions (B6)

**Before**
```md
1. org day (`period_kind='day'`, `period_start=date_trunc('day', now() at time zone 'utc')`)
2. org month (`period_kind='month'`)
3. user day (`organization_id,user_id,period_kind='day'`)
```

**After**
```md
Counters reserved in fixed lock order in one tx (all `period_start` values are `timestamptz` produced by the canonical §3.10 expressions):
1. org day: `period_kind='day'`, `period_start = date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`
2. org month: `period_kind='month'`, `period_start = date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`
3. user day: `(organization_id, user_id, period_kind='day', same day_start expression)`
```

## Change 23 — Token/cost accounting MVP derived-only (I5)

**Before**
```md
**Token/cost accounting (D4):** direct counter DML remains prohibited. Token/cost finalization uses a narrow definer `finalize_ai_usage_accounting(...)` (phase 2 or MVP if needed) that: accepts only request_id/org/user context, reads actual provider attempt rows, updates counters idempotently by request_id/accounting marker, never invents missing tokens/cost, never double-counts on retry, preserves confirmed provider success even if accounting persistence fails. MVP may record token/cost in events/attempts only with no counter mutation; this must be explicit.
```

**After**
```md
**Token/cost accounting (D4, Rev7 I5):** direct counter DML remains prohibited. The MVP decision is explicit: **token/cost counters are derived, not maintained.**

- MVP: only `requests` is incremented. Token/cost visibility is computed at query time from `ai_provider_attempts` (§6.3); `consumed_tokens`/`consumed_cost_micros`/`reserved_*` remain `0` and are not read as authoritative usage.
- Phase 2 (only if owner approves hard token/cost enforcement): `finalize_ai_usage_accounting(p_request_id uuid, p_org_id uuid)` must (a) be idempotent by a persisted per-request accounting marker, (b) run in a single short transaction after the attempt rows are committed, (c) be safe to retry, (d) leave the event `accounting_incomplete` with no partial counter mutation on failure, (e) never invent missing tokens/cost, and (f) never double-count. Its full privilege/RLS contract is in §10.3.
- There is no intermediate mode where some attempts update counters and others are derived. If the function is not implemented, the counters remain untouched and all token/cost reads derive from attempts.
```

## Change 24 — Rate-limit window structural guard (B7)

**Before**
- Used `validated` CTE `WHERE window_seconds > 0 AND lim >= 0` before `bucket` CTE division.
- Semantics claimed "validation before arithmetic" but relied on CTE filter ordering.

**After**
- `safe_bucket` uses `CASE WHEN window_seconds > 0 THEN to_timestamp(floor(extract(epoch FROM ts)/window_seconds)*window_seconds) ELSE NULL END` for `window_start/window_end/expires_at`; no division outside guarded CASE.
- Invalid window => `window_start IS NULL`, no upsert, no counter write, `valid_window=false`, `admitted=false`, `remaining=0`, fail-closed 500.
- Tests specified: 0, -1, 60, 900, 3600 under UTC/America/New_York/Asia/Tokyo.

## Change 25 — Cleanup/definer contracts, search_path, per-domain owners (B4/B5)

**Before**
- Single `proteus_cp5_fn_owner` for all CP5 definers.
- Mixed `search_path = pg_catalog, public` (reconcile/quota) and `pg_catalog, proteus_app` (10.3).
- Cleanup lacked explicit `UPDATE` privilege for `FOR UPDATE`.
- Definer contracts incomplete.

**After**
- Separate owners: `proteus_cp5_quota_fn_owner`, `proteus_cp5_idempotency_fn_owner`, `proteus_cp5_reconciliation_fn_owner` (all NOLOGIN, NOBYPASSRLS, not table owners, no app-login membership).
- All definers: `SET search_path = pg_catalog, proteus_app`; public CREATE revoked; schema-qualified; no dynamic SQL.
- Cleanup function has `SELECT` needed event cols, `SELECT/UPDATE(expires_at)` lock-only + `DELETE` on idempotency; explicit RLS policies including lock-only update policy.
- Reconciliation signature uses `p_logical_deadline_seconds`; quota/finalize/cleanup/reconcile have complete privilege/RLS/EXECUTE/PUBLIC/context/failure matrices.
- Single-role fallback explicitly **not pre-approved**.

## Change 26 — Acceptance criteria, checklist, matrices, decisions, confirmations

**Before**
- AC22–AC32 were Rev6-labeled and contained stale T1–T5 / old definer wording.
- §22 was "Review Findings Resolution — Revision 6".
- Remaining decisions referenced single `proteus_cp5_fn_owner`.

**After**
- AC22–AC35 are Rev7-labeled, covering B1–B7 and I1–I7 including state 11, T1–T6, structural denominator guard, timing budget, derived-only MVP accounting, quota-denied best-effort, predicate drift control.
- §22 replaced with "Review Findings Resolution — Revision 7" containing B1–B7 and I1–I7 matrices with sections, original defect, exact correction, why resolved, remaining assumption/limitation.
- §23/§24 updated for separate definer roles, timeout retune, derived-only accounting decision.
- §25 confirmation includes Rev7 report artifact and preserved working tree.

---

## Full after-state reference

For the authoritative full post-Rev7 text, use:
- `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (SHA-256 `d88a007f2f0f26ff487fd3b303aa95d9db66f2a619935e4b8921ae7bab5094bb`)
- `docs/validation/CP5_REVISION_7_DESIGN_REVIEW_REPORT.md`

This ledger intentionally provides full before/after for the changed blocks and identifies unchanged areas by omission. No SQL was executed and no implementation was performed.