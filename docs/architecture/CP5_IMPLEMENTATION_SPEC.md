# PROTEUS — CP5 Implementation Specification

**Date:** 2026-11-23
**Status:** DESIGN ONLY — PENDING OWNER APPROVAL. Companion to `CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (architecture). Nothing here is implemented or executed.
**Baseline:** `main` @ `bc245cd06d1a372671845616279dc95bcb2e400f`; migration head `0005_persistent_intelligence`; PostgreSQL 16, SQLAlchemy async 2.x, Alembic.

This document holds the detailed implementation contracts: schema, SQL and transaction pseudocode, state rules, privilege/RLS contracts, locking/retry rules, concurrency and test matrices, migration details, configuration contract, roadmap, and acceptance gates. Section numbers 3–18 are carried over unchanged from the pre-consolidation design document so historical cross-references (§3.9.1, §5.3, §10.1.1, …) remain valid. Sections 26–31 are new in the final closure. Review history lives in `docs/validation/`.

**Repository-verified naming (final closure):** the deployed roles are `proteus_owner` (LOGIN; owns database, schema `public`, all tables; only role with CREATE on `public`) and `proteus_app` (LOGIN; runtime; default DML via default privileges) — see `deploy/dev/init/01_roles.sh`. There is no separate `proteus_app` schema; the trusted schema is the existing controlled `public` (CREATE already revoked from PUBLIC). All CP5 definer `search_path` settings are `pg_catalog, public`, safe because only `proteus_owner` can CREATE there, and all body references are schema-qualified.

---

## 3. Data model

All organization-scoped tables use `organization_id NOT NULL`; user-attributed rows use the authenticated user. All new tables are owned by the migration role; the application role receives DML via default privileges.

### 3.1 `ai_usage_events`

One row per logical AI request (not per provider attempt). No prompts, model output, or sensitive content.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | server |
| `request_id` | uuid UNIQUE NOT NULL | generated once per accepted HTTP request; server-generated, not client-supplied |
| `quota_reserved_at` | timestamptz NULL | set atomically by `reserve_ai_request_quota`; guards against duplicate reservation for same request |
| `organization_id` | uuid NOT NULL | FK organizations RESTRICT |
| `user_id` | uuid NOT NULL | FK users RESTRICT |
| `operation` | varchar(32) | `explain_domain`, `assistant` |
| `started_at` | timestamptz NOT NULL | admission time (request accepted/reserved) |
| `provider_started_at` | timestamptz NULL | durable provider-execution marker; NULL means provider I/O not durably marked started; non-NULL means provider call may have been initiated; must be persisted and committed before external provider I/O; never inferred from admission time |
| `completed_at` | timestamptz NULL | provider/terminal completion time |
| `duration_ms` | int NULL | total request duration when known |
| `outcome` | varchar(32) NOT NULL | logical accounting outcome (see state model below) |
| `provider_outcome` | varchar(24) NOT NULL | `not_called`, `unknown`, `succeeded`, `failed` |
| `accounting_state` | varchar(24) NOT NULL | `admitted`, `finalized`, `finalization_failed` |
| `failure_category` | varchar(32) NULL | sanitized enum: `quota`, `rate_limit`, `input_refused`, `timeout`, `provider_http`, `malformed_response`, `persistence_error`, `interrupted`, `not_configured`, `abandoned`; NULL when no failure |
| `created_at` | timestamptz NOT NULL | server |
| `updated_at` | timestamptz NOT NULL | server |
| `finalized_at` | timestamptz NULL | accounting finalization time |

Indexes: `(organization_id, created_at DESC)`, `(user_id, created_at DESC)`, `(outcome)`, `(provider_outcome, accounting_state)`, unique `request_id`, unique `(id, organization_id)` (composite FK target for `ai_provider_attempts`).

**State model (Rev7 B2):** The single authoritative tuple/transition table is §5.3.1. This section intentionally keeps no second copy, because duplicated state tables were the source of the Rev6 contradictions. The database CHECK constraints above are derived from that table, and reservation/cleanup allowlists (§3.9.1) reference the same terminal tuples.

Transitions are monotonic/idempotent; never mark confirmed provider success as failure; never invent tokens/cost; never refund quota on accounting failure; never create a second logical event.

No prompt/response text is stored. `failure_category` is controlled/sanitized, never raw provider body.

**Important:** `idempotency_key` is NOT stored in `ai_usage_events`. Idempotency is tracked in a separate table (§3.9).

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

### 3.2 `organization_ai_quotas` (effective quota per organization)

| Column | Type | Notes |
|---|---|---|
| `organization_id` | uuid PK | FK organizations RESTRICT |
| `plan_code` | varchar(32) | `free` initially; provenance only |
| `daily_requests` | int | org-wide/day |
| `monthly_requests` | int | org-wide/UTC month |
| `user_daily_requests` | int | per-user/day |
| `monthly_tokens` | bigint | soft in MVP; enforceable in phase 2 |
| `monthly_cost_micros` | bigint | soft in MVP; estimated cost |
| `operation_limits` | jsonb | per-operation daily caps (future/optional) |
| `updated_by_user_id` | uuid | admin who last changed it |
| `updated_at` | timestamptz NOT NULL | |
| `version` | int NOT NULL | optimistic concurrency |

**Initialization:** Quota rows are created **atomically when an organization is created** (CP3 `POST /api/organizations`). Existing organizations are backfilled in the migration. Personal workspaces receive quota rows at creation too. This eliminates the lazy-initialization race with RLS. See §7.1.

Effective values are materialized here, not joined from mutable plan templates, so changing a template cannot silently change active organizations.

### 3.3 `ai_plan_templates` (global reference data)

`plan_code PK`, `display_name`, `limits jsonb` (same fields as above). Seeded with `free`; `starter`, `professional`, and `enterprise` rows may be reserved/disabled until product approval. No billing relation. Templates are defaults for newly initialized organizations; they do not retroactively alter existing quota rows.

### 3.4 `organization_usage_counters` / `user_usage_counters`

Org table: PK `(organization_id, period_kind, period_start)`;
user table: PK `(organization_id, user_id, period_kind, period_start)`.

Columns: `requests int NOT NULL DEFAULT 0`, `reserved_tokens bigint NOT NULL DEFAULT 0`, `consumed_tokens bigint NOT NULL DEFAULT 0`, `reserved_cost_micros bigint NOT NULL DEFAULT 0`, `consumed_cost_micros bigint NOT NULL DEFAULT 0`, `updated_at timestamptz NOT NULL DEFAULT now()`.

- `period_kind` is `day` or `month` (MVP); `period_start` is the UTC boundary (`date_trunc`).
- Rows are created lazily; a new period is a new row, so resets require no scheduler.
- Token/cost columns are **not maintained in MVP** (Rev7 I5). `requests` is the only counter mutated by `reserve_ai_request_quota`. `reserved_tokens`, `reserved_cost_micros`, `consumed_tokens`, and `consumed_cost_micros` stay `0` and exist for phase 2 token/cost enforcement. MVP usage visibility is **derived at query time** from `ai_provider_attempts` (§6.3); the counters must never be presented as if they were maintained. No half-maintained state is permitted.
- Old counter rows are retained for bounded history (config, default 13 months) and cleaned by a bounded application cleanup; they are not customer AI content.

### 3.5 `ai_quota_audit_events`

`id`, `organization_id`, `actor_user_id`, `action` (`quota_override`, `plan_change`), `before jsonb`, `after jsonb`, `reason varchar(500)`, `created_at`. No AI content. Owner/admin read; write only through the admin quota endpoint.

### 3.6 `ai_model_prices`

`provider`, `model`, `currency` (`USD`), `input_micros_per_million`, `output_micros_per_million`, `effective_from`, `pricing_version`, `created_at`; PK `(provider, model, effective_from)`.

- Prices are **never guessed**: an empty/missing price yields `estimated_cost_micros=NULL`, `cost_source='unavailable'`.
- A price update is a new row/version, never an edit of historical pricing; cost rows retain `pricing_version`, `pricing_effective_from`, and `pricing_model`.
- **Price selection is as-of the provider attempt's `started_at`** (Rev7 I3): the applicable row is the one with the greatest `effective_from <= attempt.started_at`. A price row created during a logical request therefore never reprices an attempt that already started. Each attempt stores its own immutable pricing reference, so cost is reproducible from persisted data alone (see §6.4).
- This is cost estimation, not provider-billed actual cost. Gemini does not report billed cost today; the report distinguishes the two.

### 3.7 `rate_limit_counters` (global infrastructure, not tenant-owned)

`scope varchar(16) NOT NULL`, `key_hash char(64) NOT NULL`, `window_seconds integer NOT NULL`, `window_start timestamptz NOT NULL`, `count int NOT NULL DEFAULT 0`, `expires_at timestamptz NOT NULL`; PK `(scope, key_hash, window_seconds, window_start)`; index `expires_at`.

- `window_seconds` is the configured fixed-window duration in seconds (supports existing 60s/900s/3600s and future fixed windows). It is **not** a sliding window.
- `window_start` is the deterministic UTC bucket start: `to_timestamp(floor(extract(epoch from clock_timestamp()) / window_seconds) * window_seconds)`.
- Contains only hashed keys and counters; no raw IP/email/org/user identifiers.
- No RLS: authentication, password reset, and login limits must work before an organization/user context exists, and this is infrastructure state, not customer AI data. It is not exposed by any API.
- App role has **no direct DML** (Final closure, §8.6): all access is through `consume_rate_limit` / `cleanup_rate_limit_counters` definers; migration explicitly REVOKEs the CP1 default-privilege grants on this table. No TRUNCATE.
- Cleanup is bounded and idempotent using a CTE with `FOR UPDATE SKIP LOCKED` (§8.2).

### 3.8 `ai_provider_attempts`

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

### 3.9 `ai_idempotency_records`

Tracks idempotency reservations with real TTL and atomic reuse. AI output is never stored; duplicates never replay responses.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | server-generated |
| `organization_id` | uuid NOT NULL | FK organizations RESTRICT |
| `user_id` | uuid NOT NULL | FK users RESTRICT |
| `idempotency_key_hash` | char(64) NOT NULL | SHA-256 hex of client `Idempotency-Key` value (not HMAC; key is client-supplied opaque token, scoped by org/user in unique constraint) |
| `request_id` | uuid NOT NULL | active logical request owning this reservation |
| `previous_request_id` | uuid NULL | prior request replaced on expired reuse; audit/debug only, no FK cascade |
| `created_at` | timestamptz NOT NULL | reservation creation/update time |
| `expires_at` | timestamptz NOT NULL | TTL expiration; DB time authoritative |

Constraints/indexes:
- `UNIQUE (organization_id, user_id, idempotency_key_hash)`
- Index `(expires_at)` for bounded cleanup
- Optional index `(request_id)` for debugging/reconciliation joins

**Foreign-key decision (Final clarification, Issue 3):** `request_id` is intentionally **NOT a foreign key** to `ai_usage_events`. The admission transaction reserves the idempotency record **before** inserting the usage event (§27.1), and the reuse path points `request_id` at a new event that does not exist yet at UPDATE time. An immediate FK would therefore fail on both paths. A `DEFERRABLE INITIALLY DEFERRED` FK would work at COMMIT but adds constraint-check complexity and a failure mode (deferred violation at commit) without adding safety: atomicity already guarantees that a committed reservation and its event are committed together, and the N5 "missing linked event" rule (§3.9.1) quarantines any reservation whose event cannot be resolved. `previous_request_id` likewise has no FK (it references historical/replaced requests). The only CP5 FKs involving events are `ai_provider_attempts (usage_event_id, organization_id) → ai_usage_events(id, organization_id)` (inserted after the event exists) and the tenant FKs to `organizations`/`users`. No deferred constraints are required.

**TTL default (proposed product decision):** `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS=24` (configurable). The minimum is derived from the complete logical-request budget, not a single provider attempt: `TTL >= logical_request_deadline + reconciliation_grace + safety_margin`, where `logical_request_deadline = max_attempts × attempt_timeout + fallback_overhead` (§5.2). With the proposed 2 × 12 s + 2 s = 26 s deadline, a 120 s reconciliation grace, and a 34 s margin, the floor is 180 s; the 24 h default is far above it. TTL expiration does **not** prove the original provider call has stopped, and it never authorizes reuse by itself: an expired record whose linked event is unresolved stays non-reusable under §3.9.1 until reconciliation classifies it.

**Idempotency-Key policy (proposed product decision):** Optional in CP5 MVP. If supplied, server enforces atomic reservation/dedup. If omitted, every accepted request is a new logical request and may be billed/counted again on client retry; clients performing retries over unreliable networks SHOULD send `Idempotency-Key`. Making it mandatory can be a later hardening step once clients are updated.

**Key format (Final clarification):** 8–128 characters of printable ASCII (0x21–0x7E); a client-generated random UUIDv4 is recommended (122 bits of randomness). The server never stores the raw key — only its SHA-256 hash, scoped by `(organization_id, user_id)` in the unique constraint. Invalid format/length → 400 before any reservation. A new logical submission must use a new key; retries of the same submission reuse the same key (§12).

#### 3.9.1 Atomic reservation algorithm (PostgreSQL 16, transaction-level — Rev8, retained in final closure)

The reservation must be atomic and DB-authoritative. Do not use application-level SELECT-then-INSERT. Reservation reuse is allowed **only** for explicitly safe terminal states. Unresolved provider requests are never reusable.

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

**Reservation algorithm (Rev8 — corrected, transaction-level, PostgreSQL 16):**

**Root-cause defect in Rev7:** the INSERT source was `FROM input i JOIN decision d ON d.action = 'insert'`, so the statement produced no candidate row when the precomputed decision was `reuse_expired_terminal`. The `ON CONFLICT DO UPDATE ... WHERE (SELECT action FROM decision) = 'reuse_expired_terminal'` branch was therefore unreachable, making expired-eligible T1–T6 reuse impossible. Rev8 replaces the single self-contradictory CTE with a transaction-level algorithm whose conflict path independently revalidates the persisted row at conflict time.

**Why a transaction-level algorithm is required:** in PostgreSQL READ COMMITTED, a CTE subselect in `ON CONFLICT ... WHERE` is evaluated with statement-snapshot semantics and cannot be relied on to observe a concurrently committed `ai_usage_events` state transition in all cases. A precomputed decision CTE is advisory only. Correctness therefore requires row locks and fresh, same-transaction statements after conflict detection. This section specifies the required behavior; implementation-gate PostgreSQL 16 tests must confirm it.

**Canonical T1–T6 predicate (SQL fragment, authoritative):**

```sql
-- :candidate_event_alias is e or the joined usage_events row.
-- Reuse is allowed only when ALL conditions hold.
e.accounting_state = 'finalized'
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
```

**Transaction-level algorithm (required):**

```sql
-- Inputs: :org uuid, :user uuid, :hash char(64), :new_request_id uuid, :ttl interval
-- Run inside the admission transaction before any provider/quota side effect.
-- DB time is authoritative; application must not precompute expiry decisions.

BEGIN;

-- Step 1: lock the idempotency row for this exact key, if present.
SELECT r.request_id, r.expires_at
INTO :r_request_id, :r_expires_at
FROM ai_idempotency_records r
WHERE r.organization_id = :org
  AND r.user_id = :user
  AND r.idempotency_key_hash = :hash
FOR UPDATE;

IF NOT FOUND THEN
  -- Step 2A: no existing row. Attempt insert.
  INSERT INTO ai_idempotency_records (
    organization_id, user_id, idempotency_key_hash,
    request_id, previous_request_id, created_at, expires_at
  ) VALUES (
    :org, :user, :hash, :new_request_id, NULL,
    clock_timestamp(), clock_timestamp() + :ttl
  )
  ON CONFLICT (organization_id, user_id, idempotency_key_hash) DO NOTHING
  RETURNING request_id INTO :inserted_request_id;

  IF FOUND THEN
    -- Path A winner.
    RETURN (reserved=true, outcome='reserved', previous_request_id=NULL);
  END IF;

  -- Step 2B: concurrent first insert lost the unique-index race.
  -- Re-read and lock the conflicting row; classify it without admitting.
  SELECT r.request_id, r.expires_at
  INTO :r_request_id, :r_expires_at
  FROM ai_idempotency_records r
  WHERE r.organization_id = :org
    AND r.user_id = :user
    AND r.idempotency_key_hash = :hash
  FOR UPDATE;

  IF NOT FOUND THEN
    -- Extremely rare: row deleted by an allowed cleanup between conflict and re-read.
    -- Do not loop blindly; fail closed.
    RAISE EXCEPTION 'idempotency reservation conflict lost and row missing'
      USING ERRCODE = '40001'; -- caller maps SQL/tx error to fail-closed
  END IF;
  -- Fall through to Step 3 classification with the locked row.
END IF;

-- Step 3: classify the locked existing row using fresh DB reads.
IF :r_expires_at >= clock_timestamp() THEN
  RETURN (reserved=false, outcome='conflict_active', previous_request_id=:r_request_id);
END IF;

-- Step 4: strict expiry passed (expires_at < clock_timestamp()).
-- Independently evaluate linked usage event under the same transaction.
SELECT e.outcome, e.provider_outcome, e.accounting_state, e.failure_category,
       e.provider_started_at, e.finalized_at
INTO :e_outcome, :e_provider_outcome, :e_accounting_state, :e_failure_category,
     :e_provider_started_at, :e_finalized_at
FROM ai_usage_events e
WHERE e.request_id = :r_request_id
  AND e.organization_id = :org
FOR UPDATE;  -- lock event row to serialize with reconciliation/finalization

IF NOT FOUND THEN
  RETURN (reserved=false, outcome='preserve_missing_event', previous_request_id=:r_request_id);
END IF;

-- Step 5: independent T1-T6 eligibility check at conflict/reuse time.
IF NOT (
  :e_accounting_state = 'finalized'
  AND :e_finalized_at IS NOT NULL
  AND (
       (:e_outcome = 'succeeded' AND :e_provider_outcome = 'succeeded'
        AND :e_failure_category IS NULL AND :e_provider_started_at IS NOT NULL)
    OR (:e_outcome = 'failed' AND :e_provider_outcome = 'failed'
        AND :e_failure_category IN ('timeout','provider_http','malformed_response')
        AND :e_provider_started_at IS NOT NULL)
    OR (:e_outcome = 'failed' AND :e_provider_outcome = 'not_called'
        AND :e_failure_category = 'persistence_error' AND :e_provider_started_at IS NULL)
    OR (:e_outcome = 'refused_input' AND :e_provider_outcome = 'not_called'
        AND :e_failure_category = 'input_refused' AND :e_provider_started_at IS NULL)
    OR (:e_outcome = 'not_configured' AND :e_provider_outcome = 'not_called'
        AND :e_failure_category = 'not_configured' AND :e_provider_started_at IS NULL)
    OR (:e_outcome = 'abandoned_pre_provider' AND :e_provider_outcome = 'not_called'
        AND :e_failure_category = 'abandoned' AND :e_provider_started_at IS NULL)
  )
) THEN
  RETURN (reserved=false, outcome='preserve_unresolved', previous_request_id=:r_request_id);
END IF;

-- Step 6: Path B - expired eligible reservation. Replace atomically.
-- The WHERE clause independently re-verifies expiry and key at write time.
UPDATE ai_idempotency_records r
SET previous_request_id = r.request_id,
    request_id = :new_request_id,
    created_at = clock_timestamp(),
    expires_at = clock_timestamp() + :ttl
WHERE r.organization_id = :org
  AND r.user_id = :user
  AND r.idempotency_key_hash = :hash
  AND r.request_id = :r_request_id          -- exact row identity
  AND r.expires_at < clock_timestamp()      -- strict expiry recheck
RETURNING r.request_id INTO :updated_request_id;

IF FOUND THEN
  RETURN (reserved=true, outcome='reserved', previous_request_id=:r_request_id);
END IF;

-- Step 7: replacement lost a race (cleanup/delete/unexpected concurrent change).
-- Fail closed; never admit without authoritative reservation.
RAISE EXCEPTION 'idempotency reservation reuse lost after eligibility check'
  USING ERRCODE = '40001';

COMMIT;
```

**Behavior contract (authoritative):**

| Case | reserved | outcome | API behavior |
|---|---:|---|---|
| No existing record, insert wins | true | `reserved` | Proceed with admission |
| No existing record, concurrent insert lost; conflicting row active/unresolved | false | `conflict_active` / `preserve_unresolved` / `preserve_missing_event` | 409; no admission, no provider call |
| Active record (`expires_at >= clock_timestamp()`, equality included) | false | `conflict_active` | 409, no replay |
| Strictly expired, T1–T6 terminal finalized allowlisted, replacement wins | true | `reserved` | Reuse reservation; old usage event retained |
| Strictly expired, N1 provider outcome unknown | false | `preserve_unresolved` | 409; preserve for investigation |
| Strictly expired, N2 accounting incomplete | false | `preserve_unresolved` | 409; preserve |
| Strictly expired, N3/N4 pending not reconciled | false | `preserve_unresolved` | 409; reconciliation must classify |
| Strictly expired, N5 missing linked usage event | false | `preserve_missing_event` | 409; quarantine/alert |
| Strictly expired, T1–T6 but replacement loses race / row missing | false (SQL/tx error) | fail-closed | 503/409 per error mapping; no admission/provider/quota side effects |
| Any SQL/transaction error before authoritative result | n/a | fail-closed | No admission, no provider call, no counter mutation |

**Authoritative result contract (Rev8):** `reserved=true` only when the INSERT or UPDATE path returns a row. The caller must not proceed on a precomputed decision. Any non-true `reserved`, missing row, serialization error, or transaction failure is fail-closed.

**Concurrency/lock order (Rev8):**
- Lock order is `ai_idempotency_records` row (`FOR UPDATE`) then linked `ai_usage_events` row (`FOR UPDATE`) when reuse eligibility is evaluated. This matches cleanup's `ai_idempotency_records FOR UPDATE` followed by usage-event predicate evaluation; cleanup must not take an opposing lock order.
- Reservation and cleanup never update the same columns; they serialize on the idempotency row lock. A cleanup DELETE removes only T1–T6-eligible rows; a reservation holding the lock either completes reuse or observes the row before cleanup can delete it.
- Reconciliation/finalization may lock `ai_usage_events` rows independently. Because reservation acquires the idempotency lock first and then usage-event lock, and reconciliation acquires usage-event lock only for stale transitions, deadlock is possible in theory if lock ordering differs. Implementation-gate requirement: reconciliation and reservation must use a compatible lock order or bounded retry on serialization/deadlock; tests must cover this race.
- READ COMMITTED visibility: after lock acquisition, each subsequent statement sees committed rows at statement start. The independent T1–T6 check in Step 5 and the UPDATE WHERE in Step 6 are evaluated in statements executed after locks are held, so they observe post-lock committed state. This is the reason the single-CTE precomputed decision is not authoritative.
- `SKIP LOCKED` is used by cleanup to avoid blocking; it is not a correctness proof. Reservation does not use `SKIP LOCKED` for the target key because it must classify the exact key.

**Invariants:**
- One unresolved logical provider request must never be replaced by a second provider invocation using the same idempotency key.
- TTL expiration alone never authorizes reuse.
- Missing usage event never authorizes reuse or cleanup deletion.
- No admission, quota increment, attempt insertion, or provider call occurs unless reservation returned `reserved=true`.

**Implementation-gate PostgreSQL 16 concurrency matrix (Rev8, not executed):**

| # | Scenario | Initial state | Concurrent behavior | Expected returned row(s) | Expected reserved/outcome | Old reservation unchanged? | Caller may enter admission? | Quota/provider side effects permitted? |
|---:|---|---|---|---|---|---:|---:|---:|
| 1 | New key, no competitor | No idempotency row for key | None | One row from INSERT | `reserved=true, outcome='reserved'` | N/A (new) | Yes | Only after successful admission tx; none before reservation result |
| 2 | Two simultaneous first reservations | No row initially | T1 and T2 both execute Step 2A | One INSERT winner RETURNING; loser gets no RETURNING and classifies locked row | Winner: `true/reserved`; loser: `false/conflict_active` | Winner row becomes active reservation | Winner only | Loser: none |
| 3 | Active reservation | Existing row, `expires_at >= clock_timestamp()` | None | No INSERT/UPDATE RETURNING | `false/conflict_active` | Yes | No | None |
| 4 | Expired T1 reservation | Existing row expired; linked event T1 succeeded/succeeded/finalized/NULL/not-null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, atomically replaced | Yes | Only after admission tx |
| 5 | Expired T2 reservation | Existing row expired; linked event T2 failed/failed/finalized/timeout, provider_http, or malformed_response/not-null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, replaced | Yes | Only after admission tx |
| 6 | Expired T3 reservation | Existing row expired; linked event T3 failed/not_called/finalized/persistence_error/null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, replaced | Yes | Only after admission tx |
| 7 | Expired T4 reservation | Existing row expired; linked event T4 refused_input/not_called/finalized/input_refused/null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, replaced | Yes | Only after admission tx |
| 8 | Expired T5 reservation | Existing row expired; linked event T5 not_configured/not_called/finalized/not_configured/null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, replaced | Yes | Only after admission tx |
| 9 | Expired T6 reservation | Existing row expired; linked event T6 abandoned_pre_provider/not_called/finalized/abandoned/null/not-null | None | UPDATE RETURNING one row | `true/reserved` | No, replaced | Yes | Only after admission tx |
| 10 | Expired unresolved provider outcome | Existing row expired; linked event N1 provider_outcome_unknown/unknown/finalized/interrupted/not-null/not-null | None | No RETURNING | `false/preserve_unresolved` | Yes | No | None |
| 11 | Expired accounting-incomplete event | Existing row expired; linked event N2 accounting_incomplete/succeeded/finalization_failed/persistence_error/not-null/not-null | None | No RETURNING | `false/preserve_unresolved` | Yes | No | None |
| 12 | Expired pending admission | Existing row expired; linked event N3 pending/not_called/admitted/null/null/null | None | No RETURNING | `false/preserve_unresolved` | Yes | No | None |
| 13 | Expired pending provider execution | Existing row expired; linked event N4 pending/unknown/admitted/null/not-null/null | None | No RETURNING | `false/preserve_unresolved` | Yes | No | None |
| 14 | Missing linked event | Existing row expired; no matching `ai_usage_events` row for request_id+org | None | No RETURNING | `false/preserve_missing_event` | Yes | No | None |
| 15 | Linked event with mismatched organization | Existing row expired; event exists with same request_id but different organization_id | None | No RETURNING | `false/preserve_missing_event` (treated as missing in-scope event) | Yes | No | None |
| 16 | Two simultaneous attempts to reuse same expired eligible reservation | Existing row expired; linked event is T1–T6 eligible | T1 and T2 both reach Step 6 | One UPDATE RETURNING; other blocks on idempotency row lock, then re-evaluates and sees active/new reservation | Winner: `true/reserved`; loser: `false/conflict_active` | Loser sees winner's replacement as active | Winner only | Loser: none |
| 17 | Expiry boundary equality | Existing row with `expires_at == clock_timestamp()` at evaluation | None | No RETURNING | `false/conflict_active` | Yes | No | None |
| 18 | Reservation transaction failure | Any case where INSERT/UPDATE/SELECT errors or tx rolls back | DB error / rollback | No authoritative RETURNING row | SQL/tx error => fail-closed | Yes, unless a committed winner replaced it in another tx | No | None; caller must not admit/call provider/increment counters |
| 19 | Concurrent cleanup worker vs reservation reuse | Expired T1–T6 row eligible for both | Cleanup and reservation race on idempotency row lock | Either reservation UPDATE RETURNING wins, or cleanup DELETE wins and reservation gets no row/error | Reservation wins: `true/reserved`; cleanup wins first: reservation fail-closed SQL/tx error, no admission | If cleanup wins, row deleted; if reservation wins, row replaced and cleanup skips later | Only reservation winner | None for loser/fail-closed |
| 20 | Concurrent event-state transition/reconciliation vs reservation reuse | Expired row whose linked event may change (e.g. pending->terminal, or attempted unsafe change) | Reservation holds/awaits locks; reconciliation/finalization updates event | Reservation RETURNING only if independent T1–T6 check passes at write-time evaluation; otherwise no RETURNING | `true/reserved` only for still-eligible T1–T6; else `false/preserve_unresolved` or fail-closed depending on race | Unchanged unless reuse committed | Only if `true/reserved` | None unless `true/reserved` |

**Matrix notes:** all cases are design-required implementation gates. PostgreSQL 16 behavior, lock contention, snapshot visibility, and deadlock/serialization retry behavior must be verified by tests before implementation. No case authorizes quota/provider side effects when `reserved!=true`.

#### 3.9.2 Cleanup safety (conservative; race analysis per final closure)

Cleanup is **best-effort** and must never be required for idempotency correctness. Reservation SQL (§3.9.1) is authoritative. **Cleanup and reservation share the same safe-reuse allowlist.**

Cleanup may delete an `ai_idempotency_records` row only when:
1. `expires_at < clock_timestamp()` (strict; equality is not expired), AND
2. the linked `ai_usage_events` row exists and matches **exactly** the T1–T6 canonical predicate in §3.9.1 (`succeeded/succeeded/finalized`, `failed/failed/finalized` with `timeout`/`provider_http`/`malformed_response`, `failed/not_called/finalized/persistence_error`, `refused_input/not_called/finalized`, `not_configured/not_called/finalized`, `abandoned_pre_provider/not_called/finalized`; `finalized_at IS NOT NULL` in every case), AND
3. deletion occurs in validated tenant context under FORCE RLS.

Cleanup must **preserve** (never silently delete) when: provider_outcome unknown; accounting_incomplete/finalization_failed; pending/admitted not reconciled; missing/unresolvable usage event; or any non-allowlisted state. TTL expiration alone never authorizes deletion. Missing events are quarantined for operator investigation. See §10.1.1 for SQL, lock ordering, and concurrency analysis.

**Cleanup/reservation race analysis (Rev8):**
- **Same lock order:** both reservation and cleanup lock `ai_idempotency_records` first. Reservation: `FOR UPDATE` on the exact key row; cleanup: `FOR UPDATE OF r SKIP LOCKED` on candidate rows. Cleanup then joins `ai_usage_events` for predicate evaluation; reservation locks the linked `ai_usage_events` row `FOR UPDATE` before reuse update. No opposing idempotency-first lock order is introduced.
- **Reservation wins lock:** cleanup either does not select the row or skips it with `SKIP LOCKED`. The reservation may complete reuse; cleanup in a later batch re-evaluates from committed state.
- **Cleanup wins lock:** cleanup deletes only rows whose current committed state matches T1–T6 and is strictly expired. If cleanup deletes the row, a concurrent reservation that later attempts Step 6 replacement gets no row and must fail closed (SQL/tx error mapped as no admission). If cleanup evaluates but the row is not eligible, it preserves the row.
- **Concurrent usage-event transition:** reconciliation/finalization may change `ai_usage_events` while cleanup is deciding. Cleanup uses a normal JOIN in its SQL statement; its eligibility decision is based on the rows it reads under its transaction/statement semantics. Because reservation takes `FOR UPDATE` on the usage-event row before reusing, a reuse and a conflicting finalize/reconcile of that same event cannot both succeed unnoticed; implementation-gate tests must cover the event-transition race.
- **SKIP LOCKED is not sufficient alone:** it avoids blocking but does not prove eligibility. Eligibility is proved only by the canonical T1–T6 predicate and strict expiry evaluated against locked/current rows.

---

### 3.10 Time/type convention (Rev6 I3)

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

## 4. Entity relationships

```
organizations 1─N organization_ai_quotas (1:1 effective row)
organizations 1─N ai_usage_events
users         1─N ai_usage_events
ai_usage_events 1─N ai_provider_attempts
organizations 1─N organization_usage_counters
users         1─N user_usage_counters
organizations 1─N ai_quota_audit_events
organizations 1─N ai_idempotency_records
users         1─N ai_idempotency_records
ai_plan_templates (reference) ── plan_code
ai_model_prices  (reference) ── provider/model/pricing_version
rate_limit_counters (global; no tenant FK)
```

`ai_usage_events.request_id` is the correlation key tying one logical request to counters, attempts, and idempotency records; it is not exposed as an authorization token.

---

---

## 5. Usage-accounting lifecycle

### 5.1 Admission (transaction lifecycle)

Admission is deliberately split so quota denial cannot leave orphaned pending events, unusable idempotency keys, or incremented counters.

**A. Pre-admission checks (no reservation side effects):**
1. Authenticate session; require `X-Organization-Id`; validate active membership/role.
2. Enforce CSRF + trusted Origin for POST.
3. Shared rate limiter checks short windows (IP/user/org/operation). Rejection returns `429` with `Retry-After`/rate headers; no provider call.
4. Validate body/schema (existing AI limits preserved).

**B. Admission transaction (short DB tx, no provider call):**
1. If `Idempotency-Key` supplied, run atomic reservation (§3.9.1). If `reserved=false`, return `409 Conflict` (no provider call). Reservation never marks stale-and-reuses; unresolved/unknown/incomplete/missing events are preserved and never replaced.
2. Insert `ai_usage_events` row: `outcome='pending'`, `provider_outcome='not_called'`, `accounting_state='admitted'`, `provider_started_at=NULL`, `request_id`, org/user, operation, `started_at=clock_timestamp()`.
3. Atomically reserve request quota(s) via trusted DB function/SQL (§7.3, §10.1.3). All required counters checked/reserved in one tx with fixed lock order.
4. **If any quota reservation fails:** `ROLLBACK` the entire admission transaction. No counters incremented, no pending event committed, no idempotency reservation committed. Then execute **C**.
5. **If all reservations succeed:** `COMMIT`. Event is state 1 (admitted, provider not started). Proceed to **D** pre-call marker; **no external provider I/O yet**.

**D. Mandatory pre-call marker and attempt creation (Rev7 B2):** follow §5.3.2 exactly. No external provider I/O before the marker/attempt transaction commits. Pre-provider refusal/configuration finalize with `provider_started_at NULL`.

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

### 5.2 Provider call (Rev6 I4)

- External provider I/O starts only after §5.1.D marker commit succeeds.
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
- `provider_started_at` is set once at first external I/O eligibility (step 6) and is not reset per fallback attempt. Each attempt has own `ai_provider_attempts.started_at/completed_at/status`.
- Late provider response after reconciliation/unknown classification: do not silently overwrite; record operator-investigation signal; only reviewed manual transition with durable evidence may reclassify.
- Provider adapter returns text plus optional usage metadata per attempt (primary + fallback).
- Existing sanitization, prompt construction, refusal behavior, response schema, and model fallback policy unchanged.
- Input refusals (injection/scope) detected before provider I/O: do not call provider; finalize as `refused_input`, `provider_outcome='not_called'`, `accounting_state='finalized'`, `provider_started_at NULL`. Quota remains consumed.

### 5.3 Finalization and reconciliation (Rev5, Findings B/C)

#### 5.3.1 Canonical state tuples

Every `ai_usage_events` row has a complete tuple: `outcome`, `provider_outcome` (the provider state), `accounting_state`, `failure_category`, `provider_started_at`, `completed_at`, `finalized_at`. `updated_at` is set on every mutation.

| # | State | outcome | provider_outcome | accounting_state | failure_category | provider_started_at | completed_at | finalized_at | Provider call may have occurred? | Terminal? | Reservation reuse after TTL? | Reconcile/cleanup eligible? |
|---|---|---|---|---|---|---|---:|---:|---:|---:|---:|
| 1 | Admitted, provider not started | `pending` | `not_called` | `admitted` | NULL | NULL | NULL | NULL | No | No | No (N3) | No |
| 2 | Provider call started, outcome unknown | `pending` | `unknown` | `admitted` | NULL | set | NULL | NULL | Yes | No | No (N4) | Reconcile only |
| 3 | Provider success confirmed, accounting persisted | `succeeded` | `succeeded` | `finalized` | NULL | **set** | set | set | Yes | Yes | Yes (T1) | Yes |
| 4 | Provider success confirmed, accounting finalization failed | `accounting_incomplete` | `succeeded` | `finalization_failed` | `persistence_error` | **set** | set | set | Yes | Yes | No (N2) | No |
| 5 | Provider failure confirmed, accounting finalized | `failed` | `failed` | `finalized` | `timeout` / `provider_http` / `malformed_response` | **set** | set | set | Yes | Yes | Yes (T2) | Yes |
| 6 | Provider outcome unknown after crash/stale execution | `provider_outcome_unknown` | `unknown` | `finalized` | `interrupted` | set | set | set | Yes | Yes | No (N1) | No |
| 7 | Input refused before provider call | `refused_input` | `not_called` | `finalized` | `input_refused` | NULL | set | set | No | Yes | Yes (T4) | Yes |
| 8 | Provider unavailable/not configured before call | `not_configured` | `not_called` | `finalized` | `not_configured` | NULL | set | set | No | Yes | Yes (T5) | Yes |
| 9 | Quota denied before provider call | `quota_denied` | `not_called` | `finalized` | `quota` | NULL | set | set | No | Yes | N/A (N6) | No |
| 10 | Admitted, provider never started, abandoned | `abandoned_pre_provider` | `not_called` | `finalized` | `abandoned` | NULL | set | set | No | Yes | Yes (T6) | Yes |
| 11 | Pre-provider persistence failure (marker/tx could not commit) | `failed` | `not_called` | `finalized` | `persistence_error` | NULL | set | set | No | Yes | Yes (T3) | Yes |

**Marker rule (Rev7 B2):** any state with `provider_outcome IN ('unknown','succeeded','failed')` MUST have `provider_started_at` set; any state with `provider_outcome='not_called'` MUST have it NULL. The Rev6 "set or NULL" allowance for states 3–5 is removed. A confirmed provider success or failure without a durable provider-start marker is not representable.

**Marker-commit failure (Rev7 B2):** if the provider-start marker transaction cannot commit, the provider is not called and the event is finalized as **state 11**, not as state 5. Outcome `failed` is used only for accounting/terminal classification; `provider_outcome='not_called'` proves no provider I/O occurred. State 11 is allowlisted for reuse (T3) because no provider call is possible.

**`completed_at` rule:** NULL only in the two non-terminal states (1, 2); set in every terminal state.

**`finalized_at` rule:** set when accounting reaches a terminal persisted classification (`accounting_state='finalized'` or `finalization_failed`); NULL while `accounting_state='admitted'`.

#### 5.3.2 Mandatory pre-call provider-start marker (Finding B)

The request path MUST perform:

1. Admit logical request (tx B commit). Event is state 1: `provider_started_at NULL`.
2. In the **same transaction as the marker**, insert the `ai_provider_attempts` row for the upcoming attempt with `status='started'`, `started_at=clock_timestamp()`, `completed_at=NULL`, no fabricated usage. The attempt insert and marker update commit or roll back together.
3. Persist provider-start marker: `UPDATE ai_usage_events SET provider_outcome='unknown', provider_started_at=clock_timestamp(), updated_at=clock_timestamp() WHERE ... state 1 ...` and commit. Event becomes state 2.
4. Only after marker tx commit succeeds may external provider I/O begin.
5. If the marker/attempt tx cannot be committed, **do not call provider**. Finalize the event as **state 11** (`outcome='failed'`, `provider_outcome='not_called'`, `accounting_state='finalized'`, `failure_category='persistence_error'`, `provider_started_at=NULL`, `completed_at=finalized_at=clock_timestamp()`) and return `503`. If even that update cannot commit, leave the event in state 1 for reconciliation; never fabricate a provider outcome and never leave a `started` attempt implying provider I/O. No external provider cost is incurred either way.

**Invariants:** provider I/O never starts before durable marker commit; admission age alone cannot prove provider execution; `provider_started_at` is never inferred.

#### 5.3.3 Allowed transitions (idempotent)

| From | To | Trigger | Auto reconciliation? |
|---|---|---|---|
| 1 | 2 | Mandatory pre-call marker tx committed | No (request path) |
| 1 | 7,8 | Pre-provider refusal/config failure | No |
| 1 | 11 | Provider-start marker/attempt tx cannot commit; provider not called | No (request path) |
| 1 | 10 | Stale admission reconciliation: `provider_started_at IS NULL` and admission older than admission grace; only if marker cannot have committed concurrently (row lock/conditional update) | Yes, idempotent |
| 2 | 3 | Normal success finalization | No |
| 2 | 5 | Confirmed provider failure finalization | No |
| 2 | 4 | Provider success observed in memory; finalization failed; best-effort status update succeeded | No (request path) |
| 2 | 6 | Stale provider-execution reconciliation: `provider_started_at IS NOT NULL` and older than provider timeout+grace; no confirmed durable outcome | Yes, idempotent |
| 4 | 4 | Repeated best-effort update | Idempotent no-op |
| 4 | 3 | **Only** operator recovery via `recover_ai_usage_event` (§28.4) with a durable committed `ai_provider_attempts` row proving success; `proteus_operator` identity, audited; never runtime grants | No (operator-reviewed) |
| 6 | 6 | Repeated stale reconciliation | Idempotent no-op |
| 6 | 3 or 5 | **Only** via `recover_ai_usage_event` (§28.4) with durable committed attempt evidence; audited operator action; automated reconciliation MUST NOT do this | No (operator-reviewed) |

**Attempt lifecycle:** an `ai_provider_attempts` row created as `started` is updated exactly once to `succeeded`, `failed`, or `unavailable` with `completed_at` and `failure_category` where applicable. Attempt-level terminality never changes the parent event this transaction defines; the parent event only moves through the rows above.

**Forbidden:** never 3->5,4->5,3->6,4->6,5->3; never mark unknown as confirmed not_called; never infer provider execution from admission age; never refund quota on accounting failure; never invent tokens/cost; never create second logical event. Terminal rows (`finalized`/`finalization_failed`) are immutable for all runtime roles (§28.1); the manual 4→3 and 6→3/5 paths exist only through the audited operator-recovery definer (§28.4).

#### 5.3.4 Reconciliation SQL (separate admission vs provider execution)

**Stale admission, provider never started (safe auto):**

```sql
WITH stale AS (
  SELECT id FROM ai_usage_events
  WHERE organization_id = current_organization_id()
    AND outcome='pending' AND provider_outcome='not_called'
    AND accounting_state='admitted' AND provider_started_at IS NULL
    AND started_at <= clock_timestamp() - (:admission_grace_seconds) * interval '1 second'
  ORDER BY started_at LIMIT :batch
  FOR UPDATE SKIP LOCKED
)
UPDATE ai_usage_events e
SET outcome='abandoned_pre_provider', provider_outcome='not_called',
    accounting_state='finalized', failure_category='abandoned',
    completed_at=COALESCE(e.completed_at, clock_timestamp()),
    finalized_at=clock_timestamp(), updated_at=clock_timestamp()
FROM stale s WHERE e.id=s.id
  AND e.provider_started_at IS NULL AND e.outcome='pending' AND e.provider_outcome='not_called';
```

**Stale provider execution, outcome unknown (safe auto):**

```sql
WITH stale AS (
  SELECT id FROM ai_usage_events
  WHERE organization_id = current_organization_id()
    AND outcome='pending' AND provider_outcome='unknown'
    AND accounting_state='admitted' AND provider_started_at IS NOT NULL
    AND provider_started_at <= clock_timestamp() - (:logical_deadline_seconds + :grace_seconds) * interval '1 second'
  ORDER BY provider_started_at LIMIT :batch
  FOR UPDATE SKIP LOCKED
)
UPDATE ai_usage_events e
SET outcome='provider_outcome_unknown', provider_outcome='unknown',
    accounting_state='finalized', failure_category='interrupted',
    completed_at=COALESCE(e.completed_at, clock_timestamp()),
    finalized_at=clock_timestamp(), updated_at=clock_timestamp()
FROM stale s WHERE e.id=s.id
  AND e.outcome='pending' AND e.provider_outcome='unknown' AND e.accounting_state='admitted';
```

The reconciliation predicates are mutually exclusive by `provider_started_at IS NULL/NOT NULL`. `FOR UPDATE SKIP LOCKED` prevents concurrent worker collision. Normal finalization uses request-owner row update with state predicates; if finalization commits first, reconciliation WHERE clause fails (no-op). If reconciliation commits first, normal finalization WHERE clause fails and request path must log/investigate - it must not overwrite unknown with guessed success/failure unless durable provider evidence is present.

#### 5.3.5 Provider response vs reconciliation race

- If normal finalization obtains durable provider response and can commit state 3/4/5 before reconciliation, it wins.
- If reconciliation commits state 6 first, a late in-memory response must not silently convert to 3/5. The system records an operator-investigation signal with request/provider correlation IDs. A reviewed manual transition may apply only with durable evidence.
- Automated path never fabricates outcome. Confirmed provider success in hand but DB finalize failed should follow state 4 best-effort path.

#### 5.3.6 Multi-process and restart safety

- Startup reconciliation is idempotent and bounded; insufficient alone for multi-process.
- Bounded maintenance command/periodic worker recommended; same idempotent predicates.
- Two reconciliation workers safe via SKIP LOCKED.
- Restart: events in state 1 with NULL provider_started_at may be abandoned after admission grace; events in state 2 with provider_started_at set may be marked unknown after the logical deadline plus grace (§5.2), not the per-attempt timeout.

#### 5.3.7 Acceptance criteria (Finding B)

Scenarios (design-required, not executed): 1. Admission delayed before provider start - no unknown classification by admission age. 2. Crash after admission before provider-start marker - may become abandoned_pre_provider after admission grace. 3. Crash after provider-start marker before provider call - becomes provider_outcome_unknown after the logical deadline plus grace. 4. Crash during provider call - unknown after the logical deadline plus grace, never after the first attempt's individual timeout. 5. Provider response after reconciliation begins - no silent overwrite; operator investigation unless durable evidence. 6. Normal finalization racing stale reconciliation - row lock/predicate prevents double-write. 7. Two reconciliation workers - SKIP LOCKED idempotent.

### 5.4 Exact-once and idempotency semantics

- One accepted HTTP request → one `request_id` → at most one `ai_usage_events` row (unique `request_id`).
- Provider retries/fallback are per-attempt rows in `ai_provider_attempts`, never extra logical events.
- Client `Idempotency-Key` is **optional in CP5 MVP** (proposed). When supplied, atomic reservation in §3.9.1 prevents duplicate active admission; duplicate active/unexpired key returns `409`. Expired key reuse is allowed only for the explicit terminal finalized allowlist in §3.9.1; unknown/incomplete/pending/missing states are never reusable, even if expired.
- No response replay: duplicate returns `409`, never cached AI output.
- Without a key, client retries are new logical requests and may consume additional quota/rate budget.
- Idempotency records are independent of usage events; usage events remain after idempotency-key expiration/cleanup.

---

---

## 6. Provider abstraction

### 6.1 Interface

```python
@dataclass
class ProviderAttemptUsage:
    prompt_tokens: int | None
    candidate_tokens: int | None
    total_tokens: int | None
    cached_tokens: int | None
    token_source: Literal["provider", "partial", "unavailable"]
    provider_request_id: str | None

@dataclass
class ProviderAttempt:
    attempt_number: int
    provider: str
    model: str
    fallback_used: bool
    started_at: datetime
    duration_ms: int
    provider_request_id: str | None
    # Terminal status only. "started" exists in the DB but is never returned by the adapter.
    status: Literal["succeeded", "failed", "unavailable"]
    failure_category: Literal[
        "timeout", "provider_http", "malformed_response",
        "persistence_error", "interrupted", "not_configured",
    ] | None
    usage: ProviderAttemptUsage | None
    # Pricing selected as-of started_at and persisted with the attempt
    pricing_version: str | None = None
    pricing_effective_from: datetime | None = None
    estimated_cost_micros: int | None = None
    cost_source: Literal["computed", "partial", "unavailable"] = "unavailable"

@dataclass
class ProviderResult:
    text: str
    provider: str
    model: str
    attempts: list[ProviderAttempt]
    duration_ms: int
    fallback_used: bool
    fallback_model: str | None
```

The adapter maps provider-specific fields; routes keep the existing response models. Provider selection is configuration, not a new engine.

### 6.2 Gemini mapping (when present)

Read `usageMetadata.promptTokenCount`, `candidatesTokenCount`, `totalTokenCount`, and optional cached/thought counts. These are provider-reported. Token completeness is **field-level** (Rev7 I4): all required fields present → `token_source='provider'`; some but not all present → `token_source='partial'`; none present → `token_source='unavailable'`. A partially reported attempt is **not** `unavailable` and **not** `provider`. **Do not estimate tokens heuristically in MVP.**

### 6.3 Fallback and aggregation

- Each provider attempt is recorded independently in `ai_provider_attempts` with its own usage metadata and pricing.
- **Aggregate usage** is derived at query time from `ai_provider_attempts`, summing every non-NULL value regardless of the attempt's `token_source`:
  - `total_known_prompt_tokens` = `SUM(prompt_tokens)`.
  - `total_known_candidate_tokens` = `SUM(candidate_tokens)`.
  - `total_known_total_tokens` = `SUM(total_tokens)`.
- **Field-level completeness** is tracked per aggregate field, not just per attempt:
  - A field is `complete` when every attempt reports it, `partial` when at least one attempt reports it and at least one does not, `unavailable` when no attempt reports it.
  - An aggregate field is never marked `complete` merely because one attempt reported it.
- **Attempt `token_source`**: `provider` = all required fields present; `partial` = at least one but not all; `unavailable` = none. A partial attempt still contributes its known fields to the sums above.
- **Aggregate cost**:
  - `known` — every attempt has usable tokens and a matching price row; sum is exact.
  - `partial` — at least one attempt has a computed cost and at least one does not; sum covers only the computed attempts.
  - `unavailable` — no attempt has both tokens and a price.
  - Never represented as `complete` when any attempt cost is unavailable.
- Failed attempts with no usage contribute no invented tokens. An attempt with `token_source='partial'` contributes the fields it actually reported.
- Provider/business error categories are sanitized; raw response bodies are logged no more than today and never stored.

### 6.4 Cost

- Each attempt's `estimated_cost_micros = round(prompt_tokens/1e6 * input_price + candidate_tokens/1e6 * output_price)` in integer micros. The arithmetic is executed at finalization, but the price is selected **as-of `attempt.started_at`**, so the result is deterministic and reproducible from the persisted attempt row (Rev7 I3).
- Price selection: the `ai_model_prices` row with the greatest `effective_from <= attempt.started_at` for the attempt's provider+model. If no such row exists, tokens/prices are unavailable → NULL and `cost_source='unavailable'`; never fall forward/backward to a different priced version.
- A price configuration change during a logical request affects only attempts that start after the new `effective_from`; already-started attempts keep their selected version. Cost is never recalculated from a newer price.
- Store `pricing_version`, `pricing_provider`, `pricing_model`, `pricing_effective_from` per attempt; these are the immutable reference needed to reproduce the calculation.
- This is an estimate derived from provider-reported tokens, never presented as a provider invoice or actual charge.

### 6.5 Provider switching

The accounting layer consumes `ProviderResult`, so a future provider needs only an adapter. Models with different tokenization or missing usage metadata degrade to `unavailable`, not fabricated numbers.

---

---

## 7. Quota architecture

### 7.1 MVP model and initialization

Enforced in MVP:

| Limit | Scope | Window |
|---|---|---|
| Requests/day | organization | UTC day |
| Requests/month | organization | UTC calendar month |
| Requests/day | user within organization | UTC day |
| Requests/minute, hour | org/user/IP/operation | shared fixed windows |

Recorded but **soft** in MVP (shown, not blocking): provider-reported input/output/total tokens and estimated cost per org/month. Request quotas stop abuse in MVP; token/cost hard enforcement is phase 2.

`operation_limits` is stored for future per-operation caps; MVP applies org/user/global request limits. `explain_domain` and `assistant` share the organization budget.

#### 7.1.1 RLS-safe quota initialization (Finding B)

Quota rows are created atomically at organization creation. No lazy member insert path. No new SECURITY DEFINER, no migration-owner request path, no FORCE RLS weakening, no broad member INSERT grant.

**Verified CP3 facts (code):**
- `tenancy/db_context.py`: `set_user_context` / `set_organization_context` use `set_config(..., true)` (transaction-local).
- `tenancy/service.py:create_personal_workspace`: sets user context, sets org context to new org id, inserts `Organization`, flushes, sets org context, inserts owner `OrganizationMembership`, flushes, clears org context. Docstring: "Must run in the same transaction that creates the user."
- `tenancy/service.py:create_shared_organization`: sets org context, inserts `Organization`, flushes on conflict, sets org context, inserts owner `OrganizationMembership`, flushes. Caller commits.
- `0004_tenancy.py`: `organizations_insert` allows `created_by_user_id=current_user_id()` with kind/status checks; `memberships_insert` allows self owner insert when org created by current user (and invited acceptance case); `is_active_organization_member` is SECURITY DEFINER STABLE with pinned search_path, reads memberships; memberships ENABLE RLS but not FORCE; organizations/memberships/invitations policies as defined.

**Personal workspace creation transaction (exact order):**
1. Caller begins tx and creates `users` row.
2. `set_user_context(db, user.id)` → `app.current_user_id` set (tx-local).
3. Generate `organization_id`; `set_organization_context(db, organization_id)` → `app.current_organization_id` set.
4. Insert `organizations` (personal, owner_user_id=user.id, created_by_user_id=user.id), `flush()`. Authorized by `organizations_insert`.
5. `set_organization_context(db, organization.id)` (reaffirm).
6. Insert `organization_memberships` (user_id=user.id, role=owner, status=active), `flush()`. Authorized by `memberships_insert` self+org-created-by-current-user branch.
7. **Insert `organization_ai_quotas`** (organization_id, plan_code='free', default limits), `flush()`. Authorized by CP5 `organization_ai_quotas_insert` policy: `organization_id = current_organization_id() AND EXISTS (SELECT 1 FROM organization_memberships m WHERE m.organization_id=current_organization_id() AND m.user_id=current_user_id() AND m.status='active' AND m.role IN ('owner','admin'))`. At this point user context is set, org context is set, owner membership row exists in same tx and is visible to the user through memberships RLS (`user_id=current_user_id()` SELECT policy).
8. `set_organization_context(db, None)` (current behavior).
9. Caller commits. Rollback clears tx-local settings and all inserted rows.

**Shared organization creation transaction (exact order):**
1. Authenticated request; user context already set by dependency.
2. Set org context to new `organization_id`.
3. Insert `organizations` (shared, owner_user_id NULL, created_by_user_id=creator.id), `flush()`.
4. Set org context to organization.id; insert owner `organization_memberships`, `flush()`.
5. **Insert `organization_ai_quotas`** with same RLS policy as above, `flush()`.
6. Commit. On conflict/rollback, no partial state.

**RLS policy requirement for `organization_ai_quotas`:**
- SELECT: active member in current org context (and role constraints as §11.3).
- INSERT: `organization_id = current_organization_id() AND is_active_organization_member(organization_id, current_user_id()) AND owner/admin role` (role checked via membership subquery; no broad member grant). This supports creation because step 6/4 creates owner membership before quota insert.
- UPDATE: owner/admin only, same org context; audited.
- No DELETE for normal app flow.

**Compatibility conclusion:** The current CP3 transaction shape supports this sequence with no elevated privileges. The CP5 design requirement is placing quota INSERT after owner membership INSERT and before commit/clearing org context, and adding a narrow owner/admin INSERT policy.

**Explicit CP5 implementation integration (design requirement, not performed now):** `tenancy/service.py:create_personal_workspace` currently clears org context after membership flush (step 8 above). CP5 implementation must modify that CP3 service transaction to insert `organization_ai_quotas` **before** `set_organization_context(db, None)`, while `app.current_user_id` and `app.current_organization_id` are still set and the owner membership row is flushed in the same tx. If an implementer cannot place it there, they must re-establish the same tx-local user/org context before the quota INSERT and clear it afterward; they must not use migration-owner/request-bypass paths. The shared-org creation flow must apply the same order (quota INSERT before commit, after owner membership flush). No CP3 code is modified by this design revision.

### 7.2 Defaults and plans

Illustrative free defaults (configuration, not product pricing): **100 org requests/day**, **1,000 org requests/month**, **25 requests/day/user**, 2,000,000 tokens/month (soft), $10 estimated/month (soft). Plans `starter/professional/enterprise` are template rows with limits; no purchase/subscription flow, no Stripe. Defaults are seeds/configuration and must be approved as product policy.

Effective quotas are materialized per organization; `plan_code` records provenance. Admin override fields let owner/admin change limits within validation limits; changes are audited. A server hard maximum (configuration) may cap overrides to prevent accidental cost exposure.

### 7.3 Atomic quota reservation (Rev5 D)

Quota enforcement is performed by a trusted DB function `reserve_ai_request_quota(...)` (see §10.1.3). Direct counter DML by ordinary members is denied. The function derives effective limits from DB records; callers MUST NOT supply effective limits as trusted parameters.

**Trusted quota resolution and event binding (Rev6 I2):**
1. Validate context: `current_organization_id()` not null, `current_user_id()` not null, active membership exists, `p_org_id=current_organization_id()`, `p_user_id=current_user_id()`.
2. Atomically validate and lock the logical request row: `SELECT ... FROM ai_usage_events WHERE request_id=p_request_id AND organization_id=p_org_id AND user_id=p_user_id FOR UPDATE`. The row MUST exist, belong to same org/user, have expected operation (match `p_operation`), be in initial pending state (`outcome='pending', provider_outcome='not_called', accounting_state='admitted', provider_started_at IS NULL, finalized_at IS NULL`), not quota-denied/finalized, and not already quota-reserved. Implement reservation marker as `quota_reserved_at timestamptz NULL` (or equivalent idempotent guard) on `ai_usage_events` set in same tx; duplicate reservation for same request_id returns `already_reserved`/idempotent no-op.
3. Resolve `organization_ai_quotas` for `p_org_id`. If missing: return `quota_configuration_missing`.
4. Effective limits come from DB quota row (materialized effective limits). No caller-supplied effective limits trusted.

**Membership visibility for the definer owner (Final clarification, Issue 2 — repository-verified):**
- `organization_memberships` has RLS **ENABLEd but not FORCEd** (`0004_tenancy.py:294–296`). The existing permissive `memberships_select` policy (`0004_tenancy.py:365–376`) is `user_id = current_user_id() OR (organization_id = current_organization_id() AND is_active_organization_member(...))` and applies to every non-owner role, including `proteus_cp5_quota_fn_owner`.
- Because the definer runs inside the caller's transaction, the transaction-local `app.current_user_id` / `app.current_organization_id` settings are visible to it. With context set, the owner can read exactly the current user's membership rows (first policy branch) — sufficient to validate the current org/user association, `status`, and `role`. **No new membership policy is required**; adding one would only widen the permissive union.
- Required privilege: explicit `GRANT SELECT (organization_id, user_id, role, status) ON organization_memberships TO proteus_cp5_quota_fn_owner` (default privileges cover `proteus_app` only).
- The function reads the single row `WHERE organization_id = current_organization_id() AND user_id = current_user_id()` and enforces in SQL: row exists, `status='active'`, and role in the permitted set. RLS provides row visibility; **active-status and role checks are function-level, not RLS guarantees**.

| Rejection case | Mechanism | Returned status |
|---|---|---|
| Missing/invalid user or org context | `current_*` NULL/empty → policy matches no row; function pre-check fails | `invalid_context` |
| User belongs to another organization | No row for (current org, current user) under RLS | `invalid_context` |
| Mismatched `p_org_id`/`p_user_id` vs context | Function pre-check `p_org_id=current_organization_id() AND p_user_id=current_user_id()` | `invalid_context` |
| Inactive/revoked membership | Row visible but `status <> 'active'` → function rejects | `invalid_context` |
| Role not permitted for the operation | Function role check | `invalid_context` |

Required PostgreSQL tests (implementation gate): each row above, plus a cross-org attempt with valid context in org A while passing org B's identifiers, and a revoked-membership attempt mid-session.

**Atomic multi-counter reservation:**
Counters reserved in fixed lock order in one tx (all `period_start` values are `timestamptz` produced by the canonical §3.10 expressions):
1. org day: `period_kind='day'`, `period_start = date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`
2. org month: `period_kind='month'`, `period_start = date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`
3. user day: `(organization_id, user_id, period_kind='day', same day_start expression)`
Optional operation counters (phase 2) come after user day in deterministic key order.

For each counter, conditional upsert:

```sql
INSERT INTO organization_usage_counters(organization_id, period_kind, period_start, requests, updated_at)
SELECT :org, :kind, :period_start, 1, clock_timestamp()
WHERE :limit >= 1
ON CONFLICT (organization_id, period_kind, period_start)
DO UPDATE SET requests = organization_usage_counters.requests + 1, updated_at = clock_timestamp()
WHERE organization_usage_counters.requests < :limit
RETURNING requests;
```

No row returned means limit exhausted/invalid zero. On any failure, raise/return failure and roll back the whole admission tx (no partial increments). No quota row exists => `quota_configuration_missing`. Zero/disabled limit => exhausted result.

**Stable function result contract:**

| status | Meaning |
|---|---|
| `admitted` | All required counters reserved |
| `organization_daily_exhausted` | Org day limit reached |
| `organization_monthly_exhausted` | Org month limit reached |
| `user_daily_exhausted` | User day limit reached |
| `quota_configuration_missing` | No org quota row / invalid config |
| `request_not_found` | Usage event missing/wrong org/user/operation/state |
| `already_reserved` | Idempotent duplicate for same request_id (no additional increments) |
| `invalid_context` | Missing/invalid org/user/membership context |
| `internal_error` | Unexpected failure (no partial commit) |

Return includes safe metadata: `scope`, `remaining` where safe, `reset_at`/Retry-After basis. Do not leak another user's quota details beyond allowed visibility.

**Token/cost accounting (D4, Rev7 I5):** direct counter DML remains prohibited. The MVP decision is explicit: **token/cost counters are derived, not maintained.**

- MVP: only `requests` is incremented. Token/cost visibility is computed at query time from `ai_provider_attempts` (§6.3); `consumed_tokens`/`consumed_cost_micros`/`reserved_*` remain `0` and are not read as authoritative usage.
- Phase 2 (only if owner approves hard token/cost enforcement): `finalize_ai_usage_accounting(p_request_id uuid, p_org_id uuid)` must (a) be idempotent by a persisted per-request accounting marker, (b) run in a single short transaction after the attempt rows are committed, (c) be safe to retry, (d) leave the event `accounting_incomplete` with no partial counter mutation on failure, (e) never invent missing tokens/cost, and (f) never double-count. Its full privilege/RLS contract is in §10.3.
- There is no intermediate mode where some attempts update counters and others are derived. If the function is not implemented, the counters remain untouched and all token/cost reads derive from attempts.

**Concurrency:** conditional upserts + row locks serialize competing requests; fixed lock order prevents deadlocks. Quota config changes are administrative and should take effect on next reservation; concurrent change cannot create partial counter increments.

### 7.4 Reset

- Lazy period rows: day/month keys are computed in SQL; no cron/reset job.
- Day starts at 00:00 UTC; month at the first day 00:00 UTC. `Retry-After` is seconds to the next boundary.
- Old counter rows are retained for bounded history and cleaned in batches; reset never mutates historical usage.

### 7.5 Exhaustion and admin overrides

- Quota exhaustion → `429` with a stable `detail`, `Retry-After`, and `X-Quota-*` headers; the provider is not called.
- Owner/admin can update quotas via `PUT /api/organizations/{id}/ai-quota` (validated ranges, CSRF/Origin, role check).
- Every override writes `ai_quota_audit_events` with before/after and actor. No silent self-service escalation.
- Plan assignment is an admin action; no billing state changes.

### 7.6 Token/cost enforcement (phase 2)

**Phase 2 only; not implemented in MVP.** Admission would reserve a conservative token/cost ceiling per request (configured max output + bounded input estimate) using conditional `UPDATE … WHERE reserved + consumed + reserve <= limit`. The phase-2 `finalize_ai_usage_accounting` function (§7.3) converts reserved to consumed; unknown/aborted calls keep the reservation until reconciliation. No token numbers are fabricated if the provider does not report them; token enforcement is disabled while `token_source='unavailable'` rather than rejecting/charging arbitrary values.

---

---

## 8. Shared rate limiting

### 8.1 Backend decision: PostgreSQL

**Use PostgreSQL-backed fixed-window counters. Do not add Redis in CP5.**

| Criterion | PostgreSQL | Redis |
|---|---|---|
| New infrastructure | none (existing DB) | new service, persistence, monitoring, credentials |
| Atomicity | single-row upsert/locks | strong, faster |
| Performance | sufficient for MVP auth/AI traffic; one indexed write per check | better at very high QPS |
| Failure behavior | same DB failure as auth/scan (already 503) | new failure domain/cache split |
| Operational complexity | migrations/RLS/cleanup already exist | deployment, HA, eviction, security |
| MVP suitability | best | unnecessary |

Trade-off: DB writes add latency and load; at high QPS a dedicated store may be justified. That is a future capacity decision, not a CP5 requirement. PostgreSQL avoids a second source of truth and keeps fail behavior coherent.

### 8.2 Fixed-window operation, 15-minute support, and cleanup (Finding D)

**Limiter type:** fixed-window counters (not sliding window). Existing process-local limiters are sliding windows in current code; CP5 shared replacement uses fixed UTC buckets for atomic DB simplicity. This is an explicit behavioral change: fixed windows can allow boundary bursts (up to 2x at window edge). Product/security must accept this trade-off or request a later sliding/leaky-bucket design; for MVP auth/AI abuse control it is acceptable and documented.

**Existing call-site inventory (verified, must be preserved unless explicitly approved):**

| Current limiter | Location | Limit | Window seconds | Scope/key | Before/after auth | Rejection |
|---|---:|---:|---:|---|---|---|
| `LOGIN_ACCOUNT` | `auth/rate_limit.py` | 10 | 900 | IP+email hash (account) | before account lookup completion | 429 generic |
| `LOGIN_IP` | `auth/rate_limit.py` | 30 | 900 | IP | before auth | 429 generic |
| `INVITATION_ACCEPT` | `auth/rate_limit.py` | 10 | 60 | IP | before/around accept | 429 generic |
| `RESET_REQUEST` | `auth/rate_limit.py` | 5 | 3600 | IP/email keyed by route logic | before sensitive action | 429 generic |
| `RESET_CONFIRM` | `auth/rate_limit.py` | 10 | 3600 | IP/email keyed by route logic | before sensitive action | 429 generic |
| `SCAN_CREATE_LIMITER` | `app.py` | 10 | 3600 | user id | after auth+tenant | 429 |
| `URL_RISK_LIMITER` | `app.py` | 10 | 60 | client IP and user id (two checks) | after auth+tenant | 429 |
| AI limiter | `core/ai_analyst.py` | 12 (env) | 60 | client IP | currently public; CP5 makes authenticated+org-scoped | 429/503 mapped |

CP5 may add AI org/user/operation windows and export/read limits, but must not silently drop or weaken existing protections.

**Single-statement bucket calculation and upsert (Rev7 B7, required):**

One PostgreSQL statement captures one DB timestamp and derives bucket/count/reset values from it. Do not calculate `window_start` in application code or in a separate query.

```sql
WITH params AS (
  SELECT
    clock_timestamp() AS ts,
    :window_seconds::integer AS window_seconds,
    :limit::integer AS lim
),
safe_bucket AS (
  -- B7: denominator guarded structurally. PostgreSQL may inline/reorder a
  -- separate filter CTE, so division must be inside CASE over the guarded value.
  SELECT
    ts,
    window_seconds,
    lim,
    CASE
      WHEN window_seconds > 0
        THEN to_timestamp(floor(extract(epoch FROM ts) / window_seconds) * window_seconds)
      ELSE NULL
    END AS window_start,
    CASE
      WHEN window_seconds > 0
        THEN to_timestamp(floor(extract(epoch FROM ts) / window_seconds) * window_seconds)
             + make_interval(secs => window_seconds)
      ELSE NULL
    END AS window_end,
    CASE
      WHEN window_seconds > 0
        THEN to_timestamp(floor(extract(epoch FROM ts) / window_seconds) * window_seconds)
             + make_interval(secs => window_seconds)
             + interval '5 minutes'
      ELSE NULL
    END AS expires_at
  FROM params
),
upsert AS (
  INSERT INTO rate_limit_counters (
    scope, key_hash, window_seconds, window_start, count, expires_at
  )
  SELECT :scope, :hash, b.window_seconds, b.window_start, 1, b.expires_at
  FROM safe_bucket b
  WHERE b.window_start IS NOT NULL
    AND b.lim >= 1
  ON CONFLICT (scope, key_hash, window_seconds, window_start)
  DO UPDATE SET count = rate_limit_counters.count + 1,
                expires_at = GREATEST(rate_limit_counters.expires_at, EXCLUDED.expires_at)
  WHERE rate_limit_counters.count < (SELECT lim FROM safe_bucket)
  RETURNING count
)
SELECT
  p.ts AS now_at,
  b.window_start,
  b.window_end,
  b.expires_at,
  u.count,
  CASE
    WHEN b.window_start IS NULL THEN NULL
    ELSE GREATEST(1, ceil(extract(epoch FROM (b.window_end - p.ts)))::int)
  END AS retry_after_seconds,
  CASE
    WHEN b.window_start IS NULL OR b.lim <= 0 THEN 0
    ELSE GREATEST(0, b.lim - COALESCE(u.count, b.lim))
  END AS remaining,
  (b.window_start IS NOT NULL) AS valid_window,
  (u.count IS NOT NULL) AS admitted
FROM params p
LEFT JOIN safe_bucket b ON true
LEFT JOIN upsert u ON true;
```

**Semantics:**
- `now_at` is captured once in-statement and reused for bucket, expiry, and retry-after.
- **Invalid window handling (B7):** `window_seconds <= 0` or NULL yields `window_start IS NULL` without division. No upsert row is produced, no counter is written, `valid_window=false`, `admitted=false`, `remaining=0`. The application must return a fail-closed internal error (500/configuration error) and must not call the provider or return a rate-limit success. Zero/negative limit also produces no upsert row → fail closed.
- Conflict path increments only when `count < :limit`; no upsert row → reject with `retry_after_seconds`.
- Concurrent workers: ON CONFLICT row lock serializes; no bypass.
- Boundary delay: if app computes nothing separately, there is no app/DB timestamp split. All bucket math uses the same `now_at`.
- Fixed-window boundary burst remains a documented trade-off (not sliding window). Do not represent 900s as four 60s windows.
- Required validation (design-time; not executed): `window_seconds` in `{0, -1, 60, 900, 3600}`; invalids produce no row change and `valid_window=false`; valid values produce correct bucket boundaries under `SET TIME ZONE 'UTC'`, `'America/New_York'`, and `'Asia/Tokyo'`.

**Cleanup (full PK, bounded, SKIP LOCKED):**

```sql
WITH expired AS (
  SELECT scope, key_hash, window_seconds, window_start
  FROM rate_limit_counters
  WHERE expires_at < clock_timestamp()
  ORDER BY expires_at
  LIMIT :batch
  FOR UPDATE SKIP LOCKED
)
DELETE FROM rate_limit_counters r
USING expired e
WHERE r.scope = e.scope
  AND r.key_hash = e.key_hash
  AND r.window_seconds = e.window_seconds
  AND r.window_start = e.window_start;
```

**HMAC-SHA256 key design (unchanged from Rev2, confirmed):**

- Dedicated secret: `PROTEUS_RATE_LIMIT_HMAC_SECRET`, env-only (or secret manager injecting env). **Generation requirement:** 32 cryptographically random bytes, e.g. `openssl rand -hex 32` or `python -c "import secrets; print(secrets.token_hex(32))"` (64 hex chars). **Startup validation checks byte length only** (decoded length >= 32 bytes) and rejects empty/placeholder values; a program cannot measure actual entropy, so randomness is guaranteed by the generation procedure, not by validation (Final clarification, Issue 7). Rotation: provision a new random secret via the same procedure; old buckets expire naturally (no dual-key overlap in MVP); rotation is an ops change with the temporary extra allowance documented above.
- Canonical key: `"{scope}|{identifier}"`, scope-bound and unambiguous.
- Stored value: `HMAC-SHA256(secret, canonical_key)` hex.
- Rotation resets counter identity (MVP no dual-key overlap); old rows expire naturally; temporary extra allowance accepted/monitored (owner decision).
- Privacy caveat: prevents straightforward recovery without secret; not anonymous. No raw IP/email/org/user IDs stored or logged.

### 8.3 Scopes

| Scope | Keys | Examples |
|---|---|---|
| IP | HMAC of canonical `"ip|{client_ip}"` | login, reset, AI, URL, anonymous abuse |
| User | HMAC of canonical `"user|{user_id}"` | AI, scans, exports, org actions |
| Organization | HMAC of canonical `"organization|{org_id}"` | AI org minute/hour, invitations |
| Operation | HMAC of canonical `"operation|{endpoint}"` | AI explain vs assistant, reset confirm |

Never trust `X-Forwarded-For`; use `request.client.host` unless a trusted proxy integration is explicitly deployed.

### 8.4 Failure behavior

- Limiter SQL/DB failure → **fail closed** (`503 Service Unavailable`) for auth-sensitive, AI/cost-bearing, and tenant-data operations. These routes already require the database, so this does not introduce a new availability dependency.
- **Normal mode: no process-local fallback, ever.** A fallback would let attackers bypass shared limits during an outage. DB failure → fail closed (503). `/` static and static assets remain available.
- **Emergency local mode (separate, explicitly authorized operational mode — Final clarification, Issue 6):** retained only as a break-glass option, never automatic.
  - Activation: owner or designated ops lead sets `PROTEUS_RATE_LIMIT_EMERGENCY_LOCAL=true` and restarts; the application refuses to enable it silently at runtime.
  - Recording: startup logs a loud WARNING with the mode and actor-provided change reference; a persistent gauge `rate_limit_emergency_mode{environment}=1` is exposed; the activation is recorded in the ops change log.
  - Security downgrade communication: limits become per-instance (multi-worker deployments multiply effective limits); this is announced to the owner and reflected in the gauge/log until disabled.
  - Disable/restore: unset the variable and restart; normal shared limiting resumes; restoration is verified by a shared-counter check across instances (gate G13) and the gauge returning to 0.
  - This mode does not change fail-closed behavior for quota/idempotency/admission; it affects only the rate-limit layer.
- Cleanup: delete expired rows in bounded batches at startup/opportunistically; index on `expires_at`; cleanup logs counts only.
- Add `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` on limited endpoints; quota-specific `X-Quota-*` headers on AI.

### 8.5 Preserved protections

Shared limits run **after** existing authentication/CSRF/Origin/membership checks or alongside them; they never replace or weaken them. Login/reset limits remain before account lookup; organization context is validated before AI quotas.

---

---

### 8.6 Multi-tier atomicity and rate-limit definers (Final closure)

**Multi-tier policy (decided): all tiers are evaluated atomically in one short transaction.** Tiers are consumed in the fixed order `ip → user → organization → operation`. If any tier rejects, the transaction rolls back and **no tier retains consumption** for the rejected request.

- Operational consequence: a rejected request never burns budget in other tiers; counters reflect only admitted-through-limiter requests.
- Security consequence: an attacker cannot use a cheap rejected tier to exhaust a victim's other-tier budget; conversely, rejected floods do not self-throttle via other tiers, so the rejecting tier itself must remain configured (it is).
- DB failure during any tier evaluation → fail closed (503); the partial transaction rolls back.
- Fixed tier order prevents deadlocks between concurrent multi-tier checks.

**Definer model (decided): the application role has no direct DML on `rate_limit_counters`.** Two narrow SECURITY DEFINER functions replace direct access:

| Function | Owner | Body | EXECUTE |
|---|---|---|---|
| `consume_rate_limit(p_scope text, p_key_hash char(64), p_window_seconds integer, p_limit integer) RETURNS TABLE(admitted boolean, valid_window boolean, remaining integer, retry_after_seconds integer, window_start timestamptz, window_end timestamptz)` | `proteus_cp5_ratelimit_fn_owner` (NOLOGIN, NOBYPASSRLS, not table owner) | the single-statement guarded-denominator upsert of §8.2, schema-qualified, `search_path=pg_catalog, public`; validates `p_scope` in the allowed set, `p_key_hash` format, `p_limit >= 0`; window guard is structural (§8.2) | REVOKE PUBLIC; GRANT to `proteus_app` |
| `cleanup_rate_limit_counters(p_batch integer) RETURNS integer` | same owner | bounded `DELETE ... FOR UPDATE SKIP LOCKED` of §8.2; batch 1..100 | REVOKE PUBLIC; GRANT to `proteus_maint` only |

The table has no RLS (global infrastructure, hashed keys only); the owner role receives explicit `SELECT/INSERT/UPDATE` (consume) and `SELECT/UPDATE/DELETE` (cleanup) grants on the table. Because CP1 default privileges grant `proteus_app` full DML on new tables, migration `0006` must explicitly `REVOKE INSERT, UPDATE, DELETE, SELECT ON rate_limit_counters FROM proteus_app` after creation. The multi-tier transaction calls `consume_rate_limit` once per tier in fixed order and rolls back on the first rejection.
---

## 9. API hardening matrix

Priority: P1 before any public deployment, P2 before broader customer use, P3 follow-up.

| Endpoint/group | Current evidence/gap | CP5 action | Priority |
|---|---|---|---|
| `POST /api/ai/explain-domain` | Public; no org/user attribution; process-local IP limit only; no CSRF/Origin; 1 MiB body | Require session + active org + CSRF/Origin; shared limiter + quota + usage; preserve body/schema/sanitization | P1 |
| `POST /api/ai/assistant` | Same as above | Same; keep refusal/response behavior | P1 |
| `POST /api/scan` | Auth/org/CSRF; `brand` and `allowlist` unbounded in schema; process-local 10/hour | Bound brand/allowlist (max count/length); global/per-route body cap; shared limiter; rate headers | P1 |
| `POST /api/inspect-url` | Auth/org/CSRF; process-local IP+user; body field 2048 | Shared limiter; body cap; preserve SSRF policy | P1 |
| Auth login/reset/invite | Auth/CSRF/Origin; process-local limits | Shared limiter; fail closed; no auth weakening | P1 |
| Organization create/invite | Auth/CSRF/role; process-local limits | Shared limiter; audit | P2 |
| Scan status/results | Auth + scan membership; no rate limit | Add modest per-user read limit? keep low priority; no data bypass | P2 |
| Exports CSV/JSON/MISP, takedown | Auth + scan membership; repeated CPU work; no limit | Shared export/takedown limits; bounded output by scan cap; Retry-After | P2 |
| Screenshot | Auth + scan membership; disk read; no limit | Shared per-user/org limit; keep path checks | P2 |
| `GET /api/scans`, `/api/url-inspections` | Auth/org; limit ≤100 but offset unbounded | Cap/normalize offset or cursor; shared read limit | P2 |
| Organization member list | Auth/admin; **unbounded list** | Pagination (`limit`/`offset` or cursor) with max page | P2 |
| `POST /api/ai...` validation errors | Sanitized 422; provider detail mapped | Preserve; never include prompts/keys/provider body | P1 |
| All mutating routes | AI body cap only | Global request-body middleware with per-route caps; reject unknown oversized bodies before parsing | P1 |
| All API | No rate-limit headers | Emit headers on 429 and success where cheap | P2 |
| All external/provider calls | AI timeout 30 s; no general request timeout | Server/proxy timeout budget; provider timeouts; export CPU limits | P2 |
| Static `/` | Public, no data | No change | — |

Preserve CP0.5: SSRF destination policy, CGNAT/IPv6 blocking, AI body/field limits, sanitized validation errors, provenance semantics, CP4 authorization/RLS.

---

---

## 10. RLS and privilege model

### 10.1 RLS, privileges, and accounting-integrity matrix (Rev4, Finding C)

`ENABLE` + `FORCE ROW LEVEL SECURITY` on all CP5 tenant tables. App role remains non-owner, no `BYPASSRLS`, no `CREATE`. RLS enforces tenant isolation and row/user/role predicates; **RLS cannot distinguish trusted internal application code from arbitrary SQL issued by the same DB role**. Where the shared app role is insufficient for intra-app service integrity, this section defines the safest realistic MVP mechanism and states the limitation explicitly.

#### 10.1.0 Table-by-table policy matrix

| Table | RLS/FORCE | SELECT | INSERT | UPDATE | DELETE | Org context | User context | Role | Visibility |
|---|---|---|---|---|---|---|---|---|---|
| `ai_usage_events` | ENABLE+FORCE | Own rows; owner/admin can read org rows per §11.3 | `org=current_org AND user=current_user AND active member` | Request-owner only: `org=current_org AND user=current_user` for allowed transitions; no client endpoint. Cross-user stale reconciliation via narrow definer §10.1.2 | No normal path | Required | Required | member+ (owner-restricted updates) | User-visible per §11.3 |
| `ai_provider_attempts` | ENABLE+FORCE | Via parent usage event in same org and visibility rules | Via parent usage event owned by current user in same org; attempt.event must belong to same org | Request-owner lifecycle update only: `started` → terminal (`status`,`failure_category`,`completed_at`,`duration_ms`,`provider_request_id`,token/pricing/cost columns), parent event same org/user; no other updates | Denied | Required | Required | service/request-owner | Not directly user-visible |
| `organization_ai_quotas` | ENABLE+FORCE | Active members in org | Owner/admin only, same org; used for org-creation init | Owner/admin only, same org; audited | No normal path | Required | Required | owner/admin write, member read | Admin/owner config; member read remaining quota |
| `organization_usage_counters` | ENABLE+FORCE | Owner/admin org aggregate reads; no direct client API | Via narrow reservation definer only (§10.1.3) or no direct member DML | Via narrow reservation definer only (§10.1.3) | No normal path | Required | Required for reservation | service-only writes | Aggregate visible per role |
| `user_usage_counters` | ENABLE+FORCE | Own user; owner/admin org aggregate | Via narrow reservation definer only (§10.1.3) | Via narrow reservation definer only (§10.1.3) | No normal path | Required | Required | service-only writes | Own/admin aggregate |
| `ai_quota_audit_events` | ENABLE+FORCE | Owner/admin in org | Owner/admin quota action only; append-only | Denied | Denied | Required | Required | owner/admin | Owner/admin read |
| `ai_usage_recovery_audit` | ENABLE+FORCE | `proteus_operator` (support, cross-org audit read); org-scoped owner/admin read if later exposed | Recovery definer owner only (§28.4) | Denied (append-only) | Denied | n/a (operator identity) | n/a | operator/recovery-definer | Audit only; no MVP client API |
| `ai_idempotency_records` | ENABLE+FORCE | Own rows in org (service) | `org=current_org AND user=current_user` | `org=current_org AND user=current_user`, only reservation replacement rules | Tenant-scoped cleanup only (§10.1.1) | Required | Required | request-owner/service | Not user-visible |

#### 10.1.1 Idempotency cleanup under FORCE RLS (Rev7 B2/B3/B4)

**Canonical predicate:** cleanup uses the exact same T1–T6 allowlist as §3.9.1. No other tuples are cleanup-eligible. TTL expiration alone never authorizes deletion.

**Execution model (selected): Option B - narrow SECURITY DEFINER cleanup, org-scoped.**
- **Why:** Per-user cleanup (Option A) is RLS-simple but operationally incomplete unless every user is periodically scheduled; expired idempotency rows for inactive users would accumulate. A narrow org-scoped definer is safer practical if strictly bounded, validated, audited, and least-privilege.
- **Function:** `cleanup_ai_idempotency_records(p_org_id uuid, p_batch integer) RETURNS integer`
- **Caller:** `proteus_maint` only (§10.3); REVOKE PUBLIC; `proteus_app` has no EXECUTE. Invocation is per-org, never cross-org.
- **Validation:** `p_org_id IS NOT NULL`; batch 1..100; function verifies `session_user = 'proteus_maint'`, sets the transaction-local org context to `p_org_id` itself, and audits the caller. No browser/user session is required or trusted.
- **RLS/FORCE RLS:** `ai_idempotency_records` and `ai_usage_events` have ENABLE+FORCE RLS. The function does not assume SECURITY DEFINER bypasses RLS. The function owner is `proteus_cp5_idempotency_fn_owner` (NOLOGIN, NOBYPASSRLS, not a table owner, not a member of the app login role). The following explicit policies are required:

  | Table | Policy | Operation | Role | Predicate |
  |---|---|---|---|---|
  | `ai_idempotency_records` | `cp5_idemp_cleanup_select` | SELECT | `proteus_cp5_idempotency_fn_owner` | `organization_id = current_organization_id()` |
  | `ai_idempotency_records` | `cp5_idemp_cleanup_delete` | DELETE | `proteus_cp5_idempotency_fn_owner` | **RLS enforces only** `organization_id = current_organization_id()`. The T1–T6 tuple match and strict expiry are enforced by the **function SQL** (§3.9.2 / §10.1.1 cleanup statement), not by the policy — RLS cannot reference function parameters, and duplicating the canonical predicate in a policy would violate the single-source rule (§3.9.1). |
  | `ai_usage_events` | `cp5_idemp_cleanup_event_select` | SELECT | `proteus_cp5_idempotency_fn_owner` | `organization_id = current_organization_id()` |

- **Privileges:** owner granted only `SELECT(organization_id, request_id, outcome, provider_outcome, accounting_state, failure_category, provider_started_at, finalized_at)` on `ai_usage_events`; `SELECT(organization_id, user_id, idempotency_key_hash, request_id, expires_at)` and `DELETE` on `ai_idempotency_records`; `USAGE` on `proteus_app` schema. No table ownership, no BYPASSRLS, no UPDATE/INSERT.
- **`FOR UPDATE` note (B4):** the cleanup CTE locks idempotency rows with `FOR UPDATE OF r SKIP LOCKED`. PostgreSQL requires `UPDATE` privilege on the locked relation (or table ownership, which is forbidden). The owner therefore receives `UPDATE(expires_at)` on `ai_idempotency_records` solely for row locking; a restrictive RLS policy `cp5_idemp_cleanup_update_lock` allows UPDATE only when `organization_id=current_organization_id()` (org scope is the RLS guarantee; T1–T6 eligibility and expiry are function-SQL guarantees, §10.1.5). The function body must not set any column value other than through the DELETE path; no UPDATE statement is issued.
- **Behavior:** bounded batch, `FOR UPDATE OF r SKIP LOCKED`, same-org only, canonical T1–T6 predicate only. Missing/unknown/incomplete/pending/non-allowlisted preserved. Returns deleted count.

**Cleanup SQL (inside definer, PostgreSQL 16; identical to §3.9.1 T1–T6):**

```sql
WITH candidates AS (
  SELECT r.organization_id, r.user_id, r.idempotency_key_hash, r.request_id
  FROM ai_idempotency_records r
  WHERE r.organization_id = p_org_id
    AND r.expires_at < clock_timestamp()
  ORDER BY r.expires_at
  LIMIT p_batch
  FOR UPDATE OF r SKIP LOCKED
),
safe AS (
  SELECT c.organization_id, c.user_id, c.idempotency_key_hash
  FROM candidates c
  JOIN ai_usage_events e
    ON e.request_id = c.request_id
   AND e.organization_id = c.organization_id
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
)
DELETE FROM ai_idempotency_records r
USING safe s
WHERE r.organization_id = s.organization_id
  AND r.user_id = s.user_id
  AND r.idempotency_key_hash = s.idempotency_key_hash;
```

**Safety:** no LEFT JOIN delete; missing/unknown/incomplete/pending/non-allowlisted preserved; full unique key; bounded; SKIP LOCKED. Deletion is idempotent. Function cannot accept cross-org scope; p_org_id validated. If RLS/policy cannot be made safe in target deployment, automated cleanup is deferred (Option A manual/per-user job only). The predicate is the T1–T6 canonical text from §3.9.1 — any divergence is a blocking defect.

#### 10.1.2 Usage-event and attempt integrity (Rev5 C)

- **Request-owner finalization:** `ai_usage_events` UPDATE RLS requires `organization_id=current_organization_id() AND user_id=current_user_id()`. Application updates only allowed transitions (§5.3.2/§5.3.3). No client UPDATE endpoint.
- **Cross-user stale reconciliation:** shared app role cannot safely perform cross-user UPDATEs under RLS alone. CP5 uses narrow SECURITY DEFINER `reconcile_stale_ai_usage_events(...)` with complete contract below.
- **Provider attempts:** INSERT allowed only when parent `ai_usage_events` row exists in same `current_organization_id()` and `user_id=current_user_id()` for the active request; RLS WITH CHECK subselect on `ai_usage_events`. UPDATE allowed only for the request-owner lifecycle transition `started` → terminal (§3.8, §5.3.3) with the same parent predicate; DELETE denied. (Final closure: the earlier blanket "UPDATE denied (append-only)" contradicted the `started` lifecycle and is corrected.)
- **Limitation:** without the narrow definer, cross-user stale reconciliation is not safely automatable with current shared app role; startup global reconciliation is deferred.

**Function contract: `reconcile_stale_ai_usage_events`**

| Property | Requirement |
|---|---|
| Signature | `reconcile_stale_ai_usage_events(p_org_id uuid, p_admission_grace_seconds integer, p_logical_deadline_seconds integer, p_grace_seconds integer, p_batch integer) RETURNS integer` |
| Owner | `proteus_cp5_reconcile_fn_owner` (NOLOGIN, NOBYPASSRLS, not table owner, no app-login membership). Separate from cleanup/quota owners to avoid combining DELETE-on-idempotency with UPDATE-on-usage-events in one role. |
| SECURITY DEFINER | Yes, narrow scope only. |
| search_path | Fixed `pg_catalog, public` |
| Schema refs | Fully schema-qualified |
| Dynamic SQL | None |
| PUBLIC | `REVOKE ALL ON FUNCTION ... FROM PUBLIC` |
| EXECUTE grant | `proteus_maint` only (§10.3). Never `proteus_app`, never PUBLIC. |
| Required table privileges | `SELECT, UPDATE(outcome, provider_outcome, accounting_state, failure_category, completed_at, finalized_at, updated_at)` on `ai_usage_events`. No membership-table access needed: caller identity is validated via `session_user='proteus_maint'` (§10.3). |
| RLS policies (FORCE RLS applies) | `cp5_reconcile_select`: SELECT for owner `USING (organization_id = current_organization_id())`. `cp5_reconcile_update`: UPDATE for owner `USING (organization_id = current_organization_id() AND outcome='pending' AND accounting_state='admitted')` `WITH CHECK (organization_id = current_organization_id() AND outcome IN ('abandoned_pre_provider','provider_outcome_unknown') AND accounting_state='finalized')`. **Staleness thresholds are function-SQL predicates, not RLS** — policies cannot reference function parameters (§10.1.5). No INSERT/DELETE. |
| Input validation | bounds checks: grace/deadline >=0, batch 1..100; `p_org_id` required; validates context; `p_logical_deadline_seconds` must be >= configured logical deadline floor (reject 0 in prod config; caller supplies configured value). |
| Context | Requires/sets validated `app.current_organization_id=p_org_id`; does not accept arbitrary cross-tenant scope in one call. |
| Behavior | Updates only stale state 1->10 and stale state 2->6 per §5.3.4 predicates; never overwrites finalized success/failure; never refunds quota; never invents cost/tokens; never deletes rows; bounded batch with SKIP LOCKED. |
| Failure behavior | On any error, transaction rolls back; no partial batch state committed. Returns count of rows updated on success. |
| Auditing | Caller logs org, batch, counts, duration; function name and owner are stable for audit review. |

**Maintenance identity (Final closure, decided):** a dedicated `proteus_maint` LOGIN role (NOBYPASSRLS, no table DML) is the only maintenance caller. The former "Option 2" app-role fallback is rejected: `proteus_app` cannot EXECUTE maintenance functions. Maintenance runs per-org with bounded batches; cross-org sweeps iterate orgs explicitly, one validated call per org. If `proteus_maint` is not provisioned, automated maintenance is deferred (manual operator tooling under `proteus_owner`), never silently downgraded to the app role.

#### 10.1.3 Counter integrity and quota reservation contract (Rev5 C/D)

- **Problem:** shared app role + table DML grants can allow arbitrary member counter manipulation unless restricted.
- **Safest realistic MVP design:** direct counter INSERT/UPDATE/DELETE denied to ordinary members by RLS/policy; legitimate writes only through narrow SECURITY DEFINER `reserve_ai_request_quota(...)`.

**Function contract: `reserve_ai_request_quota`**

| Property | Requirement |
|---|---|
| Signature | `reserve_ai_request_quota(p_org_id uuid, p_user_id uuid, p_operation text, p_request_id uuid) RETURNS TABLE(status text, scope text, remaining integer, reset_at timestamptz, detail text)` (exact shape may be refined, but must include stable status/remaining/reset) |
| Owner | `proteus_cp5_quota_fn_owner` (NOLOGIN, NOBYPASSRLS, not table owner, no app-login membership). Separate from reconciliation/cleanup owners. |
| SECURITY DEFINER | Yes, narrow scope. |
| search_path | Fixed `pg_catalog, public` |
| Schema refs | Fully schema-qualified |
| Dynamic SQL | None |
| PUBLIC | `REVOKE ALL ... FROM PUBLIC` |
| EXECUTE grant | `proteus_app` only. |
| Required table privileges | `SELECT, UPDATE(quota_reserved_at, updated_at)` on `ai_usage_events`; `SELECT` on `organization_ai_quotas`; `SELECT, INSERT, UPDATE(requests, updated_at)` on `organization_usage_counters` and `user_usage_counters`; `SELECT` on `organization_memberships` for context validation. No DELETE; no token/cost column UPDATE in MVP. |
| RLS policies (FORCE RLS applies) | Owner policies allow only: SELECT/UPDATE on pending same-org/user/request event for `quota_reserved_at` guard; SELECT on org quota row in same org; SELECT/INSERT/UPDATE on counter rows in same org/user/period. No broad table access. |
| Input validation | `p_org_id = current_organization_id()`; `p_user_id = current_user_id()`; active membership required; p_operation in allowed set; p_request_id UUID; no caller-supplied effective limits. |
| Quota source | Reads `organization_ai_quotas` (and approved defaults) from DB; derives effective limits internally. |
| Behavior | Atomic multi-counter reservation (org day, org month, user day) in fixed lock order; conditional upserts only; no partial increments; no arbitrary writes/deletes; no cross-org access. |
| Failure behavior | Any validation/quota failure returns stable status and rolls back the admission tx when used as specified; unexpected error raises and rolls back with no partial increment. |
| Auditing | Quota exhaustion/missing-config returns are observable through the calling request path; privileged function identity is stable. |

**Token/cost finalization:** direct DML prohibited. Use narrow `finalize_ai_usage_accounting(...)` or equivalent reviewed mechanism; idempotent by request_id; uses actual provider usage metadata only; no invented values; no double-count.

**RLS on counters:** SELECT allowed per visibility matrix; direct INSERT/UPDATE/DELETE by ordinary members denied. This is DB-enforced, not convention.

#### 10.1.4 Quota, audit, idempotency policies

- `organization_ai_quotas`: SELECT active members; INSERT/UPDATE owner/admin only with org context and role check; no normal DELETE. INSERT supports init after owner membership (§7.1.1).
- `ai_quota_audit_events`: SELECT owner/admin; INSERT owner/admin quota actions only; UPDATE/DELETE denied (append-only).
- `ai_idempotency_records`: INSERT/UPDATE restricted to `org=current_organization_id() AND user_id=current_user_id()`; DELETE denied to `proteus_app` (explicit REVOKE); cleanup runs only through the definer under `proteus_maint` and only deletes safe rows per §10.1.1. No cross-tenant cleanup.

#### 10.1.5 Enforcement layers: RLS policy vs function SQL (Final clarification, Issue 5)

RLS policies are row predicates over table columns, `current_setting`-derived context helpers, and subqueries. They **cannot** reference a SECURITY DEFINER function's local parameters (`p_org_id`, `p_batch`, grace/threshold arguments). Every guarantee below is assigned to the layer that actually enforces it; a function-SQL guarantee is not an RLS guarantee.

| Object / operation | RLS policy enforces (exact logic) | Function SQL enforces | Caller may execute | Owner privileges |
|---|---|---|---|---|
| `ai_usage_events` UPDATE (app) | `USING (organization_id=current_organization_id() AND user_id=current_user_id() AND accounting_state='admitted')`, `WITH CHECK (organization_id=current_organization_id() AND user_id=current_user_id())` — terminal rows match no USING row ⇒ runtime immutability (§28.1) | Allowed transition tuples (§5.3.3); marker ordering | Own non-terminal rows only | n/a (app role, table DML grant + RLS) |
| `ai_provider_attempts` INSERT/UPDATE (app) | INSERT `WITH CHECK (EXISTS (SELECT 1 FROM ai_usage_events e WHERE e.id=usage_event_id AND e.organization_id=current_organization_id() AND e.user_id=current_user_id()))`; UPDATE same parent predicate + `USING (status='started')` `WITH CHECK (status IN ('succeeded','failed','unavailable'))` | Lifecycle columns only; no fabricated usage | Own attempts, started→terminal only | n/a |
| `ai_idempotency_records` INSERT/UPDATE (app) | `org=current_organization_id() AND user_id=current_user_id()` | Reservation algorithm Steps 1–7; strict expiry; T1–T6 at write time | Own key rows via reservation only | n/a; DELETE revoked |
| Quota counters (org/user) | No app DML policy path (REVOKE). Owner policies: `USING/WITH CHECK (organization_id=current_organization_id())` (+ `user_id=current_user_id()` for user counters) | Fixed lock order; conditional upserts; event binding; `quota_reserved_at` guard; DB-derived limits | `reserve_ai_request_quota` only | SELECT/INSERT/UPDATE(requests,updated_at) for quota fn owner |
| Reconciliation | Org scope + pending/admitted USING + terminal-target WITH CHECK (exact expressions in §10.1.2 contract) | Staleness thresholds (`p_*` params), batch bound, SKIP LOCKED, identity check | `proteus_maint` via definer only | SELECT + listed UPDATE columns |
| Idempotency cleanup | Org scope only (SELECT/DELETE/lock-UPDATE policies, §10.1.1) | Strict expiry + canonical T1–T6 join predicate; batch bound; identity check | `proteus_maint` via definer only | SELECT cols + UPDATE(expires_at) lock-only + DELETE |
| Operator recovery (§28.4) | Recovery-owner SELECT policy: `USING` terminal states 4/6 **or** `id::text = current_setting('app.cp5_recovery_event_id', true)` for the single target event (transaction-local visibility aid; FCR-001). UPDATE policy: `USING` terminal states 4/6, `WITH CHECK` approved target tuples (exact expressions in §28.4). | Definer overwrites the user-settable GUC with its validated target; evidence/transition/identity/audit checks remain function-SQL; GUC is not authorization | `proteus_operator` via definer only | Narrow SELECT/UPDATE cols on `ai_usage_events`, SELECT on `ai_provider_attempts`, INSERT on `ai_usage_recovery_audit` |
| Rate-limit counters | No RLS (global table); access controlled by REVOKE + definer-only grants | Structural window guard; scope/limit validation; multi-tier tx rollback | `consume_rate_limit` (app), `cleanup_rate_limit_counters` (maint) | Explicit table grants to ratelimit fn owner |

### 10.2 Reference/global tables

- `ai_plan_templates`, `ai_model_prices`: reference data; readable by app role; writes only via migrations/admin tooling. No tenant data, no RLS required.
- `rate_limit_counters`: global infrastructure, hashed keys, no tenant linkage, no RLS; **no app-role DML** — narrow definers only (§8.6, §10.3); bounded cleanup. Not customer data, not exposed. Hashed keys are pseudonymous, not anonymized: possession of the HMAC secret permits re-identification.

### 10.3 Privileges, trusted schema, and SECURITY DEFINER inventory (Final closure)

**Trusted schema / search_path (single policy, repository-verified):**
- Trusted schema: the existing controlled `public`. `deploy/dev/init/01_roles.sh` already revokes CREATE on `public` from PUBLIC and grants it only to `proteus_owner`; `proteus_app` and all CP5 function-owner/maintenance roles have no CREATE. No new schema is introduced.
- Every SECURITY DEFINER function: `SET search_path = pg_catalog, public`. This is safe **only because** CREATE in `public` is owner-exclusive; migration `0006` must re-verify this restriction. All body references are schema-qualified regardless.
- No dynamic SQL. Function/trigger bodies reviewed for object shadowing. Every referenced object is covered by the owner privilege matrix below.

**Role inventory (Final closure):**

| Role | Kind | Purpose |
|---|---|---|
| `proteus_owner` | LOGIN (existing) | owns DB/schema/tables/functions' schemas; migrations; operator-reviewed terminal-row reclassification tooling only |
| `proteus_app` | LOGIN (existing) | runtime; tenant-scoped operations; EXECUTE on tenant functions and `consume_rate_limit` only |
| `proteus_maint` | LOGIN (new) | maintenance identity; NOBYPASSRLS; no table DML grants; EXECUTE on `reconcile_stale_ai_usage_events`, `cleanup_ai_idempotency_records`, `cleanup_rate_limit_counters` only; never used by request handlers |
| `proteus_cp5_quota_fn_owner` | NOLOGIN, NOBYPASSRLS | owns `reserve_ai_request_quota` (and phase-2 accounting fn); counter writes + quota marker only |
| `proteus_cp5_idempotency_fn_owner` | NOLOGIN, NOBYPASSRLS | owns `cleanup_ai_idempotency_records`; T1–T6 idempotency deletes only |
| `proteus_cp5_reconcile_fn_owner` | NOLOGIN, NOBYPASSRLS | owns `reconcile_stale_ai_usage_events`; stale state 1/2 updates only |
| `proteus_cp5_ratelimit_fn_owner` | NOLOGIN, NOBYPASSRLS | owns `consume_rate_limit`, `cleanup_rate_limit_counters`; global counter table only (§8.6) |
| `proteus_cp5_recovery_fn_owner` | NOLOGIN, NOBYPASSRLS | owns `recover_ai_usage_event`; narrow terminal-state UPDATE policy + recovery-audit INSERT only (§28.4) |
| `proteus_operator` | LOGIN (new) | NOBYPASSRLS; no table DML; EXECUTE on `recover_ai_usage_event` only; SELECT on `ai_usage_recovery_audit`; never used by request handlers or maintenance |

All function owners: not table owners, no membership in any LOGIN role, no CREATE, no superuser/replication/bypass attributes. Separate owners per privilege domain prevent combining unrelated write surfaces; a single-role fallback is not pre-approved.

**Two function categories (Final closure):**
- **Tenant-scoped** (`reserve_ai_request_quota`, `consume_rate_limit`): callable by `proteus_app`; validate transaction-local user/org context (`p_org_id=current_organization_id()`, `p_user_id=current_user_id()` where applicable), active membership, and role authorization; operate only within the authorized tenant (or, for rate limits, only on hashed keys with validated scope/limit arguments).
- **Maintenance** (`reconcile_stale_ai_usage_events`, `cleanup_ai_idempotency_records`, `cleanup_rate_limit_counters`): EXECUTE granted **only to `proteus_maint`** — never to `proteus_app` (the former "Option 2" app-role fallback is rejected). No browser/user session required. The function validates its execution identity (`session_user` must be `proteus_maint`), accepts only a single `p_org_id` (where tenant-scoped) plus bounded batch/grace parameters, sets the transaction-local org context itself, and audits the invocation. No arbitrary SQL, no unrestricted tenant scope, no data-access arguments. Maintenance never bypasses RLS: owner-role policies under FORCE RLS authorize exactly the predefined operation.
- **Operator recovery** (`recover_ai_usage_event`): a third, separate category — EXECUTE only to `proteus_operator`, never to `proteus_app` or `proteus_maint`; single-event scope, evidence-gated approved transitions, mandatory audit (§28.4). It is not a maintenance function and is unavailable to the maintenance identity.

**Function-by-function privilege/RLS matrix:**

| Function | Calling role | Owner | FORCE RLS | Tables/columns | RLS policies required | EXECUTE | Failure behavior |
|---|---|---|---:|---|---|---|---|
| `reserve_ai_request_quota(p_org_id,p_user_id,p_operation,p_request_id)` | `proteus_app` | `proteus_cp5_quota_fn_owner` | Yes | `ai_usage_events` SELECT + UPDATE(`quota_reserved_at`,`updated_at`); `organization_ai_quotas` SELECT; `organization_usage_counters`,`user_usage_counters` SELECT/INSERT/UPDATE(`requests`,`updated_at`); `organization_memberships` SELECT | owner policies scoped to `current_organization_id()` and matching pending request/user; no cross-org, no finalized rows | REVOKE PUBLIC; GRANT to `proteus_app` | rollback, no partial increment, stable status |
| `reconcile_stale_ai_usage_events(p_org_id,p_admission_grace_seconds,p_logical_deadline_seconds,p_grace_seconds,p_batch)` | `proteus_maint` only | `proteus_cp5_reconcile_fn_owner` | Yes | `ai_usage_events` SELECT + UPDATE(`outcome`,`provider_outcome`,`accounting_state`,`failure_category`,`completed_at`,`finalized_at`,`updated_at`) | owner policies scoped to same org and only stale state 1/2 predicates | REVOKE PUBLIC; GRANT to `proteus_maint` | rollback; no finalized-row overwrite |
| `cleanup_ai_idempotency_records(p_org_id,p_batch)` | `proteus_maint` only | `proteus_cp5_idempotency_fn_owner` | Yes | `ai_idempotency_records` SELECT(`organization_id`,`user_id`,`idempotency_key_hash`,`request_id`,`expires_at`) + UPDATE(`expires_at`) lock-only + DELETE; `ai_usage_events` SELECT(predicate cols) | owner policies scoped to same org; DELETE/UPDATE-lock only when T1–T6 predicate holds | REVOKE PUBLIC; GRANT to `proteus_maint` | rollback; returns 0 on no-op |
| `consume_rate_limit(p_scope,p_key_hash,p_window_seconds,p_limit)` | `proteus_app` | `proteus_cp5_ratelimit_fn_owner` | n/a (no RLS on global table) | `rate_limit_counters` SELECT/INSERT/UPDATE via explicit grants | n/a; input validation + structural window guard (§8.2/§8.6) | REVOKE PUBLIC; GRANT to `proteus_app` | invalid window → `valid_window=false`, no write; error → fail closed |
| `cleanup_rate_limit_counters(p_batch)` | `proteus_maint` only | `proteus_cp5_ratelimit_fn_owner` | n/a | `rate_limit_counters` SELECT/UPDATE/DELETE | n/a; bounded batch 1..100 | REVOKE PUBLIC; GRANT to `proteus_maint` | rollback; bounded |
| `recover_ai_usage_event(p_event_id,p_target_outcome,p_reason,p_evidence_ref)` | `proteus_operator` only | `proteus_cp5_recovery_fn_owner` | Yes | `ai_usage_events` UPDATE(state cols) under §28.4 policy; `ai_provider_attempts` SELECT(evidence cols); `ai_usage_recovery_audit` INSERT | §28.4 USING/WITH CHECK (states 4/6 → finalized succeeded/failed only); evidence/audit/identity are function-SQL guarantees | REVOKE PUBLIC; GRANT to `proteus_operator` | rollback; rejected transitions write nothing |
| `finalize_ai_usage_accounting(...)` (phase 2, not MVP) | `proteus_app` | `proteus_cp5_quota_fn_owner` or dedicated owner decided at approval | Yes | `ai_usage_events`, `ai_provider_attempts`, counter token/cost cols as explicitly listed at implementation | same request/org/user, idempotent marker required | REVOKE PUBLIC; GRANT to `proteus_app` | rollback; no partial counter mutation; `accounting_incomplete` remains |

**Common definer requirements (all functions):** dedicated non-login owner; NOBYPASSRLS; no table ownership; no app-login membership; `SET search_path = pg_catalog, public`; schema-qualified refs; no dynamic SQL; input validation; category-appropriate identity/context validation; bounded work; stable error/return contract; on error rollback/no partial commit. **No assumption that SECURITY DEFINER bypasses RLS.** Policies must be created for the owner role; if a safe RLS-compatible policy cannot be established, automated execution of that function is deferred.

**Ordinary member prevention:** direct DML denied by RLS/policies and explicit REVOKEs of CP1 default-privilege grants where required (§13); maintenance functions not callable by `proteus_app` or PUBLIC; app role has no BYPASSRLS/no table ownership/no CREATE.

---

## 11. API changes

### 11.1 Changed behavior

| Endpoint | Change |
|---|---|
| `POST /api/ai/explain-domain` | **Now requires session + `X-Organization-Id` + CSRF/Origin**, active membership; same request/response schema; same AI behavior |
| `POST /api/ai/assistant` | Same; same response schema |
| Existing AI error statuses | Preserve provider mappings; add 401/403/429 quota/rate responses with headers |
| Existing AI frontend | Must send org/CSRF; public AI prompts sign-in |

### 11.2 New endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/ai/quota` | session + `X-Organization-Id` | Current org quota, used/remaining, reset times |
| GET | `/api/ai/usage` | session + `X-Organization-Id` | Current user's usage + org aggregate summary (bounded) |
| GET | `/api/organizations/{id}/ai-usage` | owner/admin | Aggregate by operation/model and recent events (no prompts) |
| GET | `/api/organizations/{id}/ai-quota` | owner/admin | Current quota config |
| PUT | `/api/organizations/{id}/ai-quota` | owner/admin + CSRF | Quota overrides/plan assignment; audit |
| GET | `/api/organizations/{id}/ai-quota/audit` | owner/admin | Append-only quota change audit history (bounded pagination) |

Pagination for usage events uses bounded `limit`/`offset` (max 100). No billing endpoints.

Errors: `401` no session; `403` no active membership/role; `404` unknown org; `429` quota/rate with `Retry-After`; `503` DB/provider unavailable; `409` duplicate idempotency key.

### 11.3 Usage visibility matrix (Finding 4)

| Role | Own usage | Organization aggregate | Organization quota configuration | Quota audit history |
|---|---|---|---|---|
| Member | ✅ | ❌ | ❌ | ❌ |
| Viewer | ✅ | ❌ | ❌ | ❌ |
| Admin | ✅ | ✅ | ✅ | ✅ |
| Owner | ✅ | ✅ | ✅ | ✅ |

- `GET /api/ai/usage`: Member/Viewer → only own events and own usage summary. Admin/Owner → own + org aggregate.
- `GET /api/organizations/{id}/ai-usage`: Admin/Owner only (viewer/member → 403).
- `GET /api/ai/quota`: Any active member (viewer+) can see remaining quota (read-only). Only owner/admin can modify.
- `GET /api/organizations/{id}/ai-quota`: Admin/Owner only.
- `GET /api/organizations/{id}/ai-quota/audit`: Admin/Owner only (append-only audit history).
- Cross-tenant: uniform 404.
- **AI request creation (POST explain-domain/assistant) is permitted for active `owner`, `admin`, and `member` roles; `viewer` is denied with 403** (Final clarification; matches CP3 role enum verified in `db/models.py`). Read visibility follows the matrix above.

---

## 12. Frontend changes (minimum)

- AI panels/assistant use `useAuth` + active organization; send `X-Organization-Id` and CSRF on POST; signed-out users see a sign-in prompt instead of a failing request.
- Display a small quota line: remaining requests today/month and reset time from `GET /api/ai/quota`; optional token/cost usage (marked estimated/provider-reported).
- Handle 429 with `Retry-After` guidance; 401/403 with sign-in/access message; 503 with retry.
- Organization page (owner/admin) shows a compact AI usage card and quota settings; no billing/subscription UI.
- Preserve existing assistant/explanation interactions, prompts, refusal text, and dossier layout.
- No authorization decisions stored in browser storage.

---

---

## 13. Migration plan

`0006_ai_usage_quotas_rate_limits` (down_revision `0005_persistent_intelligence`), **design only — not created**:

1. Create tables: `ai_usage_events` (including `provider_started_at`), `ai_provider_attempts`, `organization_ai_quotas`, `organization_usage_counters`, `user_usage_counters`, `ai_quota_audit_events`, `ai_idempotency_records`, `ai_plan_templates`, `ai_model_prices`, `rate_limit_counters` (`window_seconds` fixed-window schema). Add constraints/indexes/PKs per §3.
2. Roles are created by the **privileged bootstrap** (§13.1), not by Alembic: `proteus_maint`, `proteus_operator`, and five NOLOGIN NOBYPASSRLS function-owner roles (§10.3), plus role memberships granting ownership-transfer ability to `proteus_owner`. Migration then creates narrow SECURITY DEFINER functions only after security review: `reserve_ai_request_quota`, `reconcile_stale_ai_usage_events`, `cleanup_ai_idempotency_records`, `consume_rate_limit`, `cleanup_rate_limit_counters`, `recover_ai_usage_event` per §10/§28.4 contracts (`finalize_ai_usage_accounting` is phase 2, not created), and transfers each to its domain owner. Fixed `search_path=pg_catalog, public`, schema-qualified refs, no dynamic SQL, REVOKE PUBLIC, category-scoped EXECUTE (§10.3), bounded/audited.
3. **Explicit REVOKEs of CP1 default privileges** (default privileges grant `proteus_app` full DML on every new table): REVOKE all DML on `rate_limit_counters`, `organization_usage_counters`, `user_usage_counters` from `proteus_app` (SELECT re-granted only per visibility matrix); REVOKE DELETE on `ai_idempotency_records` from `proteus_app`; REVOKE UPDATE/DELETE on `ai_quota_audit_events` from `proteus_app`. Attempt/event UPDATE remains governed by RLS policies (§10.1.0, §28.1).
4. Seed `ai_plan_templates` with free defaults (optional disabled plan rows). Seed no invented model prices; only verified/effective-dated prices if available.
5. Backfill `organization_ai_quotas` for all existing organizations (personal and shared) with free defaults; the `organization_id` PK guarantees exactly one row per org; backfill is idempotent (`ON CONFLICT DO NOTHING`).
6. Enable+FORCE RLS on CP5 tenant tables; create policies per §10.1 matrix (including definer-owner policies and the terminal-immutability UPDATE restriction, §28.1); grants per step 3. No CP1–CP4 policy/function changes.
7. Downgrade drops only CP5 tables/functions/policies and revokes CP5 role grants; CP5 roles may be dropped if unused; no existing CP1–CP4 data rewritten.
8. Runtime integration requirement (design): modify CP3 org/personal-workspace creation transactions to insert quota row before org-context clear/commit (§7.1.1). No CP3 code changed in this revision.

### 13.1 Role provisioning and migration privileges (Final clarification, Issue 4)

**Verified repository facts:** `deploy/dev/init/01_roles.sh` creates `proteus_owner` and `proteus_app` as the container `POSTGRES_USER` (superuser). `proteus_owner` is created with `LOGIN PASSWORD` only — **no CREATEROLE**. Database and schema ownership do **not** imply CREATEROLE, and PostgreSQL requires the executing role to be a member of the target role to transfer object ownership (`ALTER ... OWNER TO`). Therefore the ordinary Alembic migration identity (`proteus_owner` via `PROTEUS_MIGRATION_DATABASE_URL`) **cannot** create roles or transfer function ownership by itself.

**Two-phase strategy (privileged bootstrap separated from ordinary migration):**

| Operation | Identity | Notes |
|---|---|---|
| Create `proteus_maint`, `proteus_operator` (LOGIN, NOBYPASSRLS) and the five NOLOGIN NOBYPASSRLS function-owner roles | Bootstrap admin: container `POSTGRES_USER`/superuser, or a designated role with CREATEROLE | One-time, idempotent `DO` blocks; passwords for LOGIN roles from env/secret store, never in repo |
| `GRANT proteus_cp5_*_fn_owner TO proteus_owner` (role membership) | Bootstrap admin | Required so `proteus_owner` can transfer function ownership; membership carries no login ability and no table privileges by itself |
| `GRANT USAGE ON SCHEMA public` to all new roles | `proteus_owner` (schema owner) or bootstrap admin | No CREATE granted to any new role |
| Create tables/indexes/constraints; create functions; seeds; backfill | `proteus_owner` (Alembic 0006) | Objects initially owned by `proteus_owner` |
| `ALTER FUNCTION ... OWNER TO proteus_cp5_*_fn_owner` | `proteus_owner` (via granted membership) | One function per its domain owner (§10.3) |
| Table/column GRANTs to function owners; CREATE POLICY; REVOKEs from `proteus_app`; EXECUTE grants | `proteus_owner` (table owner; function owner or member for EXECUTE) | Exact grants per §10.1/§10.3/§8.6 |
| Runtime DML / tenant functions | `proteus_app` | No new privileges beyond default grants minus explicit REVOKEs |
| Maintenance / recovery execution | `proteus_maint` / `proteus_operator` | EXECUTE-only identities |

**Upgrade path from migration `0005`:** run the bootstrap provisioning once (idempotent; safe to re-run), then `alembic upgrade head`. Existing installations need no data rewrite; CP1–CP4 roles/policies are untouched. Bootstrap SQL is a deployment artifact (extension of `deploy/dev/init/`), **not** part of the Alembic migration, because Alembic runs without CREATEROLE.

**Least privilege:** `proteus_app` receives no CREATEROLE, no BYPASSRLS, no role memberships, and no grants beyond its existing default privileges minus the §13 REVOKEs. Function-owner roles are NOLOGIN and hold only the table/column privileges listed in §10.3.

Rollback: disable AI quota/rate enforcement via configuration if needed, then downgrade migration. **Downgrade data loss (explicit):** dropping CP5 tables permanently deletes usage events, provider attempts, quota configuration/overrides, usage counters, quota audit history, recovery audit, idempotency records, plan templates, model prices, and rate-limit counters. This is irreversible without a prior backup; CP1–CP4 data is untouched.

---

---

## 14. Testing strategy

Real PostgreSQL 16; no SQLite for quota/RLS/concurrency.

**Usage**
- Pending→succeeded/failed; no prompt/output persisted; provider usage present/absent; token source `provider` vs `unavailable`; fallback aggregation; cost only with price + tokens; pricing version; duplicate request/idempotency; finalization failure leaves accounting_incomplete and charge; startup reconciliation; provider_started_at marker committed before provider I/O; admission-vs-execution stale classification.

**Quotas**
- Org day/month and user day limits; switching users does not bypass org; concurrent N requests cannot exceed limits; lock order/no deadlock; UTC boundaries; lazy reset; `Retry-After`; quota_denied event; admin override/audit; plan defaults; zero/negative validation.

**Rate limits**
- Fixed-window boundaries; scopes; shared across processes/instances; DB failure fail-closed; cleanup bounded; login/reset/AI/URL/scan/export; no raw identifiers; headers.

**RLS / B1 definer tests (specify, not executed)**
- Actual PostgreSQL 16, `FORCE ROW LEVEL SECURITY` enabled, actual non-owner app role, definer owner without BYPASSRLS.
- Authorized/unauthorized invocation of each SECURITY DEFINER function; cross-user reconciliation within authorized org; cross-org rejection.
- Direct counter DML rejection; direct cross-user usage-event update rejection; unauthorized role assumption rejection.
- Idempotency cleanup definer cannot delete non-T1–T6 rows, cannot cross orgs, bounded batch.

**Rev5-specific (planned, not executed)**
- Idempotency reuse only for allowlisted terminal finalized states; unknown/incomplete/pending/missing/expired-non-allowlisted all preserve+409; cleanup shares allowlist.
- provider_started_at mandatory before provider I/O; stale admission (NULL marker) classified abandoned_pre_provider only by admission grace; stale provider execution (marker set) classified unknown by timeout+grace; no admission-age inference of provider execution.
- Reconciliation/finalization races: normal finalization vs stale reconciliation, late provider response after unknown, two reconciliation workers SKIP LOCKED.
- SECURITY DEFINER contracts: owner not app login, fixed search_path, REVOKE PUBLIC, least-privilege EXECUTE, bounded/input-validated, `proteus_maint` maintenance identity (§10.3).
- reserve_ai_request_quota derives limits from DB; no caller-supplied effective limits; atomic multi-counter; no partial increments; stable status contract.
- Rate-limit single-statement one-timestamp bucket/upsert; boundary/no app-DB split; 900s/60s/3600s preserved.

**Concurrency scenarios (implementation gates, not executed)**
1. Two requests same new idempotency key. 2. Two requests reusing same expired terminal allowlisted key. 3. Expired key with provider outcome unknown/accounting_incomplete/stale-unclassified/missing event - preserve, no reuse. 4. Cleanup racing with reservation. 5. Cleanup racing with stale reconciliation. 6. Admission delayed before provider start. 7. Crash after admission before provider-start marker. 8. Crash after provider-start marker before/during provider call. 9. Provider response vs stale reconciliation / normal finalization vs stale reconciliation. 10. Two reconciliation workers same event. 11. Two requests competing for final org daily/monthly/user daily quota unit. 12. Two requests competing for final rate-limit unit. 13. Rate-limit upsert vs bucket cleanup / boundary timestamp capture. 14. Member attempting direct counter manipulation. 15. Unauthorized invocation of each SECURITY DEFINER function. 16. Maintenance invocation without valid tenant context / non-`proteus_maint` caller rejection.
17. Rate-limit invalid window (0, negative) rejected before arithmetic; valid 60/900/3600 windows.
18. I2: quota reservation rejects missing/wrong org/wrong user/wrong operation/already finalized/duplicate reservation; no partial increments.
19. **Rev8 idempotency reservation matrix:** execute all 20 cases in §3.9.1 (new key; concurrent first insert; active; expired T1–T6; expired N1–N5/missing/mismatched org; concurrent reuse; expiry equality; tx failure; cleanup race; event-state transition race). No case may admit/call provider/increment quota when `reserved!=true`.

**API/frontend**
- Unauthenticated → 401; viewer create → 403; member/admin/owner create → 201/200; org header missing/invalid → 400/404.
- Existing response shapes unchanged (golden comparisons).
- Refresh restore and history pagination.
- Org switch clears scan state (component/contract test; live Firefox flow).
- Failed/interrupted scan presentation.
- Frontend typecheck, contract tests, production build.

**Regression**

Full backend suite, existing scanner/Stage 4/5 intelligence tests, URL/AI tests, frontend tests, TypeScript, build. PostgreSQL tests run against the dedicated CP5 database; skipped only when credentials are absent, reported explicitly.

---

---

## 15. Deployment requirements and performance

- PostgreSQL only; no Redis. Pool size must accommodate rate-limit/quota writes (`PROTEUS_DB_POOL_SIZE` review).
- Indexes: usage `(org,created_at)`, counters PKs, rate `(expires_at)`, audit `(org,created_at)`, idempotency `(expires_at)`.
- One short transaction per admission/finalization; no transaction across provider I/O.
- Rate-limit write volume is one row per scope/check; AI admission adds 2–3 counter upserts + one event insert.
- Multi-worker: shared limits/quotas work across instances, but CP4 scan execution remains single-process until its recovery/worker model is revisited; do not claim full multi-worker support.
- Cleanup: bounded rate-limit counter deletion; usage/counter retention configured and documented; no global usage deletion without a reviewed retention/definer design.
- Reconciliation/cleanup: `proteus_maint` identity only (§10.3); per-org bounded batches, idempotent predicates, SKIP LOCKED; maintenance sessions set `statement_timeout` and `idle_in_transaction_session_timeout`. An application-level timeout never proves the DB operation stopped; server-side timeouts are the actual enforcement.
- UTC clocks; DB time authoritative.
- Config (proposed): `PROTEUS_AI_DAILY_ORG_REQUESTS`, monthly, per-user, token/cost defaults, `PROTEUS_AI_HARD_MAX_*`, `PROTEUS_RATE_LIMIT_CLEANUP_BATCH`, `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS`, `PROTEUS_AI_PRICING_DEFAULT_VERSION`, `PROTEUS_RATE_LIMIT_HMAC_SECRET`.
- Fail closed on DB/limiter outage; static content remains available.

---

---

## 16. Security threat model

| Threat | Preconditions | Mitigation |
|---|---|---|
| Quota bypass by switching users | Multiple accounts in one org | Org-wide counters independent of user; user counters additionally |
| Quota bypass with concurrent requests | Parallel calls | Row-lock upserts in one transaction; conditional increments |
| Forged org header | Malicious client | Validate session membership/role; never trust body/header IDs |
| Cross-tenant usage read | Guess UUIDs | `X-Organization-Id` + membership + RLS; uniform 404 |
| Public AI cost abuse | No auth today | Require auth/org; shared rate + quota; body caps |
| Rate-limit bypass across workers | Multi-worker | PostgreSQL shared counters |
| Limiter outage bypass | DB down | Fail closed; no local fallback |
| Key/PII leakage in limiter | Logs/table | HMAC-SHA256 hashed keys with dedicated secret; no raw IP/email; logs counts only |
| Prompt/output leakage in usage | Poor schema | No prompts/output; only metadata/tokens/cost |
| Cost invention | Provider lacks usage | NULL tokens/cost; `unavailable`; no heuristics in MVP |
| Duplicate accounting | Client retries | Optional idempotency key unique; one event per request; 409 duplicate |
| Admin override abuse | Owner/admin compromise | Role check, validation caps, audit before/after, no billing |
| Provider timeout/retry duplicate | Provider fail/fallback | One event per logical request; attempts count |
| Error leakage | Upstream errors | Existing sanitized mappings; never store raw provider body |
| DB write DoS via limiter | Many keys | Bounded keys, fixed windows, cleanup, short indexes; rate limiting itself |
| Clock/timezone confusion | Reset boundaries | DB `now()` UTC; explicit reset headers |
| Idempotency unresolved reuse | Expired key on unknown/incomplete/pending request | Strict safe-reuse allowlist (§3.9.1); TTL alone never authorizes reuse; missing event preserved/quarantined |
| Reconciliation misclassifies active request | Admission delay or in-flight provider call | Mandatory `provider_started_at` marker before provider I/O; admission vs provider-execution stale rules; no admission-age inference (§5.3) |
| SECURITY DEFINER privilege misuse | Broad grants/owner/app login ownership | Complete function contracts: dedicated owner (not app login), fixed search_path, no dynamic SQL, REVOKE PUBLIC, least-privilege EXECUTE, bounded/input-validated (§10.3) |
| Caller-supplied quota limit tampering | Malicious/buggy caller passes limits | `reserve_ai_request_quota` derives limits from DB quota records; no trusted caller limit params (§7.3) |
| Rate-limit boundary timestamp split | Separate app/DB time queries around window boundary | Single-statement CTE captures one DB `clock_timestamp()` for bucket/count/retry (§8.2) |

---

---

## 17. Required design decisions (explicit)

1. **Source of truth for AI usage:** PostgreSQL `ai_usage_events` + `ai_provider_attempts`; server-generated `request_id`; no client-supplied usage.
2. **Logical request accounting and deduplication (Rev6 I7):** one `ai_usage_events` row per admitted server-generated logical request. Duplicate suppression occurs only when a valid `Idempotency-Key` is supplied and reservation returns active conflict/allowlisted reuse per §3.9.1. **No guaranteed deduplication** across client retries without a key. **No guarantee of exactly-once external provider execution** (provider may accept before crash/unknown outcome). Unknown provider outcome after crash between provider acceptance/start and durable result recording is represented as `provider_outcome_unknown` (state 6) — never invented as success/failure/tokens/cost.
3. **Atomic reservation:** quota counters reserved via narrow definer `reserve_ai_request_quota` (§7.3, §10.1.3) with DB-derived limits, fixed lock order, one tx, no partial increments. Direct counter DML denied to members.
4. **Provider succeeds, usage persistence fails:** request quota remains charged; event becomes `accounting_incomplete` / `provider_outcome=succeeded` / `accounting_state=finalization_failed` when best-effort update succeeds; never invent tokens/cost, never mark confirmed success as failure, never refund quota, never create second logical event.
5. **Shared quotas:** org-wide + per-user counters; org/user from validated tenant context, never request body.
6. **Per-user vs org:** org daily/monthly and user daily request quotas hard in MVP; token/cost soft in MVP; operation limits reserved phase 2.
7. **Rate-limit backend:** PostgreSQL fixed-window counters with `window_seconds` buckets (supports 900s/60s/3600s), single-statement one-timestamp bucket/upsert (§8.2), no Redis; fixed-window (not sliding) explicitly accepted/proposed.
8. **Backend unavailable:** fail closed (503) for auth/AI/tenant/URL/scan; no automatic process-local fallback; static unaffected. The only exception is the explicitly authorized, audited emergency local mode for the rate-limit layer (§8.4), which is never automatic.
9. **Reset:** lazy UTC day/month rows; no cron; `Retry-After` computed from DB time.
10. **Admin overrides:** owner/admin quota endpoints with validation, hard caps, CSRF/Origin, append-only audit; no billing.
11. **RLS:** FORCE on all CP5 tenant tables; app role non-owner/no bypass. Narrow CP5 definers only for counter reservation and cross-user stale reconciliation (§10.3), CP4-style scoped/audited. Rate-limit table is global infra with HMAC-SHA256 hashed keys, no RLS.
12. **Cost estimation:** provider-reported tokens × versioned price rows per attempt → integer micros; NULL/partial/unavailable when missing; never billed actual cost.
13. **Future paid plans:** plan templates/`plan_code` and effective quota fields; no payments/subscriptions/Stripe in CP5.
14. **Endpoints requiring hardening:** AI auth/org/CSRF/quotas; scan/body caps; shared limits across auth/URL/scan/exports; pagination/offset caps; headers; timeouts.
15. **Deferred:** token/cost hard enforcement (phase 2), per-operation hard caps, usage retention automation/global cleanup, screenshot durability, billing, AI usage metering/conversation persistence, Redis/multi-worker, full audit platform.

---

## 18. Deliberately deferred

- Billing, payments, invoices, Stripe, subscription lifecycle, plan purchase UI.
- AI conversation/response persistence.
- Per-operation hard quotas and monthly token/cost hard enforcement (schema/columns ready; phase 2).
- Global usage-event retention deletion; complex retention/definer work.
- Redis or any distributed queue.
- Screenshot persistence.
- Full multi-worker scan execution; CP4 single-process remains.
- MFA/CAPTCHA/password-breach checks; enterprise SSO.
- Full audit platform (only quota changes audited).

---

---

## 26. Configuration contract (single coherent budget)

All values are validated **together at application startup**. Invalid combinations raise a configuration error and the application refuses to start. No value is silently adjusted. The legacy `PROTEUS_AI_TIMEOUT_SECONDS` is replaced by `PROTEUS_AI_ATTEMPT_TIMEOUT_SECONDS`; startup must reject the legacy variable if present to avoid ambiguity.

| Variable | Default | Constraint |
|---|---:|---|
| `PROTEUS_AI_MAX_ATTEMPTS` | 2 | integer 1..3 |
| `PROTEUS_AI_ATTEMPT_TIMEOUT_SECONDS` | 12 | integer >= 1 |
| `PROTEUS_AI_FALLBACK_OVERHEAD_SECONDS` | 2 | integer >= 0 |
| `PROTEUS_AI_FRONTEND_ABORT_SECONDS` | 28 | documented constant; must match the frontend abort actually shipped (verified 28 s in `DomainAiPanel.tsx` / `FloatingAiAssistant.tsx`) |
| `PROTEUS_AI_ADMISSION_GRACE_SECONDS` | 60 | integer >= 1 |
| `PROTEUS_AI_RECONCILIATION_GRACE_SECONDS` | 120 | integer >= 1 |
| `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS` | 24 | integer >= 1 |
| `PROTEUS_AI_IDEMPOTENCY_SAFETY_MARGIN_SECONDS` | 34 | integer >= 0 |
| `PROTEUS_RATE_LIMIT_CLEANUP_BATCH` | 100 | integer 1..100 |

Derived values (never independently configured):

```text
logical_deadline_seconds  = MAX_ATTEMPTS × ATTEMPT_TIMEOUT_SECONDS + FALLBACK_OVERHEAD_SECONDS
stale_provider_threshold  = logical_deadline_seconds + RECONCILIATION_GRACE_SECONDS
stale_admission_threshold = ADMISSION_GRACE_SECONDS
ttl_floor_seconds         = logical_deadline_seconds + RECONCILIATION_GRACE_SECONDS + SAFETY_MARGIN_SECONDS
```

Startup validation rules (all must hold):
1. `logical_deadline_seconds < FRONTEND_ABORT_SECONDS` (with the defaults: 2×12+2 = 26 < 28).
2. `IDEMPOTENCY_TTL_HOURS × 3600 >= ttl_floor_seconds`.
3. `RECONCILIATION_GRACE_SECONDS >= 1` and `ADMISSION_GRACE_SECONDS >= 1`.
4. All batch sizes within 1..100.
5. `PROTEUS_RATE_LIMIT_HMAC_SECRET` present when shared rate limiting is enabled; decoded byte length >= 32 and not a known placeholder. Length is validated; entropy is guaranteed by the generation procedure (§8.2), not measured at startup.
6. `PROTEUS_RATE_LIMIT_EMERGENCY_LOCAL` (default false) is a boolean; when true the application logs the emergency-mode warning and exposes the gauge (§8.4). It never enables itself.
7. Hard quota defaults and caps (`PROTEUS_AI_DAILY_ORG_REQUESTS`, monthly, per-user, `PROTEUS_AI_HARD_MAX_*`, §15) are positive integers within the configured hard maximum; product defaults (§7.2) are seeds, not silent overrides.

The reconciliation definer receives `p_logical_deadline_seconds` = the derived value; callers must not pass an independently configured per-attempt timeout. Frontend abort, reconciliation threshold, and TTL are therefore always consistent with the actual configured attempt/timeout values.

## 27. Transaction boundaries, lock order, and retry rules

### 27.1 Admission transaction boundary (mandatory invariant)

One admission transaction (tx B) contains, in order:
1. Idempotency reservation (§3.9.1 Steps 1–7), when a key is supplied.
2. `ai_usage_events` insert (state 1).
3. `reserve_ai_request_quota(...)` (event binding + all counter upserts, §7.3).

**If any step fails — including a partial counter update, a lost reservation race, a serialization error, or a disconnect — the entire transaction rolls back.** No usage event, no idempotency record, and no counter increment survives a failed admission. No request proceeds to the provider unless tx B **commits** and the reservation result was `reserved=true`. A reservation result is only considered successful **after COMMIT**; a result observed before commit (or from a rolled-back transaction) must never be reused.

The reservation intentionally precedes the event insert; `ai_idempotency_records.request_id` is **not** a foreign key (§3.9, Issue 3 decision), so this ordering raises no FK violation, and atomicity plus the N5 missing-event rule preserve the concurrency guarantees. Lock order (§27.2) and bounded retry (§27.3) are unchanged by this ordering.

Quota-denied recording is the separate best-effort tx C (§5.1); its failure never affects counters or provider behavior and is not a ledger-completeness guarantee.

Multi-tier rate limiting runs in its own short transaction **before** tx B (§8.6); its rejection produces 429 with no admission side effects.

### 27.2 Global lock order

```text
rate-limit tx:  rate_limit_counters rows, fixed scope order ip → user → organization → operation
admission tx:   ai_idempotency_records row → ai_usage_events row → organization_ai_quotas row
                → organization_usage_counters (org day → org month) → user_usage_counters (user day)
reconciliation: ai_usage_events rows only (FOR UPDATE SKIP LOCKED)
cleanup:        ai_idempotency_records rows (FOR UPDATE SKIP LOCKED), plain read of ai_usage_events
```

Deadlock analysis: only the admission path holds both an idempotency lock and a usage-event lock, always in that order. Reconciliation never requests idempotency locks; cleanup never waits (SKIP LOCKED) and never locks usage-event rows. Therefore no lock cycle exists between these paths. Counter deadlocks between concurrent admissions are prevented by the fixed counter order. `40P01` remains possible from unforeseen interactions and is handled by retry below.

### 27.3 Bounded retry policy

| SQLSTATE | Meaning | Handling |
|---|---|---|
| `40001` | serialization failure (also raised deliberately by §3.9.1 Steps 2B/7 on lost races) | retry the **complete admission transaction from Step 1** |
| `40P01` | deadlock detected | same |
| other errors / disconnect | not retryable at admission level | fail closed (503); no side effects committed |

Rules:
- Maximum **3 total attempts** (initial + 2 retries), jittered backoff 10–50 ms.
- Every retry executes a **fresh complete transaction**; no statement, decision, lock, or reservation result from a previous attempt is reused.
- Retry exhaustion → 503 fail closed; the client may retry with the **same** idempotency key (a fresh logical attempt re-reserves safely).
- Reconciliation/cleanup workers use the same bounded retry on `40001`/`40P01` per batch; a failed batch is simply re-run later (idempotent predicates).

## 28. Terminal immutability, durable evidence, and recovery

### 28.1 Terminal immutability (DB-enforced)

Once an `ai_usage_events` row commits `accounting_state IN ('finalized','finalization_failed')`, it is **immutable for all runtime roles**:
- The app-role UPDATE RLS policy on `ai_usage_events` matches only `accounting_state='admitted'` (states 1–2) plus the single best-effort 2→4 write. No runtime policy matches a terminal row, so runtime UPDATE is denied by RLS, not by convention.
- The reconciliation definer's UPDATE policy matches only stale states 1–2 (§10.1.2).
- Reclassification of terminal rows (state 6 → 3/5 with evidence, state 4 → 3 recovery) is possible **only** through the narrow operator-recovery definer defined in §28.4. Note: `proteus_owner` is the table owner, but FORCE ROW LEVEL SECURITY applies to the owner as well; with no owner UPDATE policy on terminal rows, even direct `proteus_owner` SQL cannot modify them. Recovery is therefore a designed, audited function path — not an ownership side effect. Every recovery records operator, timestamp, reason, evidence reference, and before/after state.

Consequence for the cleanup race: a terminal linked event cannot change under any runtime transaction, so cleanup's T1–T6 evaluation is stable once the idempotency row is locked. Reservation still locks the event row (§3.9.1 Step 4) to serialize against in-flight finalization of non-terminal events.

### 28.2 Durable evidence of provider outcome

The only durable evidence of a provider outcome is a **committed `ai_provider_attempts` row** with terminal `status` (`succeeded`/`failed`/`unavailable`), `completed_at`, and whatever token/pricing fields the provider actually reported. In-memory responses, logs, and admission age are never evidence.

Finalization writes attempt terminal rows and the event terminal tuple **in one transaction**. If that transaction fails:
- nothing is committed; the event remains state 2;
- one immediate retry is allowed (same tx shape);
- if it still fails, a best-effort separate transaction marks the event state 4 (`accounting_incomplete`, `persistence_error`);
- if even that fails, reconciliation classifies state 2 → 6 (unknown) after the stale threshold. Unknown is never silently converted.

### 28.3 Recovery paths

| Situation | Resolution |
|---|---|
| State 4, durable attempt row `succeeded` committed | Operator-reviewed recovery may complete accounting and transition 4→3 using the attempt row as evidence; tokens/cost remain exactly as reported (NULL stays NULL). |
| State 4, no durable terminal attempt row | Outcome is not established; operator investigation; no automated transition. |
| State 6, late durable evidence appears | Operator-reviewed 6→3/5 only (§5.3.3); automated reconciliation never does this. |
| Missing token metadata | `token_source='partial'/'unavailable'` per §6.3; never estimated. |
| Incomplete cost metadata | `cost_source='partial'/'unavailable'`; never recomputed from a newer price (§6.4). |
| Crash during finalization | §28.2 sequence; reconciliation is idempotent and bounded. |

### 28.4 Operator-recovery mechanism under FORCE RLS (Final clarification, Issue 1)

**Identity:** new `proteus_operator` LOGIN role (NOBYPASSRLS, no table DML grants, not a member of any other role). It holds EXECUTE on exactly one function. `proteus_app` and `proteus_maint` have no EXECUTE; PUBLIC is revoked. No role anywhere receives BYPASSRLS.

**Audit table:** `ai_usage_recovery_audit` — `id uuid PK`, `event_id uuid NOT NULL FK ai_usage_events(id) RESTRICT`, `organization_id uuid NOT NULL`, `operator_role text NOT NULL` (captured `session_user`), `reason varchar(500) NOT NULL`, `evidence_ref varchar(200) NOT NULL`, `before_state jsonb NOT NULL`, `after_state jsonb NOT NULL`, `created_at timestamptz NOT NULL`. Owned by `proteus_owner`; ENABLE+FORCE RLS; append-only (UPDATE/DELETE revoked). INSERT only via the recovery definer's owner policy; SELECT granted to `proteus_operator` (trusted support identity, cross-org read of audit only) and to owner/admin org-scoped reads per §11.3 if exposed later (not in MVP API).

**Function:** `recover_ai_usage_event(p_event_id uuid, p_target_outcome text, p_reason text, p_evidence_ref text) RETURNS text`, SECURITY DEFINER, owner `proteus_cp5_recovery_fn_owner` (NOLOGIN, NOBYPASSRLS, not table owner), `SET search_path = pg_catalog, public`, schema-qualified, no dynamic SQL.

**RLS policies for the recovery owner (actual RLS guarantees):**

```sql
CREATE POLICY cp5_recovery_select ON ai_usage_events
FOR SELECT TO proteus_cp5_recovery_fn_owner
USING (
     (outcome = 'accounting_incomplete' AND accounting_state = 'finalization_failed')
  OR (outcome = 'provider_outcome_unknown' AND accounting_state = 'finalized')
  OR (id::text = current_setting('app.cp5_recovery_event_id', true))
);

CREATE POLICY cp5_recovery_update ON ai_usage_events
FOR UPDATE TO proteus_cp5_recovery_fn_owner
USING (
     (outcome = 'accounting_incomplete' AND accounting_state = 'finalization_failed')
  OR (outcome = 'provider_outcome_unknown' AND accounting_state = 'finalized')
)
WITH CHECK (
  outcome IN ('succeeded', 'failed')
  AND accounting_state = 'finalized'
  AND finalized_at IS NOT NULL
);
```

The UPDATE policy prevents arbitrary terminal modification: only states 4/6 are updatable, and only finalized succeeded/failed tuples can be written. It intentionally has no org predicate (operator recovery is cross-org support); narrowness comes from state restriction, NOLOGIN ownership (no direct SQL), and single-event function scope.

**FCR-001 owner disposition (accepted, documented deviation):** The original state-only SELECT shape caused PostgreSQL 16 RLS self-blocking on recovery UPDATE because the post-transition finalized row was no longer visible through SELECT policy. A broad finalized-row SELECT alternative was rejected as broader than necessary. The accepted narrow alternative is a per-event transaction-local GUC (`app.cp5_recovery_event_id`) overwritten by `recover_ai_usage_event` with `p_event_id` before locking/updating. The GUC is user-settable and is a row-visibility aid, **not** an authorization credential: operator identity (`session_user`), input validation, state-transition checks, durable provider-attempt evidence, single-event scope, and atomic recovery-audit insertion remain independent function-SQL guarantees.

The setting is transaction-local (`set_config(..., true)`), not function-call-local. A rejected call can leave it set until transaction end; a pre-existing session setting can also be restored at transaction end. Authorization never relies on either value. `proteus_operator` has no direct event-table privileges or function-owner membership; app/maintenance callers cannot execute recovery or assume its owner. NOLOGIN is not a prohibition on privileged role assumption: the existing trusted migration identity `proteus_owner` has ownership-transfer memberships in the function-owner roles. The accepted boundary therefore excludes trusted migration/bootstrap administrators from runtime restrictions; it does not claim that the GUC constrains administrators. FORCE RLS and the runtime role model remain unchanged.

Evidence: `tests/test_cp51_database_foundation.py` covers valid 4→3/6→3/6→5, missing evidence, terminal-state rejection, unauthorized execution, manual operator GUC/direct-access denial, and concurrent recovery. The separately authorized closure correction adds `test_recovery_rejects_state_four_to_failed_with_durable_failure_evidence`: 4→5 returns `rejected_transition`, preserves the entire event, and writes no audit row. The final independent review supplies prior catalog/PG16 evidence; the [formal closure report](../validation/CP5_1_FORMAL_CLOSURE_REPORT.md) records the subsequent 22-test result and evidence limitations. Happy-path audit counts do not alone prove failure-injected atomicity, and tests opening new connections do not alone prove pooled same-connection GUC reset. These remain explicit integration/security verification obligations, not new authorization granted by this deviation.

**Function-SQL guarantees (not RLS):**
1. `session_user = 'proteus_operator'`; reason/evidence non-empty and within length bounds.
2. Lock the single event `FOR UPDATE`; capture `before_state`.
3. Permitted transitions only, each requiring durable evidence (committed `ai_provider_attempts` row for the same event):
   - 4 → 3: attempt `status='succeeded'` exists.
   - 6 → 3: attempt `status='succeeded'` exists.
   - 6 → 5: attempt `status IN ('failed','unavailable')` exists; `failure_category` taken from that attempt row.
   No other transition is accepted; missing evidence → rejected, no write.
4. Write the terminal tuple (`completed_at` preserved; `finalized_at=updated_at=clock_timestamp()`), insert the audit row with operator/reason/evidence/before/after, all in one transaction.
5. Return stable status (`recovered`, `rejected_no_evidence`, `rejected_transition`, `invalid_input`, `not_found`).

**Compatibility with the actual model:** FORCE RLS applies to `proteus_owner` too, so ownership is not a bypass; the recovery owner is a distinct NOLOGIN role with the explicit policy above; `proteus_app`/`proteus_maint` cannot invoke or emulate it. This is distinguishable from automatic reconciliation (which only touches non-terminal states 1/2 under a different owner and caller).

## 29. Observability and telemetry

Metrics and structured logs are separate channels with different cardinality and access rules.

### 29.1 Metrics (low-cardinality only)

Allowed labels: `operation`, `outcome`, `failure_category`, `provider`, `http_status`, `environment`. **Never** organization IDs, user IDs, request UUIDs, provider request IDs, idempotency keys, or IPs as metric labels.

Required series (names indicative):
- `ai_requests_total{operation,outcome,failure_category}`
- `ai_provider_attempts_total{provider,status,failure_category}`
- `ai_request_duration_seconds{operation,outcome}` (histogram)
- `ai_quota_denied_http_total{operation,scope}` — incremented when the HTTP 429 is returned, regardless of persistence
- `ai_quota_denied_persisted_total{operation}` — incremented only when tx C commits
- `ai_quota_denied_persistence_failed_total{operation}` — tx C failure (the I6 gap is observable)
- `ai_reservation_outcomes_total{outcome}` — reserved / conflict_active / preserve_unresolved / preserve_missing_event / fail_closed
- `ai_reconciliation_transitions_total{from_state,to_state}`
- `rate_limit_rejections_total{scope}` and `rate_limit_errors_total{scope}`

Application-observed denials (`ai_quota_denied_http_total`) and persisted denial events (`ai_quota_denied_persisted_total`) are explicitly distinct; their difference is the persistence gap, not a bug.

### 29.2 Structured logs and traces

- Correlation identifiers (`request_id`, org/user IDs, provider request IDs) live only in structured logs/traces with restricted access (operator/admin tooling), never in metrics or client responses.
- Exclusions: no prompts, model output, session/CSRF tokens, idempotency key values, HMAC secrets, raw provider bodies, or rate-limit key preimages. Hashed keys may be logged for correlation.
- Retention (proposed, owner-confirmable): structured logs 30 days; metrics 13 months; usage/counter rows per §3.4 retention.
- No new telemetry infrastructure is required for MVP: stdlib logging with a structured formatter is sufficient; a metrics exporter is optional and must not add a new service dependency.

## 30. Implementation roadmap (after owner approval only)

Each milestone is an independent, reviewable change that preserves CP1–CP4 behavior. No milestone may combine the next one's scope.

### CP5.1 — Schema, migration, roles, RLS, functions
- **Files:** `migrations/versions/0006_ai_usage_quotas_rate_limits.py`, `deploy/dev/init/01_roles.sh` (new roles), `db/models.py` (new models), `deploy/dev/README.md`.
- **Depends on:** owner approval; migration head `0005_persistent_intelligence`.
- **Tasks:** run privileged bootstrap (§13.1: `proteus_maint`, `proteus_operator`, five `proteus_cp5_*_fn_owner` NOLOGIN roles, ownership-transfer memberships); create tables/constraints/indexes per §3 (incl. `ai_usage_recovery_audit`); ENABLE+FORCE RLS + policies per §10 (incl. §28.4 recovery policy); definers per §10.3 with `search_path=pg_catalog, public` and ownership transfers; REVOKE default-privilege DML where §10 requires; seed plan templates; backfill one quota row per existing organization (PK guarantees exactly one).
- **Acceptance:** upgrade succeeds on a representative copy of the existing DB; every org has exactly one quota row; downgrade drops only CP5 objects; runtime role cannot bypass RLS; direct cross-tenant DML fails; definer EXECUTE grants match §10.3 exactly.
- **Tests:** real PG16 upgrade/downgrade; RLS/privilege tests under `proteus_app`; unauthorized definer invocation tests.
- **Security:** no BYPASSRLS anywhere; REVOKE PUBLIC on all definers; public-schema CREATE remains owner-only.
- **Rollback:** downgrade migration; CP1–CP4 untouched.
- **DoD:** all CP5.1 gates in §31 pass; report filed.

### CP5.2 — Usage ledger and accounting state machine
- **Files:** `core/ai_analyst.py` (adapter attempt capture), new `persistence/ai_usage.py`, `db/models.py` wiring, tests.
- **Depends on:** CP5.1.
- **Tasks:** provider-start marker + attempt insert in one tx (§5.3.2); finalization tx (§28.2); state machine transitions (§5.3.3); reconciliation definer invocation path; terminal immutability respected.
- **Acceptance:** no provider I/O before marker commit; unknown stays unknown; partial tokens honest; reconciliation idempotent; state 4 recovery only via reviewed procedure.
- **Tests:** §14 usage scenarios; crash-point tests; §31 provider-accounting gates.
- **Security:** no prompts/output persisted; sanitized failure categories only.
- **Rollback:** feature-flag AI accounting writes off; ledger tables remain inert.
- **DoD:** gates pass; AI text behavior unchanged (golden comparisons).

### CP5.3 — Organization quotas and atomic reservations
- **Files:** `persistence/ai_usage.py`, `tenancy/service.py` (quota init inside org-creation tx per §7.1.1), quota definer wiring, tests.
- **Depends on:** CP5.1, CP5.2.
- **Tasks:** admission tx B (§27.1); `reserve_ai_request_quota` integration; quota-denied tx C + metrics; org-creation quota init for personal and shared orgs.
- **Acceptance:** concurrent requests cannot exceed limits; failed admission leaves zero partial consumption; new-org creation initializes quota atomically; exhaustion returns 429 + headers.
- **Tests:** §14 quota scenarios; concurrent last-unit races; rollback invariant tests.
- **Security:** DB-derived limits only; direct counter DML denied.
- **Rollback:** quota enforcement flag off (record-only), counters retained.
- **DoD:** §31 quota gates pass.

### CP5.4 — Idempotency and concurrency handling
- **Files:** `persistence/ai_idempotency.py` (new), admission wiring, cleanup worker entry point, tests.
- **Depends on:** CP5.3.
- **Tasks:** §3.9.1 transaction-level reservation; §27.3 bounded retries; cleanup definer scheduling under `proteus_maint`; key lifecycle in API (§11).
- **Acceptance:** all 20 cases of the §3.9.1 matrix behave as specified on real PG16; retries are fresh transactions; success only after COMMIT.
- **Tests:** the 20-case matrix; cleanup/reservation and reconciliation races; expiry equality.
- **Security:** unresolved states never reusable; missing events quarantined.
- **Rollback:** idempotency enforcement flag off (keys ignored → documented duplicate-billing risk accepted only as emergency measure).
- **DoD:** §31 idempotency gates pass.

### CP5.5 — PostgreSQL shared rate limiting
- **Files:** `core/ratelimit.py` (shared backend), `auth/rate_limit.py`, `app.py` call sites, rate-limit definers wiring, tests.
- **Depends on:** CP5.1.
- **Tasks:** `consume_rate_limit` definer (§8.6); multi-tier atomic tx (§8.6); replace process-local limiters at all inventoried call sites (§8.2); HMAC keys; headers; bounded cleanup.
- **Acceptance:** limits shared across instances; atomic concurrent updates; multi-tier rollback on rejection; fail-closed on DB error; no direct counter DML by app role.
- **Tests:** §14 rate-limit scenarios; window 0/-1/60/900/3600; boundary and multi-process tests.
- **Security:** HMAC secret handling; untrusted forwarded headers ignored.
- **Rollback:** emergency local mode only as defined in §8.4 (owner-authorized, audited, gauged, restart-required); never an automatic fallback.
- **DoD:** §31 rate-limit gates pass.

### CP5.6 — API hardening and usage endpoints
- **Files:** `app.py`, `auth/deps.py` reuse, new usage/quota routers, schema caps, tests.
- **Depends on:** CP5.2–CP5.5.
- **Tasks:** AI auth/org/CSRF (existing `require_csrf`/`require_trusted_origin`); §9 hardening matrix P1 items; usage/quota/admin endpoints per §11.2–11.3; error contracts; P2 items scheduled.
- **Acceptance:** 401/403/404/409/429 contracts exact; role visibility matches §11.3 and CP3 roles (`owner/admin/member/viewer`, verified in `db/models.py`); body caps enforced.
- **Tests:** API authz matrix per role; golden response-shape comparisons; header tests.
- **Security:** uniform cross-tenant 404; no identifier leakage in errors.
- **Rollback:** route-level flags; existing public AI behavior must NOT silently return (breaking change is intentional and owner-approved).
- **DoD:** §31 API gates pass.

### CP5.7 — Frontend quota and rate-limit visibility
- **Files:** `frontend/src/components/DomainAiPanel.tsx`, `FloatingAiAssistant.tsx`, org settings pages, API client, tests.
- **Depends on:** CP5.6.
- **Tasks:** org/CSRF headers; sign-in gating; quota line; 429/401/403 guidance; idempotency key lifecycle (new key per logical submission, same key on retry of that submission); keep 28 s abort aligned with §26.
- **Acceptance:** new submissions get new keys; retries reuse keys; visibility matches role; no authorization decisions in browser storage.
- **Tests:** component/contract tests; live Firefox flow; typecheck/build.
- **Security:** no tokens/keys in localStorage beyond existing session cookie model.
- **Rollback:** UI feature flag; backend contracts unaffected.
- **DoD:** §31 frontend gates pass.

### CP5.8 — Integration, security, concurrency, regression
- **Files:** tests only + final validation report.
- **Depends on:** CP5.1–CP5.7.
- **Tasks:** full §31 gate execution on real PG16 under actual roles; load/concurrency runs; full backend + frontend regression; security review of grants/policies/proxy trust; metrics-label audit.
- **Acceptance:** every §31 gate executed and passed with evidence; no CP1–CP4 regression.
- **Rollback:** n/a (verification milestone).
- **DoD:** final implementation report; owner acceptance.

## 31. Implementation acceptance gates (future — none executed in this design task)

### Database and tenancy
- G1 Bootstrap provisioning (§13.1) succeeds under the privileged identity; Alembic 0006 (as `proteus_owner`) upgrades a representative existing database without CREATEROLE; function ownership transfers succeed via granted memberships; downgrade drops only CP5 objects and the documented data loss is acknowledged.
- G2 Every existing organization has exactly one quota row after backfill; new org creation initializes quota atomically (personal and shared).
- G3 Runtime role (`proteus_app`) cannot bypass tenant isolation; direct cross-tenant SELECT/INSERT/UPDATE/DELETE fails under FORCE RLS; `proteus_owner` direct UPDATE of terminal events also fails (FORCE applies to owner; §28.1).
- G4 Maintenance operations succeed only under `proteus_maint`; recovery only under `proteus_operator`; `proteus_app` cannot EXECUTE maintenance or recovery functions; `proteus_maint` cannot EXECUTE recovery; each identity's grants match §10.3 exactly.

### Quotas
- G5 N concurrent requests cannot exceed configured org/user limits (last-unit race); membership rejection cases of §7.3 (inactive, cross-org, mismatched/missing context, disallowed role) each return the specified status with zero counter mutation.
- G6 Any failed admission transaction leaves zero partial quota consumption, zero orphan events, zero committed idempotency rows.
- G7 Exhaustion returns 429 with `Retry-After`/`X-Quota-*`; counters consistent with committed usage.

### Idempotency
- G8 All 20 cases of the §3.9.1 matrix pass on real PG16, including concurrent first insert, concurrent reuse, expiry equality, cleanup race, event-transition race; reservation-before-event ordering commits without FK errors (§3.9 no-FK decision).
- G9 Active keys never reused; only T1–T6 reusable; N1–N6 preserved; missing events quarantined.
- G10 Retries bounded (≤3), each a fresh complete transaction; success recognized only after COMMIT; stale results never reused.

### Rate limiting
- G11 Limits shared across processes/instances; concurrent updates atomic.
- G12 Multi-tier rejection rolls back all tier increments (§8.6 policy).
- G13 DB failure → fail closed; invalid windows (0, -1) and invalid limits produce no write and a 500-class config error; 60/900/3600 correct under non-UTC session timezones; emergency local mode activates only via explicit flag+restart, exposes the gauge, and restores shared limiting when disabled (§8.4).
- G14 Cleanup bounded; app role has no direct counter DML.

### Provider accounting
- G15 No provider I/O before the marker/attempt transaction commits (crash-point tests).
- G16 Unknown outcomes remain unknown without durable committed attempt evidence; reconciliation idempotent; terminal rows immutable for runtime roles; operator recovery (§28.4) succeeds only for approved transitions with evidence, writes a complete audit row, and rejects everything else without writing.
- G17 Partial/missing token and cost metadata represented honestly (`partial`/`unavailable`); pricing as-of attempt start reproducible.

### API and frontend
- G18 Server-side org authorization enforced; AI creation permitted for owner/admin/member and denied 403 for viewer; role visibility matches §11.3; uniform cross-tenant 404.
- G19 Exact 401/403/409/429 contracts and headers; new submissions get new keys; retries reuse the same key; invalid key format/length → 400 (§3.9).
- G20 Full CP1–CP4 regression suite passes; existing response shapes unchanged where promised.

### Security
- G21 RLS and privilege tests run under the actual `proteus_app` role and actual grants (not superuser); quota-definer membership visibility tested under `proteus_cp5_quota_fn_owner` with the §7.3 grant and existing `memberships_select` policy.
- G22 Unauthorized SECURITY DEFINER execution rejected for every function (including recovery from app/maint/PUBLIC and maintenance from app/PUBLIC); PUBLIC has no EXECUTE; enforcement-layer claims of §10.1.5 verified (policy vs function-SQL).
- G23 No sensitive identifiers in metric labels (label audit); hashed keys only in storage/logs.
- G24 Proxy trust behavior tested: untrusted `X-Forwarded-For` ignored; `request.client.host` used; emergency-mode gauge/log behavior verified.

### Operations
- G25 Maintenance sessions set `statement_timeout` and `idle_in_transaction_session_timeout`; batches bounded; app-level timeouts never claimed to stop DB work.
- G26 Startup configuration validation rejects every invalid combination in §26 (test each rule), including HMAC secret byte-length/placeholder checks and the emergency-mode boolean; entropy is not claimed to be measured.
