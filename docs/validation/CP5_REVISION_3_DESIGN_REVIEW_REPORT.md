# CP5 Design Revision 3 — Design Review Report

**Date:** 2026-11-22  
**Status:** `CP5 DESIGN REVISION 3 — READY FOR OWNER REVIEW`  
**Scope:** Design-only remediation of `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`. No CP5 implementation authorized or performed.

## 1. Files inspected

### CP5 target
- `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev2 baseline, revised in place to Rev3)

### CP3 / tenancy / RLS evidence
- `tenancy/db_context.py` — `set_user_context` / `set_organization_context` use `set_config(..., true)` (transaction-local).
- `tenancy/context.py` — request dependency order: user context first, membership validation, then organization context.
- `tenancy/authz.py` — role matrix (`owner/admin/member/viewer`), admin/owner checks, manageable/assignable/revoke/change/remove rules.
- `tenancy/service.py` — `create_personal_workspace` (same tx as user creation; sets user/org context; inserts org, flush; inserts owner membership, flush; clears org context), `create_shared_organization` (sets org context; inserts org, flush; inserts owner membership, flush), invitation/membership flows.
- `migrations/versions/0004_tenancy.py` — `current_user_id()` helper, org/membership/invitation schema, `is_active_organization_member` SECURITY DEFINER STABLE pinned `search_path`, ENABLE/FORCE RLS, organizations/memberships/invitations policies including insert/select/update/delete rules.

### CP4 / persistence / definer evidence
- `migrations/versions/0005_persistent_intelligence.py` — tenant tables, ENABLE RLS on scans/url_inspections, FORCE RLS on scan_findings/scan_clusters/scan_summaries, narrow SECURITY DEFINER maintenance functions (`recover_interrupted_scans`, `list_queued_scans`, `cleanup_url_inspections`) with pinned search_path, bounded validation, grants to login roles.
- `docs/architecture/CP4_PERSISTENT_INTELLIGENCE_DESIGN.md` (referenced).
- `docs/validation/CP4_PERSISTENT_INTELLIGENCE_IMPLEMENTATION_REPORT.md` (referenced).
- `docs/validation/CP4_SECURITY_CLOSURE_REVIEW.md` (referenced).

### Current AI / rate-limit / API evidence
- `core/ai_analyst.py` — Gemini REST via stdlib urllib in worker thread; no `usageMetadata` parsing; fallback on model-unavailable 404/400-model; process-local `_limiter`; refusal/sanitization; response shaping.
- `core/ratelimit.py` — process-local `SlidingWindowLimiter` (deque+lock, monotonic).
- `app.py` — AI routes `POST /api/ai/explain-domain` and `POST /api/ai/assistant` currently public, no org/CSRF/quota; client key from request; existing sanitized error mapping.

## 2. Files modified

- `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` — revised in place (Rev3).
- `docs/validation/CP5_REVISION_3_DESIGN_REVIEW_REPORT.md` — created (this report, doc-only artifact).

No application code, Python modules, frontend files, DB migrations, tests, infrastructure, configuration, or deployment files were modified.

## 3. Git state

- **Branch:** `main`
- **HEAD:** `abc75a43046774f915daae53c1a357ded3681ad6`
- **Initial working-tree status:** dirty pre-existing tree (20 modified tracked files, multiple untracked paths including `docs/architecture/`, `docs/validation/*`, `migrations/`, `tenancy/`, `auth/`, `db/`, `persistence/`, tests, frontend files); preserved unchanged.
- **Post-edit working-tree status:** identical to initial status (`git status --short` same output). The revised CP5 doc and this report are within already-untracked `docs/architecture/` / `docs/validation/` paths; no tracked files changed by this task.
- **No destructive Git operations performed:** no commit, push, reset, stash, checkout, clean, discard, or overwrite.

## 4. CP5 design document hashes

- **Original (before Rev3 edit, Rev2 baseline):** `ed1ab365b844b800d6c4ab2095946bc8502f8e0be3998e7e43eb188399e48d20` (SHA-256)
- **Revised (after Rev3 edit):** `d265b989593cae2247b19c387627be5bfadd491bcf3f39e712bf8f64ba3873fb` (SHA-256)

## 5. Findings A–E resolution

| Finding | Resolution | Doc sections | Status |
|---|---|---|---|
| A. Idempotency expiration atomic and concurrency-safe | Added §3.9.1 atomic reservation CTE using `INSERT ... ON CONFLICT (organization_id,user_id,idempotency_key_hash) DO UPDATE ... WHERE expires_at <= clock_timestamp() AND old event not actively pending ... RETURNING`; `FOR UPDATE OF r` serializes reuse; unexpired duplicate yields no RETURNING row → 409; expired terminal/stale-pending reuse allowed; stale-pending old event marked `provider_outcome_unknown/interrupted` idempotently; concurrent expired reuse gives single winner; original usage event retained; DB time authoritative via `clock_timestamp()`. Added `previous_request_id`, default TTL 24h configurable, optional key in MVP (proposed), no replay. | §3.9, §3.9.1, §5.1, §5.4, §23 | Design resolved; not implemented/passed |
| B. Exact RLS-safe personal/shared workspace quota initialization | Documented exact CP3 flow from `tenancy/service.py` and `0004_tenancy.py`: user context set, org context set, org insert/flush, owner membership insert/flush, quota insert/flush before commit; contexts/roles at each step; owner/admin INSERT RLS policy based on current org context + active owner/admin membership; no new definer, no migration-owner request path, no broad member grant, no FORCE RLS weakening. Current CP3 shape supports sequence. | §7.1.1, §10.1, §23 | Design resolved; not implemented/passed |
| C. Pending usage reconciliation and provider outcome semantics | Added explicit state model in `ai_usage_events`: `provider_outcome` (`not_called/unknown/succeeded/failed`) + `accounting_state` (`admitted/finalized/finalization_failed`) + logical `outcome`. Separated admitted/not-started, provider unknown, provider success confirmed but accounting incomplete, provider failure confirmed, finalized success. Rules: never invent tokens/cost, never mark confirmed success as failure, never refund quota on accounting failure, never create second logical event, never claim complete reconciliation without evidence. Reconciliation: startup + opportunistic + bounded maintenance command (recommended); startup alone insufficient for multi-process. | §3.1, §5.3, §6, §23 | Design resolved; not implemented/passed |
| D. FORCE RLS and global idempotency cleanup | Selected **Option A — tenant-scoped cleanup**. Cleanup runs only with validated org context, deletes only expired rows for that org, bounded CTE with full key, `ORDER BY expires_at`, `LIMIT`, `FOR UPDATE SKIP LOCKED`. Preserves FORCE RLS on all CP5 tenant tables; no CP4-style cross-tenant definer bypass. CP4 definer precedent inspected and intentionally not reused for tenant idempotency data. | §3.9.2, §10.1.1, §23 | Design resolved; not implemented/passed |
| E. Quota-denied transaction semantics | Defined split lifecycle: tx B admission rolls back entirely on quota failure (no counters, no pending event, no idempotency record); tx C records terminal `quota_denied` usage event with no idempotency binding; key reusable after reset; provider never called. Explicit table included. | §5.1, §23 | Design resolved; not implemented/passed |

## 6. PostgreSQL 16 SQL review results

| Area | Review result | Notes |
|---|---|---|
| Idempotency reservation CTE (§3.9.1) | **Plausible PG16 SQL; implementation review required before coding** | Uses CTEs, `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE`, `FOR UPDATE OF`, `RETURNING`, `clock_timestamp()`, `EXISTS` subselects. The pattern is compatible with PostgreSQL 16 CTE semantics; implementers should validate lock/visibility behavior with real PG16 concurrency tests, especially stale-pending mark and conflict-row locking. No application-level SELECT-then-INSERT used as authority. |
| Quota conditional upsert (§7.3) | **Valid pattern** | `INSERT ... SELECT ... WHERE :limit >= 1 ON CONFLICT ... DO UPDATE ... WHERE requests < :limit RETURNING` is valid PostgreSQL and addresses zero-quota initial insert. |
| Rate-limit conditional upsert (§8.2) | **Valid pattern** | Same conditional insert/conflict form; `:limit >= 1` guards initial insert. |
| Cleanup CTEs (§8.2, §10.1.1) | **Valid pattern** | `WITH expired AS (... ORDER BY expires_at LIMIT :batch FOR UPDATE SKIP LOCKED) DELETE ... USING expired WHERE full PK match` is valid PostgreSQL. |
| `FOR UPDATE SKIP LOCKED` | **Correctly scoped** | Used in bounded cleanup CTEs; avoids blocking concurrent workers. |
| `ON CONFLICT` behavior | **Documented** | Conflict target keys specified; WHERE-false conflict updates return no row; serialization via row/index lock noted. |
| Transaction boundaries | **Explicitly documented** | Admission tx B rollback on quota denial; tx C separate quota_denied record; provider call only after tx B commit; finalization/reconciliation separate short txs. |

No SQL was executed against PostgreSQL in this review; this is a static design review.

## 7. CP3/CP4 compatibility findings

| Area | Finding | Compatibility |
|---|---|---|
| CP3 personal workspace creation | `create_personal_workspace` sets user context, org context, inserts org, flush, inserts owner membership, flush, clears org context; same tx as user creation. Quota INSERT after membership insert is compatible with current shape. | Compatible by design; requires narrow owner/admin quota INSERT RLS policy. |
| CP3 shared org creation | `create_shared_organization` has equivalent org+membership flush sequence before commit. | Compatible. |
| CP3 role matrix | `tenancy/authz.py` owner/admin/member/viewer aligns with Rev3 visibility matrix and quota admin controls. | Compatible. |
| CP3 RLS helpers | `is_active_organization_member` is SECURITY DEFINER STABLE, pinned search_path; can support membership-aware policies; not required as a bypass for CP5 quota init. | Compatible. |
| CP3 tx-local context | `set_config(..., true)` used; Rev3 relies on it. | Compatible. |
| CP4 FORCE RLS | CP4 uses FORCE RLS selectively; scans/url_inspections ENABLE not FORCE due to narrow definer maintenance. Rev3 keeps all CP5 tenant tables FORCE RLS and uses tenant-scoped idempotency cleanup (Option A). | Compatible; conservative choice. |
| CP4 SECURITY DEFINER precedent | CP4 definer functions are narrow, pinned search_path, validated, granted to login roles. Rev3 does not add new definers for CP5 tenant data. | Compatible; no new definer introduced. |
| CP4 single-process scan execution | Unchanged. Rev3 explicitly states CP5 limiter/quota state is multi-process compatible but reconciliation/startup assumptions and CP4 scans have separate constraints. | Compatible / accurately scoped. |

## 8. Remaining product decisions

- Approve authenticated, organization-scoped AI endpoints (breaking change).
- Approve free/default quota values and hard/soft enforcement boundaries.
- Approve role-based usage visibility matrix (§11.3).
- Approve owner/admin quota override authority, validation caps, audit visibility.
- Approve fixed-window rate limiting and fail-closed behavior.
- Approve idempotency behavior: `409` no replay, default TTL 24h (proposed), `Idempotency-Key` optional in MVP (proposed).
- Approve reconciliation visibility/runbook for `provider_outcome_unknown` / `accounting_incomplete`.
- Approve export/screenshot/rich-read concrete rate-limit thresholds.
- Approve deployment/readiness wording around multi-worker boundary.
- Approve scope exclusions (no billing/subscriptions/Stripe/Redis/AI output persistence/screenshot persistence/CP6).

## 9. Unresolved technical blockers

- **No blocking design contradiction identified in Rev3.** Remaining items are product/operational decisions or implementation-validation tasks.
- Implementation must validate the §3.9.1 idempotency CTE under real PostgreSQL 16 concurrency tests (lock behavior, stale-pending mark, conflict WHERE semantics) before coding reliance.
- Implementation must validate CP3 RLS policy behavior for quota INSERT during personal-workspace creation under app role; if an unexpected RLS edge case appears, only a smallest reviewed policy adjustment is allowed (no broad definer/bypass).

## 10. Explicit confirmations

- ✅ No implementation, migration, test, frontend, infrastructure, or application behavior was changed.
- ✅ No Git destructive operation occurred.
- ✅ No CP5 implementation started; no migration `0006` created.
- ✅ No CP6 work started.
- ✅ Existing working-tree modifications and untracked files preserved.

## 11. Final status

`CP5 DESIGN REVISION 3 — READY FOR OWNER REVIEW`