# CP5 Design Revision 5 — Final Security and Concurrency Remediation Report

**Date:** 2026-11-22  
**Status:** `CP5 DESIGN REVISION 5 — READY FOR OWNER REVIEW`  
**Scope:** Design-only remediation of `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev4 → Rev5). No CP5 implementation authorized or performed.

## 1. Repository state

- **Branch:** `main`
- **HEAD:** `abc75a43046774f915daae53c1a357ded3681ad6`
- **Initial `git status --short` (before Rev5 edits):** pre-existing dirty tree preserved — 20 tracked modified files and existing untracked paths including `docs/architecture/`, `docs/validation/*`, `auth/`, `db/`, `migrations/`, `persistence/`, `tenancy/`, tests, frontend files. No destructive Git operations.
- **Final `git status --short`:** identical tracked modifications; untracked docs paths unchanged except this report created under already-untracked `docs/validation/`. No other files changed.

## 2. Preservation evidence

- No `git reset`, `git clean`, `git stash`, destructive checkout, discard, commit, or push performed.
- No unrelated files overwritten.
- Only the two allowed design artifacts modified/created.

## 3. Files modified / created

- **Modified:** `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`
- **Created:** `docs/validation/CP5_REVISION_5_DESIGN_REVIEW_REPORT.md`

No application code, Python modules, frontend, migrations, tests, infrastructure, configuration, or deployment files modified. No migration `0006` created.

## 4. SHA-256 hashes

- **Rev4 baseline (before Rev5):** `2508c0e974491a3fc573224b53f0a58dda5cabe0597ac876e3f8e5f0d5ea2c84`
- **Rev5 result (after Rev5):** `d2d224e5dd5d4a8b76554a924bdbf61fb9e48005dd2116d896bea56c04b6b677`

## 5. Evidence files inspected

- CP5: `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev4 baseline, revised to Rev5), `docs/validation/CP5_REVISION_4_DESIGN_REVIEW_REPORT.md`.
- CP3/tenancy/RLS: `tenancy/db_context.py`, `tenancy/context.py`, `tenancy/authz.py`, `tenancy/service.py`, `migrations/versions/0004_tenancy.py`.
- CP4/security-definer/FORCE RLS: `migrations/versions/0005_persistent_intelligence.py`.
- DB/roles/config: `db/config.py`, `db/engine.py` (app-role env separation; no dedicated maintenance role present in config).
- Rate limiting/call sites: `core/ratelimit.py`, `auth/rate_limit.py`, `app.py`.
- AI flow: `core/ai_analyst.py`, `app.py` AI routes.

## 6. Findings A–E resolution

| Finding | Severity | Resolution | Design locations | Classification |
|---|---:|---|---|---|
| **CP5-R5-A** | HIGH | Replaced broad reuse predicate with explicit safe-reuse allowlist. Candidate inspects full tuple (`outcome, provider_outcome, accounting_state, failure_category, finalized_at, provider_started_at`, linked event existence). Only terminal finalized allowlisted states reusable after TTL: `succeeded/succeeded/finalized`, `failed/failed/finalized`, `refused_input/not_called/finalized`, `not_configured/not_called/finalized`, `abandoned_pre_provider/not_called/finalized` with `finalized_at IS NOT NULL`. `provider_outcome_unknown`, `accounting_incomplete/finalization_failed`, pending states 1/2, missing event, quota_denied are **never reusable**. No `outcome <> 'pending'` or `started_at < ...` reuse. Cleanup shares same allowlist (§10.1.1 SQL tightened). Reservation never auto marks stale-and-reuses. | §3.9.1, §3.9.2, §10.1.1, §22 R5-A | Design resolved; SQL plausibility reviewed; not executed/tested |
| **CP5-R5-B** | HIGH | Added `provider_started_at TIMESTAMPTZ NULL` to `ai_usage_events` with explicit semantics. Mandatory pre-call path: admit state 1 -> persist attempt placeholder -> persist marker tx setting `provider_outcome='unknown', provider_started_at=clock_timestamp()` -> commit -> only then external provider I/O; if marker commit fails, do not call provider and finalize safe pre-provider terminal. Separated reconciliation: stale admission only when `provider_started_at IS NULL` after admission grace -> `abandoned_pre_provider/not_called/finalized`; stale provider execution only when `provider_started_at IS NOT NULL` after timeout+grace -> `provider_outcome_unknown/unknown/finalized`. Reconciliation cannot infer provider execution from admission age. Race rules/forbidden transitions defined; late response after unknown requires operator-reviewed durable evidence, no silent overwrite. | §3.1, §5.1 B/D, §5.2, §5.3.1–§5.3.7, §22 R5-B | Design resolved; SQL plausibility reviewed; not executed/tested |
| **CP5-R5-C** | HIGH | Completed SECURITY DEFINER contracts for `reconcile_stale_ai_usage_events` and `reserve_ai_request_quota` (and optional `finalize_ai_usage_accounting`): signature, owner dedicated non-login/migration role not app login, SECURITY DEFINER narrow, fixed `search_path=pg_catalog,public`, schema-qualified refs, no dynamic SQL, `REVOKE ALL FROM PUBLIC`, least-privilege EXECUTE, input/context validation, RLS/FORCE interaction, bounded behavior. Maintenance identity: Option 1 dedicated maintenance identity preferred; Option 2 org-scoped per-org validated invocation; if neither safe, startup cross-org auto-reconciliation deferred. No app login owner, no generic PUBLIC execute, no broad bypass. | §10.1.2, §10.1.3, §10.3, §13, §22 R5-C | Design resolved; requires security review before implementation; not executed/tested |
| **CP5-R5-D** | HIGH | `reserve_ai_request_quota` derives effective limits from `organization_ai_quotas` in DB; no caller-supplied effective limits trusted. Atomic multi-counter reservation in one tx: org day, org month, user day, fixed lock order; conditional upserts; no partial increments on any failure; stable result contract (`admitted`, `organization_daily_exhausted`, `organization_monthly_exhausted`, `user_daily_exhausted`, `quota_configuration_missing`, `invalid_context`, `internal_error`) with safe remaining/reset metadata. Token/cost finalization requires narrow idempotent mechanism using actual provider usage metadata only; no invented values; no double-count; confirmed success preserved on accounting failure. | §7.3, §10.1.3, §22 R5-D | Design resolved; SQL plausibility reviewed; not executed/tested |
| **CP5-R5-E** | MEDIUM | Rate-limit upsert rewritten as single PostgreSQL statement capturing one `clock_timestamp()` in CTE (`now_at`) and deriving `window_start`, `window_end`, `expires_at`, count, retry-after, remaining from same timestamp. No app/DB split. Preserves `window_seconds` fixed-window buckets including 900s/60s/3600s, zero-limit/config validation, fail-closed invalid config, concurrent ON CONFLICT serialization, cleanup/full-PK semantics, fixed-window boundary burst trade-off documented. | §3.7, §8.2, §22 R5-E | Design resolved; SQL plausibility reviewed; not executed/tested |

## 7. PostgreSQL 16 static analysis

| Area | PG16/static assessment | Tx/locking | RLS/privilege | Failure/rollback | Notes |
|---|---|---|---|---|---|
| §3.9.1 reservation CTE | Plausible PG16 CTE+INSERT...ON CONFLICT...RETURNING | `FOR UPDATE OF r`; admission tx B | CP5 tenant table FORCE RLS; needs org/user context | Rollback on quota denial removes reservation | No reuse for unresolved/missing; no auto stale mark-and-reuse |
| §10.1.1 cleanup | Plausible CTE+DELETE USING | `FOR UPDATE OF r SKIP LOCKED`; short tx | Tenant-scoped; FORCE RLS | Preserves on ambiguity | Allowlist aligned with §3.9.1 |
| §5.3.4 reconciliation | Plausible UPDATE...FROM CTE | `FOR UPDATE SKIP LOCKED`; bounded | Cross-user stale requires narrow definer/Option 2; cannot safely use shared app role RLS alone | Predicate no-op on concurrent finalization | Admission/provider-start split by `provider_started_at` |
| §7.3 quota reservation | Plausible conditional upserts inside definer tx | Fixed lock order; ON CONFLICT row locks | Definer contract required; direct member DML denied | Any counter failure rolls back whole admission tx | Limits DB-derived; no caller limits trusted |
| §8.2 rate-limit single statement | Plausible CTE with single `clock_timestamp()` | ON CONFLICT row lock | Global infra table, no RLS | No row/invalid config => reject/fail closed | No app/DB timestamp split |

**Not executed:** no SQL run against PostgreSQL; no concurrency tests; no app-role RLS tests; no definer privilege tests.

## 8. SECURITY DEFINER ownership and privilege analysis

| Function | Owner | App login owner? | SECURITY DEFINER | search_path | Dynamic SQL | PUBLIC EXECUTE | EXECUTE grants | RLS/FORCE interaction | Status |
|---|---|---:|---:|---|---:|---:|---|---|---|
| `reserve_ai_request_quota` | Dedicated non-login or migration owner role (required; not app login) | No | Yes, narrow | fixed `pg_catalog,public` | No | Revoked | App role only/least privilege | Validates current org/user/membership; counters/quota FORCE RLS; direct member DML denied | Contract specified; security review required before implementation |
| `reconcile_stale_ai_usage_events` | Dedicated non-login maintenance owner role preferred (not app login) | No | Yes, narrow | fixed `pg_catalog,public` | No | Revoked | Approved maintenance/app role per Option 1/2; not PUBLIC/generic | Operates on FORCE RLS tables with validated org scope; bounded SKIP LOCKED; no finalized overwrite | Contract specified; maintenance identity decision required |
| `finalize_ai_usage_accounting` (optional) | Same constraints | No | Yes if used | fixed | No | Revoked | least privilege | Idempotent by request_id; actual provider metadata only | Optional; contract constraints specified |

**Limitations:** Current `db/config.py` shows app/migration role separation only; no dedicated maintenance identity. Therefore startup cross-org auto-reconciliation is **deferred** unless Option 1/2 is safely implemented and reviewed.

## 9. RLS and tenant-isolation analysis

- All CP5 tenant tables: ENABLE + FORCE RLS; app role non-owner, no BYPASSRLS.
- Usage-event UPDATE by request owner in same org context; cross-user stale reconciliation only via narrow definer with validated org scope.
- Attempts INSERT bound to parent event same org + current user; UPDATE/DELETE denied.
- Counters direct DML denied to members; writes through `reserve_ai_request_quota` only.
- Audit append-only; quota/idempotency per matrix in §10.1.4.
- Rate-limit counters global infra (HMAC-hashed keys), no RLS, no tenant data.
- Shared app-role limitation explicitly stated: cannot distinguish trusted service SQL from arbitrary SQL by same role; therefore definer boundaries/EXECUTE restrictions are mandatory.

## 10. Concurrency schedules reviewed (static)

| # | Schedule | Design handling | Status |
|---:|---|---|---|
| 1 | Two concurrent requests, same new idempotency key | Unique conflict + reservation CTE; one reserved, other 409 | Design reviewed; not tested |
| 2 | Two concurrent requests reusing expired terminal allowlisted key | `FOR UPDATE OF r` + allowlist WHERE; one wins, other 409 | Design reviewed; not tested |
| 3 | Reservation vs cleanup | Same allowlist; cleanup SKIP LOCKED; lock order idempotency->usage event read; no unresolved delete | Design reviewed; not tested |
| 4 | Reservation vs stale reconciliation | Reservation observes committed tuple; no stale-mark-and-reuse; reconciliation only classifies by marker rules | Design reviewed; not tested |
| 5 | Admission vs provider-start marker | State 1->2 marker tx committed before provider I/O; marker failure prevents call | Design reviewed; not tested |
| 6 | Provider-start marker vs stale reconciliation | Admission-grace reconciliation only when `provider_started_at IS NULL`; marker commit makes that predicate false | Design reviewed; not tested |
| 7 | Provider response vs stale reconciliation | Finalization/reconciliation predicate conflict; no silent overwrite of unknown; late durable evidence requires reviewed procedure | Design reviewed; not tested |
| 8 | Two reconciliation workers same event | `FOR UPDATE SKIP LOCKED` + idempotent predicates | Design reviewed; not tested |
| 9 | Two requests competing for final org daily quota unit | Conditional upsert row lock; one returns row | Design reviewed; not tested |
| 10 | Two requests competing for final monthly quota unit | Same conditional upsert serialization | Design reviewed; not tested |
| 11 | Two requests competing for final user daily quota unit | Same; fixed lock order across counters | Design reviewed; not tested |
| 12 | Two requests competing for final rate-limit unit | Single-statement ON CONFLICT row lock; same captured timestamp | Design reviewed; not tested |
| 13 | Rate-limit upsert vs bucket cleanup | Full PK; cleanup deletes expired buckets; upsert uses captured now_at | Design reviewed; not tested |
| 14 | Member attempts direct counter manipulation | Direct DML denied by RLS/policy; definer-only writes | Design reviewed; not tested |
| 15 | Unauthorized invocation of each SECURITY DEFINER function | REVOKE PUBLIC, least-privilege EXECUTE, context/input validation | Design reviewed; not tested |
| 16 | Maintenance invocation without valid tenant context | Option 1/2 required; no arbitrary cross-tenant scope; unsafe startup global deferred | Design reviewed; not tested |

## 11. Remaining product decisions

- Authenticated org-scoped AI endpoints (breaking change), quota defaults/hard-soft boundaries.
- Role-based usage/quota/audit visibility; owner/admin quota mutation/audit.
- Fixed-window boundary burst trade-off and fail-closed behavior.
- Idempotency: 409 no replay, 24h TTL default (proposed), optional key in MVP (proposed).
- Narrow definer inventory/owner role and maintenance identity (Option 1 preferred, Option 2 acceptable with controls).
- Reconciliation operator runbook for unknown/incomplete/abandoned-pre-provider and late-evidence review.
- Export/screenshot/rich-read concrete rate-limit thresholds.
- Multi-worker deployment wording; CP4 scan execution remains single-process.
- Scope exclusions: no billing/subscriptions/Stripe, no Redis, no AI conversation/output persistence, no screenshot persistence, no CP6.

## 12. Remaining implementation-validation gates

- PostgreSQL 16 execution/concurrency tests for schedules 1–13, especially reservation allowlist, provider-start marker races, reconciliation races, and single-statement rate-limit boundary behavior.
- App-role RLS tests for schedules 14–16 and policy matrix enforcement.
- Security review of SECURITY DEFINER DDL: owner role, privileges, search_path, grants/revokes, audit/logging, no bypass.
- Maintenance identity/ops decision before enabling automated reconciliation.
- CP3 personal/shared workspace quota-init integration tests under app-role RLS.
- Load/perf validation for rate-limit single-statement and definer call overhead.

## 13. Explicit confirmations

- ✅ No implementation, migration, test, frontend, infrastructure, or application behavior changed.
- ✅ No Git destructive operation occurred.
- ✅ CP5 remains **DESIGN ONLY — PENDING APPROVAL**. No migration `0006`, no CP5 implementation, no CP6.

## 14. Final status

`CP5 DESIGN REVISION 5 — READY FOR OWNER REVIEW`

All five findings (R5-A–R5-E) are resolved in the design with concrete SQL/state/contract/privilege changes. Remaining items are security review, PostgreSQL execution/concurrency validation, maintenance identity decision, and product approvals — recorded as implementation-validation gates, not unresolved design contradictions.