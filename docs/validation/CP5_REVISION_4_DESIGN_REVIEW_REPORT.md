# CP5 Design Revision 4 — Design Review Report

**Date:** 2026-11-22  
**Status:** `CP5 DESIGN REVISION 4 — READY FOR OWNER REVIEW`  
**Scope:** Design-only remediation of `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev3 → Rev4). No CP5 implementation authorized or performed.

## 1. Repository state

- **Branch:** `main`
- **HEAD:** `abc75a43046774f915daae53c1a357ded3681ad6`
- **Initial `git status --short`:** pre-existing dirty tree preserved (20 tracked modified files; untracked paths including `docs/architecture/`, `docs/validation/*`, `auth/`, `db/`, `migrations/`, `persistence/`, `tenancy/`, tests, frontend files). No destructive Git operations.
- **Final `git status --short`:** identical tracked modifications; only doc-only additions within already-untracked docs paths (`docs/architecture/` modified in place, `docs/validation/CP5_REVISION_4_DESIGN_REVIEW_REPORT.md` created).

## 2. Preservation evidence

- No `git reset/clean/stash/checkout/discard/commit/push` performed.
- No unrelated files overwritten.
- Only the two allowed design artifacts changed/created.

## 3. Files modified / created

- **Modified:** `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`
- **Created:** `docs/validation/CP5_REVISION_4_DESIGN_REVIEW_REPORT.md`

No application code, Python modules, frontend, migrations, tests, infrastructure, configuration, or deployment files modified. No migration `0006` created.

## 4. SHA-256 hashes

- **Rev3 baseline (before Rev4):** `d265b989593cae2247b19c387627be5bfadd491bcf3f39e712bf8f64ba3873fb`
- **Rev4 result (after Rev4):** `2508c0e974491a3fc573224b53f0a58dda5cabe0597ac876e3f8e5f0d5ea2c84`

## 5. Evidence files inspected

- CP5: `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (complete Rev3, revised to Rev4).
- CP3/tenancy/RLS: `tenancy/db_context.py`, `tenancy/context.py`, `tenancy/authz.py`, `tenancy/service.py`, `migrations/versions/0004_tenancy.py`.
- CP4/security: `migrations/versions/0005_persistent_intelligence.py`, CP4 design/validation/security closure reports (referenced).
- Rate limiting/call sites: `core/ratelimit.py`, `core/ai_analyst.py`, `app.py`, `auth/rate_limit.py`.
- Current AI routes: `app.py` (`POST /api/ai/explain-domain`, `POST /api/ai/assistant`).

## 6. Findings A–F resolution

| Finding | Resolution | Doc sections | Classification |
|---|---|---|---|
| A. Idempotency cleanup can delete active pending reservations | Cleanup rewritten to join `ai_usage_events` and delete only terminal finalized safe rows. Preserves pending within active grace, stale-pending not yet classified, `provider_outcome_unknown`, `accounting_incomplete`, missing/quarantined events. Eligibility table, bounded full-key SQL, and lock-order/concurrency analysis added (reservation/cleanup/reconciliation). | §3.9.2, §10.1.1, §24-A | Design resolved; SQL plausibility reviewed; not executed/tested |
| B. Reconciliation incomplete state tuple | Added canonical 9-state tuple table and allowed transition table. Automated transitions specify complete tuple (`outcome, provider_outcome, accounting_state, failure_category, completed_at, finalized_at`). Stale reconciliation sets unknown/finalized/interrupted idempotently; never downgrades confirmed success; never overwrites finalized success/failure. Multi-process SKIP LOCKED/idempotent behavior documented. | §3.1, §5.3.1–§5.3.6, §24-B | Design resolved; SQL plausibility reviewed; not executed/tested |
| C. RLS write policies insufficiently restrictive/precise | Added table-by-table RLS/FORCE/policy matrix. Usage-event UPDATE owner-only; cross-user stale reconciliation via narrow definer `reconcile_stale_ai_usage_events`. Attempts insert only via parent event owned by current user in same org; UPDATE/DELETE denied. Counter direct member DML denied; writes via narrow definer `reserve_ai_request_quota`. Audit append-only. Shared app-role limitation explicitly stated; no broad bypass. | §10.1.0–§10.1.4, §10.3, §24-C | Design resolved; RLS design reviewed; not tested under app role |
| D. 15-minute windows not represented | Replaced `window_kind` with `window_seconds` fixed-window schema; PK `(scope,key_hash,window_seconds,window_start)`. Deterministic UTC bucket formula, upsert, zero-limit, Retry-After, cleanup SQL provided. Existing call-site inventory includes 900s LOGIN_ACCOUNT/IP and 60s/3600s limiters. Fixed-window (not sliding) semantics explicitly stated. | §3.7, §8.2, §24-D | Design resolved; SQL plausibility reviewed; not executed/tested |
| E. Personal-workspace tx integration unclear | Added explicit CP3 integration requirement: insert quota row before `set_organization_context(db, None)` in `create_personal_workspace`, after owner membership flush, same tx-local user/org context; shared-org same order. No CP3 code modified. | §7.1.1, §13, §24-E | Design resolved; not implemented/tested |
| F. Audit visibility inconsistency | Made consistent: owner/admin read quota+audit and org aggregate; member/viewer own usage + remaining quota; audit endpoint admin/owner. Matrix, endpoint list, and RLS matrix aligned. | §10.1.0, §11.2, §11.3, §24-F | Design resolved; not tested |

## 7. PostgreSQL 16 static analysis

| SQL pattern | PG16 compatibility | Keys/conflicts | Locking | Tx boundary | Concurrency | RLS interaction | Failure behavior |
|---|---|---|---|---|---|---|---|
| Idempotency reservation CTE §3.9.1 | Plausible | Unique `(org,user,hash)`; ON CONFLICT WHERE guards reuse | `FOR UPDATE OF r`, conflict row lock | Admission tx B | Concurrent reuse serialized; stale-pending mark idempotent | Tenant table FORCE RLS; requires org/user context | Rollback on quota denial leaves no reservation |
| Idempotency cleanup §10.1.1 | Plausible | Full unique key delete; join to usage event | `FOR UPDATE OF r SKIP LOCKED` on candidates | Short cleanup tx | SKIP LOCKED; preserves active/nonterminal/missing | Tenant-scoped, FORCE RLS | Preserve on uncertainty |
| Stale reconciliation §5.3.3 | Plausible | PK/row update by selected ids | `FOR UPDATE SKIP LOCKED` | Bounded tx | Two processes safe/idempotent | Cross-user writes require narrow definer or equivalent reviewed mechanism | No-op on finalized rows |
| Quota upsert §7.3 | Valid pattern | PK `(org,period_kind,period_start)` | ON CONFLICT row lock | Admission tx B | Final-unit contention serialized | Counter writes via narrow definer recommended | No row returned → deny |
| Rate-limit upsert/cleanup §8.2 | Valid pattern | PK `(scope,key_hash,window_seconds,window_start)` | ON CONFLICT/ SKIP LOCKED | Short tx | Concurrent workers safe | Global infra, no RLS | Fail closed on DB error |

**Not executed:** no SQL run against PostgreSQL in this review.

## 8. RLS and privilege analysis

- All CP5 tenant tables: ENABLE + FORCE RLS, app role non-owner/no BYPASSRLS.
- Shared app-role limitation explicitly stated: cannot distinguish trusted internal service code from arbitrary SQL by same role.
- Safest realistic MVP mechanisms defined: request-owner UPDATE for usage events; narrow definer `reconcile_stale_ai_usage_events` for cross-user stale reconciliation; narrow definer `reserve_ai_request_quota` for counter writes; append-only audit; attempt insert bound to parent event owner/org.
- Narrow definers are CP4-precedent-style (pinned search_path, bounded, audited, no generic bypass) - design only, not created.
- **Not tested under app role:** actual RLS policies/definers not implemented or executed.

## 9. Concurrency scenarios reviewed (static)

| Scenario | Design handling | Status |
|---|---|---|
| 1. Two requests same new idempotency key | Unique conflict; one inserts, other 409; reservation CTE/tx semantics | Design reviewed; not tested |
| 2. Two requests reusing same expired key | `FOR UPDATE OF r` + conflict WHERE; one wins, other 409; stale mark idempotent | Design reviewed; not tested |
| 3. Cleanup racing with reservation | Consistent lock order idempotency→usage event; SKIP LOCKED; cleanup preserves active pending | Design reviewed; not tested |
| 4. Cleanup racing with stale reconciliation | Cleanup reads status after lock; preserves unless finalized; reconciliation idempotent | Design reviewed; not tested |
| 5. Two requests competing for final quota unit | Conditional upsert row lock; one row returned | Design reviewed; not tested |
| 6. Two requests competing for final rate-limit unit | Conditional upsert row lock; window_seconds bucket | Design reviewed; not tested |
| 7. Two processes reconciling same stale event | `FOR UPDATE SKIP LOCKED` + idempotent predicates | Design reviewed; not tested |
| 8. Personal workspace creation + quota insertion under app-role RLS | CP3 tx order documented; owner membership before quota insert | Design reviewed; not tested |
| 9. Member attempting to update another member's usage event | Owner-only UPDATE policy; no client endpoint | Design reviewed; not tested |
| 10. Member attempting direct counter manipulation | Direct DML denied; narrow definer required | Design reviewed; not tested |
| 11. Attempt insertion against another tenant's usage event | Parent-event same-org+owner WITH CHECK | Design reviewed; not tested |

## 10. Remaining product decisions

- Authenticated org-scoped AI endpoints (breaking change), quota defaults/soft-hard boundaries.
- Role-based usage/quota/audit visibility; owner/admin quota mutation/audit.
- Fixed-window semantics (boundary burst trade-off) and fail-closed behavior.
- Idempotency: 409 no replay, 24h TTL default (proposed), optional key in MVP (proposed).
- Narrow definer inventory approval (`reserve_ai_request_quota`, `reconcile_stale_ai_usage_events`).
- Reconciliation operator runbook for unknown/incomplete accounting.
- Export/screenshot/rich-read concrete rate-limit thresholds.
- Multi-worker deployment wording and CP4 single-process boundary.
- Scope exclusions: no billing/subscriptions/Stripe, no Redis, no AI conversation/output persistence, no screenshot persistence, no CP6.

## 11. Remaining implementation-validation gates

- Real PostgreSQL 16 concurrency tests for §3.9.1 reservation, §10.1.1 cleanup, §5.3 reconciliation, quota/rate-limit contention (scenarios 1–7,11).
- Real app-role RLS tests for scenarios 8–10 and policy matrix enforcement.
- Security review of narrow definer functions before migration creation (scope, search_path, grants, audit).
- CP3 personal-workspace creation integration test with quota insert in same tx under RLS.
- Confirm fixed-window boundary behavior acceptable to product/security.

## 12. Explicit confirmations

- ✅ No implementation, migration, test, frontend, infrastructure, or application behavior changed.
- ✅ No Git destructive operation occurred.
- ✅ CP5 remains **DESIGN ONLY — PENDING APPROVAL**. No migration `0006`, no CP5 implementation, no CP6.

## 13. Final status

`CP5 DESIGN REVISION 4 — READY FOR OWNER REVIEW`

All six findings (A–F) are resolved in the design document with concrete SQL/policy/contract changes. Remaining items are product decisions and implementation-validation gates, not unresolved design blockers.