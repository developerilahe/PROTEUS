# CP5 Design Revision 6 — Targeted Remediation Report

**Date:** 2026-11-22  
**Status:** `READY FOR OWNER REVIEW`  
**Scope:** Design-only remediation of `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev5 → Rev6) for findings B1–B4, I1–I7. No CP5 implementation authorized or performed.

## 1. Revision baseline and hashes

- **Rev5 baseline SHA-256 (CP5 design doc):** `d2d224e5dd5d4a8b76554a924bdbf61fb9e48005dd2116d896bea56c04b6b677`
- **Rev6 result SHA-256 (CP5 design doc):** `085cb47b686ef74b8b4355d2f0f002897e31e6d49a01a4fc28f7ef050d37e1f6`
- **Rev6 report SHA-256:** to be recorded after file write (this report file).

## 2. Repository preservation / Git evidence

- **Branch:** `main`
- **HEAD:** `abc75a43046774f915daae53c1a357ded3681ad6` (unchanged)
- **Initial `git status --short` (before Rev6 edits):** pre-existing dirty tree preserved — 20 tracked modified files and existing untracked paths including `docs/architecture/`, `docs/validation/*`, `auth/`, `db/`, `migrations/`, `persistence/`, `tenancy/`, tests, frontend files. No destructive Git operations.
- **Final `git status --short`:** identical tracked modifications; untracked docs paths unchanged except this report created under already-untracked `docs/validation/`.
- **Preservation confirmation:** No `git reset/clean/stash/checkout/discard/commit/push`. No unrelated files overwritten. All pre-existing dirty files preserved.

## 3. Files inspected

- `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` (Rev5 baseline, revised to Rev6)
- `docs/validation/CP5_REVISION_5_DESIGN_REVIEW_REPORT.md`
- `tenancy/db_context.py`, `tenancy/context.py`, `tenancy/authz.py`, `tenancy/service.py`
- `migrations/versions/0004_tenancy.py`, `migrations/versions/0005_persistent_intelligence.py`
- `db/config.py`, `db/engine.py`
- `core/ratelimit.py`, `auth/rate_limit.py`, `app.py`, `core/ai_analyst.py`

## 4. Exact files modified/created

- **Modified:** `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md`
- **Created:** `docs/validation/CP5_REVISION_6_DESIGN_REVIEW_REPORT.md`

No other files changed.

## 5. Findings disposition

| Finding | Severity | Disposition | Exact design resolution | Section refs |
|---|---:|---|---|---|
| **B1** | Critical | Resolved in design | Added function-by-function privilege/RLS matrix for `reserve_ai_request_quota`, `reconcile_stale_ai_usage_events`, `cleanup_ai_idempotency_records`, optional `finalize_ai_usage_accounting`: dedicated `proteus_cp5_fn_owner` NOLOGIN NOBYPASSRLS not table owner, no BYPASSRLS assumption, FORCE RLS-aware narrow policies, schema/table/column privileges, REVOKE PUBLIC, least-privilege EXECUTE, input/context validation, bounded/audit/rollback behavior. Common definer requirements prohibit dynamic SQL, public trusted search_path, app-login ownership. | §10.3, §10.1.1, §10.1.2, §10.1.3, §14, §20 AC25, §22 B1 |
| **B2** | High | Resolved in design | Defined single canonical safe-reuse predicate T1-T5 inspecting complete tuple (`outcome, provider_outcome, accounting_state, failure_category, provider_started_at, finalized_at`). Reservation and cleanup use identical predicate/SQL checks. `abandoned_pre_provider` (T5) is consistently eligible in both; unknown/incomplete/pending/missing/quota_denied are never eligible. TTL alone never authorizes reuse. | §3.9.1, §3.9.2, §10.1.1, §20 AC22, §22 B2 |
| **B3** | High | Resolved in design | Selected Option B: narrow SECURITY DEFINER `cleanup_ai_idempotency_records(p_org_id,p_batch)`, org-scoped, bounded, `FOR UPDATE SKIP LOCKED`, canonical T1-T5 predicate, no cross-org scope. Option A rejected as operationally incomplete. RLS policy/EXECUTE model explicit; ordinary app role cannot delete other users' rows outside definer. | §10.1.1, §10.1.4, §10.3, §20 AC23, §22 B3 |
| **B4** | High | Resolved in design | Reconciled state model: attempt status includes `started` with lifecycle; `failure_category` includes `abandoned`; state 10 uses `abandoned_pre_provider/abandoned`; provider-start marker invariants explicit (confirmed success/failure started NOT NULL; refusal/not configured/abandoned-before-start NULL; unknown after started NOT NULL). Exact request ordering specified; pre-provider checks cannot commit provider-start marker. DB CHECK constraints specified. | §3.1, §3.8, §5.1 D, §5.2, §5.3.1-§5.3.2, §20 AC24, §22 B4 |
| **I1** | Medium | Resolved in design | Trusted schema/search_path hardened: `SET search_path = pg_catalog, proteus_app`; no `public` as trusted writable schema; public CREATE revoked/controlled; fully schema-qualified refs; no dynamic SQL; object-shadowing review requirement. | §10.3, §20 AC26, §22 I1 |
| **I2** | Medium | Resolved in design | `reserve_ai_request_quota` atomically validates and locks matching pending `ai_usage_events` row (same org/user/operation, expected initial pending state, not finalized/quota-denied, not already reserved) before counter increments. Added `quota_reserved_at` guard and stable error statuses; no partial increments. | §3.1, §7.3, §10.3, §20 AC27, §22 I2 |
| **I3** | Medium | Resolved in design | Added UTC/timestamptz convention: all persisted timestamps `timestamptz`; explicit UTC DB expressions for current time/day/month/window/reset/retry/cleanup/reconciliation; no session-timezone implicit conversion; non-UTC session timezone tests required. | §3.10, §20 AC28, §22 I3 |
| **I4** | Medium | Resolved in design | Defined logical request budget: max 2 attempts (1 primary+1 fallback), per-attempt timeout 30s proposed, total logical-request deadline covers fallback; reconciliation stale-provider timeout must be >= total logical-request deadline + grace. `provider_started_at` set once at first external I/O eligibility; active fallback not misclassified stale. | §5.2, §20 AC29, §22 I4 |
| **I5** | Medium | Resolved in design | Rate-limit SQL validates `window_seconds`/limit in CTE before bucket arithmetic; invalid/non-positive window yields `valid_window=false`, no upsert, fail-closed reject. Single-statement one-DB-timestamp design preserved. | §8.2, §20 AC30, §22 I5 |
| **I6** | Medium | Resolved in design | Added authoritative API authorization matrix: owner/admin/member may create AI requests; viewer own read-only, no create; unauth 401. Org aggregate/quota config/mod/audit restricted per matrix. Declared authoritative for API deps, service authz, RLS, frontend, tests. | §11.3, §11.4, §20 AC31, §22 I6 |
| **I7** | Medium | Resolved in design | Corrected exactly-once terminology: one usage event per admitted server-generated logical request; duplicate suppression only with valid idempotency key; no guaranteed dedup without key; no exactly-once external provider execution; unknown provider outcome preserved, never invented. | §17.2, §5.4, §20 AC32, §22 I7 |

## 6. SQL and RLS consistency review

- **Idempotency reservation/cleanup:** same T1-T5 canonical predicate in §3.9.1 and §10.1.1; both inspect full tuple; both preserve unknown/incomplete/pending/missing.
- **Cleanup execution model:** §10.1.1 Option B definer, §10.1.4 DELETE policy, §10.3 matrix are aligned. No contradiction with "own rows in same org app-role cleanup".
- **Rate-limit SQL:** single-statement CTE captures one `clock_timestamp()`; `window_seconds` validated before arithmetic (§8.2).
- **Quota reservation:** function contract requires DB-derived limits and pending-event binding (§7.3, §10.3, §3.1 `quota_reserved_at`).
- **Definer/RLS:** all named definers in §10.3 matrix; no BYPASSRLS assumption; FORCE RLS explicit. Safe RLS-compatible policy required; otherwise function deferred.
- **Static review only:** no SQL executed.

## 7. State-machine consistency review

- `failure_category` enum now includes `abandoned` (§3.1), matching state 10 (§5.3.1).
- Attempt status includes `started` (§3.8) and lifecycle defined (§3.8, §5.3.2).
- Provider-start marker invariants consistent across states 1-10 (§3.1, §5.3.1-§5.3.2, §3.1 constraints).
- Canonical idempotency tuples T1-T11 defined in §3.9.1; T1-T5 eligible for reuse/cleanup, others preserved.
- No contradictory "exactly-once" claim remains; I7 terminology applied.

## 8. Function privilege inventory

| Function | Owner | BYPASSRLS | RLS/FORCE | EXECUTE | Scope |
|---|---|---:|---|---|---|
| `reserve_ai_request_quota` | `proteus_cp5_fn_owner` NOLOGIN | No | Narrow policies under FORCE RLS | REVOKE PUBLIC; GRANT `proteus_app` | same org/user, matching pending request |
| `reconcile_stale_ai_usage_events` | `proteus_cp5_fn_owner` NOLOGIN | No | Narrow stale-predicate policies under FORCE RLS | REVOKE PUBLIC; GRANT maintenance/approved app path | one org, bounded batch, stale predicates only |
| `cleanup_ai_idempotency_records` | `proteus_cp5_fn_owner` NOLOGIN | No | Narrow T1-T5 policy under FORCE RLS | REVOKE PUBLIC; GRANT maintenance/approved app role | one org, bounded batch, canonical T1-T5 only |
| `finalize_ai_usage_accounting` (optional) | `proteus_cp5_fn_owner` NOLOGIN | No | Narrow same-request policies under FORCE RLS | REVOKE PUBLIC; GRANT `proteus_app` | same org/user/request, idempotent |

## 9. Cross-section consistency results

- Revision history updated to Rev6 (§1.1). 
- Acceptance criteria and findings resolution updated (§20-§22). 
- I6 matrix added (§11.4) and consistent with §11.3 narrative and §10.1.0.
- I3 convention added (§3.10). 
- 14 testing strategy includes B1/I2/I5/Rev6 scenarios. 
- No claims of executed PostgreSQL/RLS/concurrency/privilege tests.

## 10. Remaining technical blockers / implementation gates

- PostgreSQL 16 execution required for all new/changed SQL (reservation T1-T5, cleanup definer, quota reservation event binding/guard, rate-limit validated CTE, reconciliation predicates).
- FORCE RLS + non-owner app role + definer owner no-BYPASSRLS tests required for B1/B3 matrix.
- Security review of definer DDL/role/grants/search_path before migration.
- Maintenance identity decision (Option 1 preferred) and operational runbook for reconciliation/cleanup/unknown states.
- `quota_reserved_at`/idempotency guard semantics must be validated with concurrent admission transactions.

## 11. Remaining product-owner decisions

- Definer owner role and maintenance identity approval.
- `finalize_ai_usage_accounting` MVP scope.
- Idempotency TTL/key optionality (24h default, optional key proposed).
- Logical request timeout values (30s/2 attempts/reconciliation deadline proposed).
- Quota defaults, role visibility/mutation/audit, fixed-window trade-off, fail-closed behavior.
- Scope exclusions unchanged (no billing/Stripe/Redis/AI persistence/screenshot persistence/CP6).

## 12. Explicit statements

- PostgreSQL execution, concurrency testing, RLS testing, and privilege testing were **NOT** performed.
- CP5 implementation was **NOT** authorized or performed. No migration `0006`, no application/frontend/test/infra/config changes, no Git destructive operations.