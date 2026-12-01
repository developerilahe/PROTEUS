# PROTEUS — CP5 AI Usage, Quotas, Shared Rate Limiting, and API Hardening — Architecture

**Date:** 2026-11-23
**Status:** **DESIGN ONLY — PENDING OWNER APPROVAL.** No CP5 code, migration, table, infrastructure, or frontend change has been made.
**Baseline:** `main` @ `bc245cd06d1a372671845616279dc95bcb2e400f`; migration head `0005_persistent_intelligence`; PostgreSQL 16, SQLAlchemy async 2.x, Alembic.
**Companion:** detailed contracts, SQL, matrices, roadmap, and gates live in [`CP5_IMPLEMENTATION_SPEC.md`](CP5_IMPLEMENTATION_SPEC.md) (cited below as *Spec §n*; section numbers match the pre-consolidation design). Review history lives in `docs/validation/`.

## Revision history (concise)

| Revision | Date | Outcome | Record |
|---|---|---|---|
| Rev 1–5 | 2026-11-22 | Initial design; atomic idempotency; reconciliation/state model; definer/cleanup security; strict reuse allowlist | `docs/validation/CP5_REVISION_3/4/5_*` |
| Rev 6 | 2026-11-22 | Canonical T-tuple predicate, definer matrix, UTC typing, deadline, window validation, authz matrix, exactly-once terminology | `CP5_REVISION_6_DESIGN_REVIEW_REPORT.md` |
| Rev 7 | 2026-11-23 | Attempt lifecycle, canonical 11-state table (state 11), strict expiry, per-domain owners, search_path, guarded denominator, timing budget, pricing as-of, partial tokens, derived-only MVP accounting, best-effort denial persistence | `CP5_REVISION_7_DESIGN_REVIEW_REPORT.md`, `CP5_REVISION_7_CHANGE_LEDGER.md` |
| Rev 8 | 2026-11-23 | Fixed unreachable reuse path in reservation SQL; transaction-level reservation with write-time revalidation; 20-case concurrency matrix | `CP5_REVISION_8_DESIGN_REVIEW_REPORT.md` |
| Final closure | 2026-11-23 | Repository-evidence audit; resolved A–J closure issues (roles/schema naming, maintenance identity, rate-limit definers + multi-tier atomicity, config contract, retry/lock rules, terminal immutability, recovery evidence, observability); documentation split into architecture + implementation spec; roadmap CP5.1–5.8 | `CP5_FINAL_IMPLEMENTATION_READINESS_REPORT.md`, `CP5_FINAL_CHANGE_LEDGER.md` |
| Final clarification | 2026-11-23 | Resolved 7 pre-approval issues: operator-recovery definer under FORCE RLS (`proteus_operator`, audited, no BYPASSRLS); quota-definer membership visibility verified against 0004 policies; idempotency no-FK ordering decision; CREATEROLE bootstrap provisioning separated from Alembic; RLS-vs-function-SQL enforcement layers; emergency rate-limit mode defined; HMAC length-vs-entropy corrected; key format, creation roles, downgrade data loss, gates updated | `CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md` |

---

## 1. Purpose and scope

CP5 adds: AI usage ledger and accounting; organization quotas (org day/month, user day) with per-user visibility; PostgreSQL-backed shared fixed-window rate limiting; idempotency and concurrency safety for AI requests; API hardening; frontend quota/rate visibility; operational recovery and observability.

**Excluded:** Redis, Stripe/payments/billing, new infrastructure, CP6, AI conversation/output persistence, screenshot persistence, full multi-worker scan execution (Spec §18).

**Verified repository baseline (evidence, not assumptions):**

| Fact | Evidence |
|---|---|
| AI routes are public; process-local IP limiter only; sanitized 422/429/503/502 mapping | `app.py:1051–1096`, `core/ai_analyst.py` |
| Provider timeout default 30 s; primary + fallback model; no `usageMetadata` parsing today | `core/ai_analyst.py` (`DEFAULT_TIMEOUT_SECONDS`, `_generate_once`, fallback) |
| Frontend AI aborts at 28 s; no automatic retry loop | `frontend/src/components/DomainAiPanel.tsx:97–104`, `FloatingAiAssistant.tsx:166–173` |
| Roles: `proteus_owner` (LOGIN, owns DB/schema `public`, only CREATE holder) and `proteus_app` (LOGIN, default DML on new tables); no separate app schema | `deploy/dev/init/01_roles.sh:16–30` |
| Membership roles `owner/admin/member/viewer`; org kinds `personal/shared` | `db/models.py:183–232` |
| Transaction-local tenant context via `set_config(..., true)`; org creation inserts org → owner membership → clears context in one tx | `tenancy/db_context.py`, `tenancy/service.py` |
| CSRF + trusted-Origin dependencies exist and are reusable | `auth/deps.py` (`require_csrf`, `require_trusted_origin`) |
| Process-local sliding-window limiter (deque+lock), single-worker assumption | `core/ratelimit.py` |
| No telemetry library; stdlib logging only | repository grep (no prometheus/structlog/otel) |
| Migration chain 0001→0005; no quota/usage/pricing/limiter tables yet | `migrations/versions/*` |
| No `statement_timeout` configured on the app engine (connect timeout only) | `db/engine.py:55` |

## 2. Architecture and component boundaries

```
Browser (authenticated, active org, CSRF)
  ▼
FastAPI AI route ── auth + membership + CSRF/Origin (existing deps)
  │ shared rate limiter: one short multi-tier tx (Spec §8.6)
  │ admission tx B: idempotency reservation → usage event → quota definer (Spec §27.1)
  ▼
Provider adapter (Gemini today) ── marker+attempt tx commits BEFORE any provider I/O
  ▼
finalization tx: attempt terminal rows + event terminal tuple (Spec §28.2)
  ▼
response (existing shape) + quota/rate headers
```

PostgreSQL is the only shared coordination store. No new service. Maintenance (reconciliation, cleanup) runs under a dedicated `proteus_maint` identity, never in request handlers (Spec §10.3).

## 3. Data model overview

Tenant tables (ENABLE+FORCE RLS): `ai_usage_events` (one row per logical request; no prompts/output), `ai_provider_attempts` (one row per attempt; composite FK `(usage_event_id, organization_id)`), `organization_ai_quotas` (one row per org, PK), `organization_usage_counters` / `user_usage_counters` (period rows; only `requests` mutated in MVP), `ai_quota_audit_events` (append-only), `ai_idempotency_records` (hashed client key, TTL). Global/reference: `rate_limit_counters` (HMAC keys, no RLS, definer-only access), `ai_plan_templates`, `ai_model_prices` (versioned, as-of attempt start). Full columns, constraints, and indexes: Spec §3.

## 4. Usage lifecycle and state machine

One canonical 11-state table (Spec §5.3.1) governs every event: admitted → provider-started (durable marker) → succeeded / failed / accounting_incomplete / provider_outcome_unknown, plus pre-provider terminals (refused_input, not_configured, quota_denied, abandoned_pre_provider, and state 11 persistence-failure). Invariants:

- Provider I/O never starts before the marker+attempt transaction commits.
- `provider_started_at` is set iff a provider call may have occurred; never inferred.
- Unknown outcomes stay unknown without durable committed attempt evidence; reconciliation only classifies stale states 1→10 and 2→6.
- Terminal rows are **immutable for runtime roles** (RLS-enforced; FORCE RLS applies to the table owner too). Reclassification/recovery exists only through the audited operator-recovery definer (`proteus_operator` identity, narrow state-4/6 policy, durable evidence required; Spec §28.4) — distinct from automatic reconciliation.
- Tokens/cost are provider-reported only; partial data is `partial`, never invented; MVP aggregates are derived from attempts, not maintained counters (Spec §6.3, §7.3).

## 5. Admission and quota workflows

Single admission transaction (Spec §27.1): idempotency reservation (if key supplied) → event insert → `reserve_ai_request_quota` (DB-derived limits; fixed counter lock order; event-bound `quota_reserved_at` guard). **Any failure rolls back everything** — no partial counters, no orphan events, no committed reservation. Provider is called only after COMMIT with `reserved=true`. Quota denial: rollback, then a **separate best-effort** transaction records a `quota_denied` event; its failure is metric-observable and is not a ledger-completeness guarantee (Spec §5.1). Quota rows are initialized atomically inside existing org-creation transactions (personal and shared), after owner-membership insert, before context clear (Spec §7.1.1).

## 6. Idempotency behavior

Optional client `Idempotency-Key` (product decision pending; format: 8–128 printable ASCII chars, random UUIDv4 recommended, stored only as an org/user-scoped SHA-256 hash; Spec §3.9). Reservation is a transaction-level algorithm (Spec §3.9.1): lock the key row; insert new keys with `ON CONFLICT DO NOTHING`; on conflict or existing row, revalidate **at write time** strict expiry (`expires_at < clock_timestamp()`; equality is active), linked-event existence/org, and the exact T1–T6 terminal allowlist; replace atomically; anything else preserves the record and returns 409. `reserved=true` only from a RETURNING row, recognized only after COMMIT. Bounded retries (≤3 total) on `40001`/`40P01`, each a fresh complete transaction (Spec §27.3). Cleanup uses the identical predicate under `proteus_maint`, locks idempotency rows first (SKIP LOCKED), and can never delete a reservation being successfully reused (Spec §3.9.2). No exactly-once provider execution is promised; duplicates without a key are new logical requests.

## 7. Rate-limiting architecture

PostgreSQL fixed-window counters (not sliding; boundary burst up to 2× accepted trade-off). One statement captures one DB timestamp; the window denominator is structurally guarded (`CASE WHEN window_seconds > 0`), invalid windows fail closed with no write (Spec §8.2). **All tiers (ip → user → org → operation) are consumed in one short transaction; any rejection rolls back all tiers** (Spec §8.6). App role has no direct counter DML: `consume_rate_limit` (app) and `cleanup_rate_limit_counters` (maint) definers only. Keys are HMAC-SHA256 with a dedicated env secret — pseudonymous, not anonymized; rotation resets bucket identity (old buckets expire naturally). Client IP is `request.client.host`; untrusted forwarded headers are ignored. DB failure → fail closed (503); no automatic process-local fallback. A separate owner-authorized, audited emergency local mode exists for the rate-limit layer only (flag + restart + gauge; Spec §8.4). Existing call-site limits are preserved (Spec §8.2 inventory).

## 8. Security and tenancy model

- FORCE RLS on all tenant tables; `proteus_app` is non-owner, NOBYPASSRLS, no CREATE. Trusted schema is the existing controlled `public` (CREATE owner-only, verified); definers use `search_path=pg_catalog, public`, schema-qualified bodies, no dynamic SQL.
- Five NOLOGIN NOBYPASSRLS function-owner roles split privilege domains (quota / idempotency / reconciliation / rate-limit / recovery). SECURITY DEFINER never assumed to bypass RLS; explicit owner policies authorize exactly the predefined operations. Enforcement is layered honestly: RLS policies enforce row/context predicates; parameter-dependent rules (staleness, T1–T6, evidence) are function-SQL guarantees (Spec §10.1.5).
- Two execution identities beyond the app: `proteus_maint` (maintenance definers only) and `proteus_operator` (recovery definer only). Roles are provisioned by a privileged bootstrap separate from Alembic, because `proteus_owner` has no CREATEROLE (Spec §13.1).
- Two function categories: **tenant-scoped** (app-callable, full user/org/membership validation) and **maintenance** (`proteus_maint`-only EXECUTE, identity-validated, per-org bounded, no arbitrary scope). Full matrix: Spec §10.3.
- Migration explicitly REVOKEs CP1 default-privilege DML where direct access is forbidden (Spec §13).
- Threat model: Spec §16.

## 9. API and frontend behavior

AI endpoints become authenticated + org-scoped + CSRF/Origin (breaking change, owner-approved); creation permitted for active owner/admin/member, viewer denied 403. Existing request/response shapes, refusal behavior, and sanitization preserved. New read endpoints (`/api/ai/quota`, `/api/ai/usage`) and owner/admin quota/usage/audit endpoints follow the role visibility matrix (member/viewer: own usage only; admin/owner: org aggregates/config/audit) — consistent with CP3 roles verified in `db/models.py`. Errors: 401/403/404 (uniform cross-tenant)/409 (idempotency)/429 (quota/rate, with `Retry-After` + headers)/503 (fail closed). Frontend: sign-in gating, quota line, error guidance; **new logical submission → new idempotency key; retry of the same submission → same key**; 28 s abort stays aligned with the configuration contract. Hardening matrix and endpoint contracts: Spec §9, §11, §12.

## 10. Migration and deployment strategy

Migration `0006_ai_usage_quotas_rate_limits` (down_revision `0005`), design only: privileged bootstrap provisions roles/memberships (Spec §13.1), then tables/constraints/indexes → definers + ownership transfers → explicit REVOKEs → seeds → idempotent quota backfill (exactly one row per existing org) → RLS/policies/grants. Downgrade drops only CP5 objects and **permanently deletes all CP5 usage/quota/audit/idempotency/rate-limit data** (backup required). Runtime integration inserts quota rows inside existing CP3 org-creation transactions. Details: Spec §13. Deployment: PostgreSQL only; pool review; bounded cleanup; maintenance sessions set `statement_timeout`/`idle_in_transaction_session_timeout` (app timeouts never prove DB work stopped); fail closed on DB outage, static content unaffected (Spec §15).

## 11. Operational considerations

- **Configuration contract (Spec §26):** one coherent budget validated at startup — `attempts × attempt_timeout + overhead < frontend_abort`; deadline derived; reconciliation threshold = deadline + grace; TTL ≥ deadline + grace + margin. Invalid combinations reject startup; no silent adjustment. Defaults: 2 × 12 s + 2 s = 26 s < 28 s; grace 120 s; TTL 24 h.
- **Recovery:** idempotent bounded reconciliation; crash-point semantics and durable-evidence rules (Spec §28); operator runbook required for unknown/incomplete states.
- **Observability (Spec §29):** low-cardinality metrics only (operation/outcome/failure_category/provider/http_status/environment); identifiers only in access-controlled structured logs; HTTP-denial vs persisted-denial vs persistence-failure counters are distinct series.

## 12. Implementation acceptance criteria and roadmap

Roadmap CP5.1–CP5.8 (schema → ledger → quotas → idempotency → rate limiting → API → frontend → integration/security/regression), each an independent change preserving CP1–CP4: **Spec §30**. Measurable implementation gates G1–G26 (database/tenancy, quotas, idempotency, rate limiting, provider accounting, API/frontend, security, operations): **Spec §31**. None are executed or claimed passed in this design task.

### Owner approval checklist (decisions required at approval)

- [ ] Approve role model: privileged bootstrap (§13.1), `proteus_maint` + `proteus_operator` + five NOLOGIN definer owners; trusted `public` schema policy.
- [ ] Approve operator-recovery mechanism and audit retention (§28.4); emergency rate-limit mode policy (§8.4).
- [ ] Approve breaking AI auth/org change; quota defaults and role visibility.
- [ ] Approve timeout retune (12 s/attempt) and configuration contract.
- [ ] Approve idempotency key optionality, 24 h TTL, 409 no-replay semantics.
- [ ] Approve fixed-window trade-off, multi-tier rollback policy, fail-closed behavior.
- [ ] Confirm MVP derived-only token/cost accounting (phase 2 deferred).
- [ ] Approve roadmap and gates; implementation starts only after this approval.

**Awaiting explicit owner approval. No CP5 implementation is authorized by this document.**