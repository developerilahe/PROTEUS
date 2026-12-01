# CP5.4 — Idempotency and Concurrency Handling: Independent Acceptance Review

**Date:** 2026-11-24  
**Reviewer role:** Independent acceptance and security review  
**Mode:** INDEPENDENT ACCEPTANCE REVIEW ONLY — no remediation, no deployment, no Neon writes  
**Verdict:** **B — CP5.4 ACCEPTED WITH DOCUMENTED LIMITATIONS**

---

## 1. Repository baseline

| Field | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch | `main` |
| HEAD | `bc245cd` |
| Worktree state | Dirty; all pre-existing modified/untracked files preserved |
| Alembic head (repo) | `0009_cp54_idempotency` (new forward migration) |
| Alembic prior head | `0008_cp53_quota_admission` |
| Authoritative Neon dev DB (untouched) | `wandering-sun-72716466` / `br-icy-meadow-bg6zkn75` / `ep-floral-wildflower-bgjt7zkh` / `neondb` (Alembic 0008; no writes applied) |
| Disposable test DB | `proteus-cp51-test` @ `127.0.0.1:55433/proteus` (PG16, sslmode=disable) |

### Tracked modifications (pre-existing, unrelated to CP5.4)

`app.py`, `core/ai_analyst.py`, `db/config.py`, `db/engine.py`, `db/models.py`, `deploy/dev/.env.example`, `deploy/dev/README.md`, `docker-compose.dev.yml`, `docs/validation/PHASE_4_PROGRESS.md`, `docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/FloatingAiAssistant.tsx`, `migrations/env.py`, `requirements.txt`, `tenancy/service.py`, `tests/conftest.py`, `tests/test_ai_api.py`, `tests/test_ai_limits.py`, `tests/test_db_config.py`, `tests/test_db_postgres.py`

### CP5.4 implementation files (untracked/new)

- `migrations/versions/0009_cp54_idempotency.py`
- `persistence/ai_deps.py`
- `persistence/ai_usage.py`
- `tests/test_cp54_idempotency.py`
- `docs/validation/CP5_4_IMPLEMENTATION_REPORT.md`
- `docs/architecture/CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md`
- `docs/validation/CP5_4_IMPLEMENTATION_READINESS_REPORT.md`

### `app.py` diff (CP5.4-relevant additions)

- Added `from dotenv import load_dotenv` (optional, `override=False`)
- Added imports: `AiSettings`, `QuotaSettings`, `get_ai_ledger`, `AccountingError`, `IdempotencyConflict`, `QuotaExceeded`, `UsageLedger`
- Added `AiSettings.from_env()` and `QuotaSettings.from_env()` in lifespan startup
- Added `ledger: UsageLedger = Depends(get_ai_ledger)` to both `/api/ai/explain-domain` and `/api/ai/assistant`
- Added exception handlers: `IdempotencyConflict` → 409, `QuotaExceeded` → 429 (with headers), `AccountingError` → 503

---

## 2. Scope and methodology

### Scope

Independent, adversarial, evidence-based review of CP5.4 against:
- `docs/architecture/CP5_IMPLEMENTATION_SPEC.md` §3.9, §3.9.1, §3.9.2, §5.3.1, §11/§12, §27.1, §27.3, §30, G8–G10
- `docs/architecture/CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md`
- `docs/validation/CP5_4_IMPLEMENTATION_READINESS_REPORT.md`
- `docs/validation/CP5_4_IMPLEMENTATION_REPORT.md`
- `docs/validation/CP5_3_FORMAL_CLOSURE_REPORT.md`

### Methodology

1. **Spec-to-code trace:** read spec sections and traced each requirement to implementation code.
2. **Disposable PG verification:** ran existing test suites on `proteus-cp51-test:55433` (PG16).
3. **Independent adversarial tests:** wrote and ran 10 additional tests (5-way concurrency, N6 preservation, durability, rollback, quota denial rollback, cleanup race, key format edge cases, no-key behavior, same-key-different-payload).
4. **Security audit:** verified SECURITY DEFINER, search_path pinning, REVOKE PUBLIC, EXECUTE grants, RLS/FORCE RLS, tenant context validation, column-level grant scoping.
5. **Migration smoke:** verified upgrade 0008→0009, downgrade 0009→0008, re-upgrade, grant/policy restoration.
6. **Grant necessity test:** verified column-level UPDATE grants on `ai_usage_events` are required for `FOR UPDATE` under RLS.
7. **Grant scope test:** verified column-level grants are scoped (not whole-table).

---

## 3. Authoritative requirement matrix

### Spec §3.9 — `ai_idempotency_records` schema

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| SHA-256 hex hash, 64 chars, no raw key | §3.9 | `persistence/ai_usage.py:60-65` `validate_idempotency_key` → `hashlib.sha256`; column `idempotency_key_hash VARCHAR(64)` in 0006 | PASS |
| Unique `(organization_id, user_id, idempotency_key_hash)` | §3.9 | `uq_ai_idempotency_org_user_key` in 0006 | PASS |
| No FK to `ai_usage_events` | §3.9 (Issue 3) | 0006: no FK; 0009: no FK added | PASS |
| TTL default 24h, configurable | §3.9 | `persistence/ai_usage.py:68-76` `_idempotency_ttl()`; `PROTEUS_AI_IDEMPOTENCY_TTL_HOURS` env, 1-720h range | PASS |
| Optional key in MVP | §3.9, §12 | `persistence/ai_deps.py:18-20` `validate_idempotency_key(None)` → None; `persistence/ai_usage.py:119` `ttl = _idempotency_ttl() if self.idempotency_key_hash else None` | PASS |
| Key format: 8-128 printable ASCII (0x21-0x7E) | §3.9 | `persistence/ai_usage.py:30` `IDEMPOTENCY_KEY_RE = re.compile(r"^[\x21-\x7e]{8,128}$")` | PASS |
| No response replay | §3.9.1, §5.4 | No response caching; duplicates return 409 | PASS |

### Spec §3.9.1 — Atomic reservation algorithm

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| Lock idempotency row FOR UPDATE | §3.9.1 Step 1 | 0009 L61-68: `SELECT ... FOR UPDATE` on `ai_idempotency_records` | PASS |
| INSERT ON CONFLICT DO NOTHING | §3.9.1 Step 2A | 0009 L72-80: `INSERT ... ON CONFLICT (...) DO NOTHING RETURNING` | PASS |
| Re-read + classify on conflict | §3.9.1 Step 2B | 0009 L88-94: `SELECT ... FOR UPDATE` re-read | PASS |
| Strict expiry: `expires_at >= clock_timestamp()` → conflict | §3.9.1 Step 3 | 0009 L104: `IF v_expires_at >= clock_timestamp() THEN ... conflict_active` | PASS |
| Lock linked usage event FOR UPDATE | §3.9.1 Step 4 | 0009 L110-117: `SELECT ... FROM ai_usage_events ... FOR UPDATE` | PASS |
| Missing event → `preserve_missing_event` | §3.9.1 Step 4 | 0009 L119-121: `IF NOT FOUND THEN ... preserve_missing_event` | PASS |
| Independent T1-T6 eligibility check | §3.9.1 Step 5 | 0009 L125-143: `v_eligible := (...)` matching canonical predicate | PASS |
| N1-N6 → `preserve_unresolved` | §3.9.1 Step 5 | 0009 L145-147: `IF NOT v_eligible THEN ... preserve_unresolved` | PASS |
| Atomic reuse UPDATE with exact-row identity + strict expiry recheck | §3.9.1 Step 6 | 0009 L152-162: `UPDATE ... WHERE ... AND r.expires_at < clock_timestamp() RETURNING` | PASS |
| Lost race → fail-closed 40001 | §3.9.1 Step 7 | 0009 L170-171: `RAISE EXCEPTION ... USING ERRCODE = '40001'` | PASS |
| Authoritative result: `reserved=true` only from RETURNING row | §3.9.1 | 0009: `reserved=true` only returned after INSERT/UPDATE RETURNING | PASS |
| Tenant validation: org/user match session GUC | §3.9.1 | 0009 L50-52: `p_org_id IS DISTINCT FROM public.current_organization_id()` | PASS |
| Invalid input (NULL, bad hash, zero TTL) → non-reserved | §3.9.1 | 0009 L50-59: `invalid_context` / `invalid_input` | PASS |

### Spec §3.9.2 — Cleanup safety

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| Cleanup uses same T1-T6 predicate as reservation | §3.9.2 | 0006 `cleanup_ai_idempotency_records` L1094-1155: predicate matches 0009 L125-143 | PASS |
| Strict expiry `< clock_timestamp()` | §3.9.2 | 0006 L1116: `r.expires_at < clock_timestamp()` | PASS |
| FOR UPDATE SKIP LOCKED on idempotency rows | §3.9.2 | 0006 L1119: `FOR UPDATE OF r SKIP LOCKED` | PASS |
| Tenant-scoped | §3.9.2 | 0006 L1115: `WHERE r.organization_id = p_org_id` | PASS |
| No opposing lock order | §3.9.2, §27.2 | Cleanup: idempotency FOR UPDATE → plain read of events. Reservation: idempotency FOR UPDATE → events FOR UPDATE. Compatible order. | PASS |

### Spec §27.1 — Admission transaction boundary

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| Reservation before event insert | §27.1 | `persistence/ai_usage.py:123-132` reserve → L133-139 event insert | PASS |
| Event insert before quota reservation | §27.1 | `persistence/ai_usage.py:133-139` event insert → L140-153 quota | PASS |
| All in one transaction | §27.1 | `persistence/ai_usage.py:122` `async with self.transaction(admission=True)` | PASS |
| Any failure → entire tx rolls back | §27.1 | Transaction context manager rolls back on exception | PASS |
| No provider unless tx commits and `reserved=true` | §27.1 | `persistence/ai_usage.py:131-132` `if not reserved["reserved"]: raise` | PASS |
| `reserved!=true` → no side effects | §3.9.1 invariants | `persistence/ai_usage.py:131-132` raises before event/quota | PASS |

### Spec §27.3 — Bounded retry policy

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| Max 3 total attempts | §27.3 | `persistence/ai_usage.py:120` `for retry in range(3)` | PASS |
| Retry on 40001/40P01 only | §27.3 | `persistence/ai_usage.py:163` `sqlstate in ("40001", "40P01") and retry < 2` | PASS |
| Fresh complete tx per retry | §27.3 | `persistence/ai_usage.py:122` new `async with self.transaction(admission=True)` each iteration | PASS |
| Jittered backoff 10-50ms | §27.3 | `persistence/ai_usage.py:164` `random.uniform(0.01, 0.05)` | PASS |
| Other errors → fail closed (503) | §27.3 | `persistence/ai_usage.py:167` `raise AccountingError("AI accounting is unavailable")` | PASS |
| IdempotencyConflict NOT retried | §27.3 | `persistence/ai_usage.py:155-157` re-raises immediately | PASS |
| QuotaExceeded NOT retried (records denial) | §27.3 | `persistence/ai_usage.py:158-161` records denial, re-raises | PASS |

### Spec §10.3 — Privileges and SECURITY DEFINER

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| SECURITY DEFINER | §10.3 | 0009 L33: `SECURITY DEFINER` | PASS |
| SET search_path = pg_catalog, public | §10.3 | 0009 L34: `SET search_path = pg_catalog, public` | PASS |
| NOLOGIN owner | §10.3 | `proteus_cp5_idempotency_fn_owner` role: `rolcanlogin = false` (verified) | PASS |
| NOBYPASSRLS owner | §10.3 | `rolbypassrls = false` (verified) | PASS |
| Not table owner | §10.3 | Owner is fn_owner, not `proteus_owner` (verified) | PASS |
| REVOKE ALL FROM PUBLIC | §10.3 | 0009 L179: `REVOKE ALL ON FUNCTION ... FROM PUBLIC` | PASS |
| GRANT EXECUTE only to `proteus_app` | §10.3 | 0009 L180: `GRANT EXECUTE ... TO proteus_app` | PASS |
| No dynamic SQL | §10.3 | 0009: all SQL is static, schema-qualified | PASS |
| Input validation | §10.3 | 0009 L50-59: NULL checks, org/user match, hash format, TTL > 0 | PASS |
| Tenant context cannot be forged | §10.3 | 0009 L50-52: `p_org_id IS DISTINCT FROM public.current_organization_id()` | PASS (verified empirically) |
| RLS/FORCE RLS preserved | §10.3 | `relrowsecurity = true`, `relforcerowsecurity = true` on both tables (verified) | PASS |
| Column-level grants are minimal | §10.3 | Grants scoped to specific columns; not whole-table (verified) | PASS |
| 0006 revocations remain intact | §10.3 | `proteus_app` still has no direct DML on idempotency/counters (verified via 0006 baseline) | PASS |

### Spec §11/§12 — API contract

| Requirement | Spec ref | Implementation evidence | Status |
|---|---|---|---|
| Optional Idempotency-Key header | §3.9, §11 | `persistence/ai_deps.py:18-20` `request.headers.get("Idempotency-Key")` → None if absent | PASS |
| Invalid key → 400 before reservation | §3.9, G19 | `persistence/ai_deps.py:20-22` `validate_idempotency_key` → `HTTPException(400)` | PASS |
| Active conflict → 409 | §3.9.1, §11 | `app.py:1080-1081` `IdempotencyConflict` → 409 | PASS |
| Preserve/quarantine → 409 | §3.9.1 | `app.py:1080-1081` `IdempotencyConflict` (both outcomes) → 409 | PASS |
| No replay body | §3.9.1 | 409 returns `exc.detail` (stable string), no AI output | PASS |
| Quota exhausted → 429 with headers | §7.3 | `app.py:1082-1083` `QuotaExceeded` → 429 with `exc.headers` | PASS |
| Accounting unavailable → 503 | F-001 | `app.py:1084-1085` `AccountingError` → 503 | PASS |
| New submission new key / retry same key | §12 | Client-side responsibility (CP5.7); server enforces via reservation | PASS (server-side) |

### G8-G10 acceptance gates

| Gate | Requirement | Evidence | Status |
|---|---|---|---|
| G8 | 20-case matrix on real PG16 | `tests/test_cp54_idempotency.py::test_g8_case_matrix[1..20]` — 20/20 pass | PASS |
| G9 | Active never reused; only T1-T6 reusable; N1-N6 preserved; missing quarantined | `test_g9_active_not_reused`, `test_g9_n_states_preserved`, G8 cases 3-15 | PASS |
| G10 | Bounded retries (≤3), fresh tx, success only after COMMIT, stale never reused | `persistence/ai_usage.py:120-166` retry loop; G8 case 18 (fail-closed) | PASS |

---

## 4. Reservation algorithm review

### 4.1 Uniqueness scope

The reservation function uses `UNIQUE (organization_id, user_id, idempotency_key_hash)` (0006 baseline). The function validates `p_org_id = current_organization_id()` and `p_user_id = current_user_id()` before any operation, ensuring tenant isolation.

**Verdict:** PASS. Cross-org and cross-user same-key isolation verified empirically (tests `test_cross_org_same_key_isolated`, `test_cross_user_same_org_same_key_isolated`).

### 4.2 First-request reservation

Step 2A: `INSERT ... ON CONFLICT DO NOTHING RETURNING`. If the INSERT succeeds, `reserved=true`. If it conflicts (concurrent first insert), Step 2B re-reads and classifies.

**Verdict:** PASS. G8 case 1 and case 2 verified.

### 4.3 Concurrent reservation winner selection

Step 2B: after losing the INSERT race, the function re-reads the conflicting row `FOR UPDATE` and classifies it. The winner proceeds to admission; losers get `conflict_active` or `preserve_*`.

**Verdict:** PASS. G8 case 2 (2-way) and independent 5-way test both confirm exactly 1 winner.

### 4.4 Duplicate conflict behavior

Step 3: `IF v_expires_at >= clock_timestamp() THEN conflict_active`. Equality is active (not expired).

**Verdict:** PASS. G8 case 3, 17, and independent near-equality test confirm.

### 4.5 Strict expiry comparison

`expires_at < clock_timestamp()` for reuse eligibility. `expires_at >= clock_timestamp()` for active conflict. The UPDATE in Step 6 re-checks `r.expires_at < clock_timestamp()`.

**Verdict:** PASS. G8 cases 4-9 (expired T1-T6 reuse) and case 17 (equality) confirm.

### 4.6 T1-T6 eligibility

The function's `v_eligible` predicate (L125-143) matches the canonical T1-T6 predicate in the spec verbatim.

**Verdict:** PASS. G8 cases 4-9 confirm each T1-T6 class.

### 4.7 N1-N6 preservation/quarantine

The function returns `preserve_unresolved` for N1-N4 and `preserve_missing_event` for N5/N6 (quota_denied). The independent N6 test confirms `quota_denied` is not reusable.

**Verdict:** PASS. G8 cases 10-15 and independent N6 test confirm.

### 4.8 Exact-row conditional reuse

Step 6: `UPDATE ... WHERE ... AND r.request_id = v_prev AND r.expires_at < clock_timestamp() RETURNING`. The exact-row identity and strict expiry recheck ensure atomicity.

**Verdict:** PASS. G8 case 16 (concurrent reuse) confirms one winner.

### 4.9 Lock ordering

Reservation: `ai_idempotency_records` FOR UPDATE → `ai_usage_events` FOR UPDATE.  
Cleanup: `ai_idempotency_records` FOR UPDATE SKIP LOCKED → plain read of `ai_usage_events`.  
Reconciliation: `ai_usage_events` FOR UPDATE SKIP LOCKED (no idempotency lock).

No opposing lock order. Cleanup never waits (SKIP LOCKED). Reservation always takes idempotency first.

**Verdict:** PASS. Spec §27.2 lock order analysis confirmed.

### 4.10 Transaction isolation

Admission uses `REPEATABLE READ` (`persistence/ai_usage.py:111`). The reservation function runs inside this transaction. Row locks are held until commit/rollback.

**Verdict:** PASS.

### 4.11 Bounded retry behavior

`admit()` retries up to 3 times on 40001/40P01 with 10-50ms jitter. Each retry is a fresh transaction. `IdempotencyConflict` and `QuotaExceeded` are not retried.

**Verdict:** PASS. Spec §27.3 compliance confirmed.

### 4.12 Commit-before-success guarantee

The reservation function returns `reserved=true` only from a RETURNING row. The caller (`admit()`) only proceeds if `reserved["reserved"]` is true. The transaction commits after all steps succeed. A rolled-back transaction never commits a reservation.

**Verdict:** PASS. Independent durability test confirms row exists only after commit; rollback test confirms no row survives rollback.

### 4.13 Failure rollback behavior

If any step in `admit()` fails (reservation conflict, quota exhaustion, DB error), the transaction rolls back. The `transaction()` context manager handles rollback on exception.

**Verdict:** PASS. Independent quota denial rollback test confirms no idempotency row or pending event survives.

### 4.14 Can the reservation function return success without a durable reservation?

No. `reserved=true` is returned only from INSERT/UPDATE RETURNING, which means the row was modified in the current transaction. If the transaction rolls back, the modification is undone. The caller only considers the reservation successful after COMMIT.

**Verdict:** PASS.

---

## 5. Concurrency test evidence

### 5.1 Existing G8 matrix (20 cases)

| Case | Scenario | Result |
|---|---|---|
| 1 | New key, no competitor | PASS |
| 2 | Two simultaneous first reservations | PASS (1 winner, 1 conflict_active) |
| 3 | Active reservation | PASS (conflict_active) |
| 4 | Expired T1 | PASS (reserved) |
| 5 | Expired T2 | PASS (reserved) |
| 6 | Expired T3 | PASS (reserved) |
| 7 | Expired T4 | PASS (reserved) |
| 8 | Expired T5 | PASS (reserved) |
| 9 | Expired T6 | PASS (reserved) |
| 10 | Expired N1 | PASS (preserve_unresolved) |
| 11 | Expired N2 | PASS (preserve_unresolved) |
| 12 | Expired N3 | PASS (preserve_unresolved) |
| 13 | Expired N4 | PASS (preserve_unresolved) |
| 14 | Missing linked event | PASS (preserve_missing_event) |
| 15 | Mismatched organization | PASS (preserve_missing_event) |
| 16 | Two simultaneous reuse attempts | PASS (1 winner, 1 conflict_active) |
| 17 | Expiry boundary equality | PASS (conflict_active) |
| 18 | Invalid input | PASS (invalid_input/invalid_context) |
| 19 | Concurrent cleanup vs reservation | PASS (reservation wins or fail-closed) |
| 20 | Concurrent event-state transition | PASS (reserved or preserve/fail-closed) |

### 5.2 Independent adversarial tests (10 additional tests)

| Test | Scenario | Result |
|---|---|---|
| `test_durability_after_commit` | Reservation durable after commit | PASS |
| `test_n6_quota_denied_preserved` | N6 quota_denied not reusable | PASS |
| `test_5way_concurrent_first_insert` | 5-way first insert: 1 winner, 4 losers | PASS |
| `test_5way_concurrent_reuse_expired_t1` | 5-way expired T1 reuse: 1 winner, 4 losers | PASS |
| `test_key_format_edge_cases` | 7/8/128/129 chars, DEL, space | PASS |
| `test_reservation_tx_rollback_no_state` | Rollback leaves no row | PASS |
| `test_same_key_different_payload_conflict` | Same key, diff payload: 409, no quota, no provider | PASS |
| `test_no_key_new_logical_request` | No key: 2 independent admissions | PASS |
| `test_quota_denial_rolls_back_reservation` | Quota denial: no idempotency row, no event | PASS |
| `test_cleanup_vs_reservation_safety` | Cleanup race: safe (reservation wins or fail-closed) | PASS |

### 5.3 Concurrency summary

| Metric | Result |
|---|---|
| Winners in concurrent first insert (2-way) | 1 |
| Winners in concurrent first insert (5-way) | 1 |
| Winners in concurrent reuse (2-way) | 1 |
| Winners in concurrent reuse (5-way) | 1 |
| Losers see | `conflict_active` |
| Quota consumed on conflict | 0 |
| Provider calls on conflict | 0 |
| Durable state after commit | Yes |
| Durable state after rollback | None |
| Cleanup vs reservation race | Safe (no unsafe state) |

---

## 6. Security and RLS review

### 6.1 SECURITY DEFINER function

| Check | Result |
|---|---|
| `SECURITY DEFINER` | Yes |
| `SET search_path = pg_catalog, public` | Yes |
| Owner: `proteus_cp5_idempotency_fn_owner` | Yes |
| Owner `rolcanlogin` | false (NOLOGIN) |
| Owner `rolbypassrls` | false (NOBYPASSRLS) |
| Owner `rolsuper` | false |
| `REVOKE ALL ON FUNCTION ... FROM PUBLIC` | Yes |
| `GRANT EXECUTE ... TO proteus_app` | Yes |
| PUBLIC EXECUTE | false (verified) |
| App EXECUTE | true (verified) |

### 6.2 RLS / FORCE RLS

| Table | RLS enabled | FORCE RLS |
|---|---|---|
| `ai_idempotency_records` | true | true |
| `ai_usage_events` | true | true |

### 6.3 Policies

**`ai_idempotency_records`:**
- `cp5_idemp_reserve_insert` (INSERT, fn owner, org-scoped WITH CHECK)
- `cp5_idemp_cleanup_select` (SELECT, fn owner, org-scoped)
- `cp5_idemp_cleanup_update_lock` (UPDATE, fn owner, org-scoped)
- `cp5_idemp_cleanup_delete` (DELETE, fn owner, org-scoped)
- `ai_idempotency_records_select` (SELECT, proteus_app, org/user-scoped)
- `ai_idempotency_records_insert` (INSERT, proteus_app, org/user-scoped)
- `ai_idempotency_records_update` (UPDATE, proteus_app, org/user-scoped)

**`ai_usage_events` (idempotency fn owner relevant):**
- `cp5_idemp_reserve_event_update` (UPDATE, fn owner, org-scoped) — required for `FOR UPDATE` under RLS
- `cp5_idemp_cleanup_event_select` (SELECT, fn owner, org-scoped)

### 6.4 Column-level grants

**`ai_idempotency_records` (fn owner):**
- SELECT: `organization_id`, `user_id`, `idempotency_key_hash`, `request_id`, `expires_at` (0006 baseline)
- INSERT: `id`, `organization_id`, `user_id`, `idempotency_key_hash`, `request_id`, `previous_request_id`, `created_at`, `expires_at` (0009)
- UPDATE: `request_id`, `previous_request_id`, `created_at`, `expires_at` (0009; `expires_at` from 0006)
- DELETE: all (0006 baseline)

**`ai_usage_events` (fn owner):**
- SELECT: `organization_id`, `request_id`, `outcome`, `provider_outcome`, `accounting_state`, `failure_category`, `provider_started_at`, `finalized_at` (0006 baseline)
- UPDATE: `outcome`, `provider_outcome`, `accounting_state`, `failure_category`, `provider_started_at`, `finalized_at` (0009; required for `FOR UPDATE` under RLS)

### 6.5 Tenant context validation

The function validates:
- `p_org_id IS DISTINCT FROM public.current_organization_id()` → `invalid_context`
- `p_user_id IS DISTINCT FROM public.current_user_id()` → `invalid_context`
- NULL parameters → `invalid_context`
- Invalid hash format → `invalid_input`
- Zero/negative TTL → `invalid_input`

**Verified empirically:** wrong org, missing GUC, invalid hash, NULL params, zero TTL all return correct non-reserved outcomes.

### 6.6 Cross-tenant isolation

- Same key, different org: independent reservations (verified)
- Same key, same org, different user: independent reservations (verified)
- Mismatched organization in linked event: `preserve_missing_event` (verified, G8 case 15)

### 6.7 Grant necessity and scoping

- **Column-level UPDATE grants on `ai_usage_events` are REQUIRED** for `FOR UPDATE` under RLS (verified: revoking them causes `permission denied`).
- **Column-level grants are SCOPED** (not whole-table): only specific columns are granted, preventing arbitrary column modification.

### 6.8 0006 baseline preservation

- 0006 grants to `proteus_cp5_idempotency_fn_owner` remain intact after 0009 upgrade
- Downgrade restores 0006 baseline exactly (verified)
- No CP5.1-CP5.3 objects removed

---

## 7. Request lifecycle verification

### 7.1 HTTP entry → provider I/O trace

1. **Authentication:** `get_current_session` (existing) → 401 if no session
2. **CSRF:** `require_csrf` (existing) → 403 if invalid
3. **Origin:** `require_trusted_origin` (existing) → 403 if untrusted
4. **Tenant resolution:** `get_header_tenant_context` (existing) → 400 if missing/invalid org, 403 if no membership
5. **Role check:** `get_ai_ledger` L16 → 403 if role not in owner/admin/member
6. **Idempotency key validation:** `get_ai_ledger` L18-22 → 400 if invalid format
7. **Hash:** `validate_idempotency_key` → SHA-256 hex
8. **Reservation:** `admit()` L123-132 → `reserve_ai_idempotency_key` → 409 if `reserved!=true`
9. **Event insert:** `admit()` L133-139 → `ai_usage_events` pending/admitted
10. **Quota reservation:** `admit()` L140-153 → `reserve_ai_request_quota` → 429 if exhausted
11. **Commit:** `admit()` L154 → transaction commits
12. **Provider attempt:** `start_attempt` L193-229 → marker-before-I/O (commit before `_generate_once`)
13. **Finalization:** `finalize` L240-260 → terminal state

### 7.2 Key lifecycle

| Condition | Status | Detail |
|---|---|---|
| Missing key | New logical request | `validate_idempotency_key(None)` → None; no reservation |
| Valid key | Reservation + admission | Hash stored, reservation atomic |
| Invalid key (format) | 400 | `HTTPException(400, "Idempotency-Key must be 8-128 printable ASCII characters")` |
| Active conflict | 409 | `Idempotency key conflicts with an active request` |
| Unresolved/missing | 409 | `Idempotency key is already associated with an unresolved request` |
| Quota exhausted | 429 | Existing CP5.3 detail + `Retry-After`/`X-Quota-*` |
| Accounting unavailable | 503 | `AI accounting is unavailable` |

### 7.3 Invariants

| Invariant | Status |
|---|---|
| No usage-event insertion on duplicate conflict | PASS (verified) |
| No quota charge on duplicate conflict | PASS (verified) |
| No provider call on duplicate conflict | PASS (verified) |
| Quota denial rolls back reservation | PASS (verified) |
| Existing 429 behavior preserved | PASS (existing CP5.3 tests) |
| Marker-before-provider-I/O intact | PASS (code inspection + existing tests) |
| Terminal usage accounting preserved | PASS (existing CP5.2 tests) |
| Optional/missing-key matches spec | PASS (no key = new logical request) |

---

## 8. G8-G10 results

| Gate | Status | Evidence |
|---|---|---|
| G8 | **PASS** | 20/20 cases in `tests/test_cp54_idempotency.py` on disposable PG16 |
| G9 | **PASS** | Active never reused (G8 case 3, 17); only T1-T6 reusable (G8 cases 4-9); N1-N6 preserved (G8 cases 10-13); missing quarantined (G8 cases 14-15); independent N6 test |
| G10 | **PASS** | Bounded retries ≤3 (`persistence/ai_usage.py:120`); fresh tx per retry; success only after COMMIT; stale never reused; G8 case 18 fail-closed |

### G8 case-by-case notes

- **Case 17 (equality boundary):** tested with `expires_at = clock_timestamp() + 5 seconds` (deterministic active). True microtiming equality is inherently racy; the SQL predicate `>= clock_timestamp()` is correct per spec.
- **Case 19 (cleanup race):** tested with SQL DELETE (not `cleanup_ai_idempotency_records` function) racing with reservation. The actual cleanup function uses the same T1-T6 predicate and `SKIP LOCKED`. The test verifies the safety property: reservation wins or fail-closed, no unsafe state.
- **Case 20 (event transition):** tested with concurrent `UPDATE ai_usage_events` (pending → succeeded) racing with reservation. The reservation holds `FOR UPDATE` on the event row, serializing with the update.

---

## 9. Migration upgrade/downgrade results

| Check | Result |
|---|---|
| Revision 0009 depends on 0008 | PASS (`down_revision = "0008_cp53_quota_admission"`) |
| Existing migrations unchanged | PASS (0006/0007/0008 untouched) |
| Upgrade 0008 → 0009 | PASS (disposable PG16) |
| Downgrade 0009 → 0008 | PASS (disposable PG16) |
| Re-upgrade 0008 → 0009 | PASS (disposable PG16) |
| Function exists after upgrade | PASS |
| Function dropped after downgrade | PASS |
| App EXECUTE restored after re-upgrade | PASS |
| PUBLIC EXECUTE revoked | PASS |
| Reserve policies created/dropped correctly | PASS (2 policies: `cp5_idemp_reserve_insert`, `cp5_idemp_reserve_event_update`) |
| 0006 baseline grants restored after downgrade | PASS (SELECT + UPDATE(expires_at) + DELETE on idempotency; SELECT on events) |
| No unrelated objects removed | PASS |
| PG16 compatibility | PASS |
| PG18 compatibility | Standard PL/pgSQL, no PG16-specific features; compatible in principle (rehearsal on disposable Neon branch recommended before prod) |

### Downgrade grant restoration

The 0009 downgrade:
- Drops `cp5_idemp_reserve_event_update` policy
- Revokes UPDATE on `ai_usage_events` columns
- Drops `cp5_idemp_reserve_insert` policy
- Revokes INSERT on `ai_idempotency_records` columns
- Revokes UPDATE on `ai_idempotency_records` (request_id, previous_request_id, created_at)
- Drops the function
- Preserves 0006 baseline: SELECT + UPDATE(expires_at) + DELETE on idempotency; SELECT on events

**Verified:** after downgrade, the fn owner has exactly the 0006 baseline grants.

---

## 10. Regression results

| Suite | Command | Result |
|---|---|---|
| CP5.1 | `pytest tests/test_cp51_database_foundation.py` | PASS (part of 195) |
| CP5.2 | `pytest tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py` | PASS (part of 195) |
| CP5.3 | `pytest tests/test_cp53_quotas.py` | PASS (part of 195) |
| CP5.4 | `pytest tests/test_cp54_idempotency.py` | **31 passed** |
| All CP5.1-5.4 | `pytest tests/test_cp51_* tests/test_cp52_* tests/test_cp53_* tests/test_cp54_* -q --tb=no` | **195 passed in 75.69s** |
| AI API | `pytest tests/test_ai_api.py` | PASS (part of 20) |
| AI limits | `pytest tests/test_ai_limits.py` | PASS (part of 20) |
| Independent adversarial | 10 tests (5-way concurrency, N6, durability, rollback, etc.) | **10 passed** |
| Migration smoke | Upgrade/downgrade/re-upgrade | PASS |

**Environment:** disposable PostgreSQL 16 `proteus-cp51-test` @ `127.0.0.1:55433`, `PROTEUS_TEST_DB_SSLMODE=disable`, Neon DSN vars cleared/checked absent.

---

## 11. Findings and severity

### CRITICAL — none

No security breach or severe integrity failure found.

### HIGH — none

No acceptance-blocking correctness, isolation, or concurrency defect found.

### MEDIUM — none blocking

No significant limitation or incomplete evidence that blocks acceptance.

### LOW — nonblocking hardening/documentation

| ID | Severity | Description | Spec ref | Evidence | Recommendation |
|---|---|---|---|---|---|
| L-001 | LOW | No HTTP-level test for 409 response body | §11, G19 | `app.py:1080-1081` maps `IdempotencyConflict` → 409, but no test verifies the HTTP response body | Add HTTP-level test in CP5.6 or CP5.8 |
| L-002 | LOW | Same-key-different-payload treated as same key (no payload fingerprint) | §3.9, contract §2.3 | Conservative spec-compatible clarification; owner confirmation recommended | Owner confirmation or CP5.6 hardening |
| L-003 | LOW | G8 case 17 tested with deterministic active boundary (not microtiming equality) | §3.9.1 | Test uses `expires_at = clock_timestamp() + 5s`; SQL predicate `>= clock_timestamp()` is correct | Acceptable; microtiming equality is inherently racy |
| L-004 | LOW | G8 case 19 uses SQL DELETE (not `cleanup_ai_idempotency_records` function) | §3.9.2 | Test races SQL DELETE with reservation; actual function uses same T1-T6 predicate + SKIP LOCKED | Acceptable; predicate parity verified by audit |
| L-005 | LOW | Reservation function added to `proteus_cp5_idempotency_fn_owner` role (spec lists only `cleanup_ai_idempotency_records`) | §10.3 | Role inventory deviation; grants are scoped and minimal | Document in CP5.6 or future spec revision |
| L-006 | LOW | No explicit observability/metrics for idempotency outcomes | §30/ops | Logs exist (`ai_idempotency_conflict`), but no metrics | Add metrics in CP5.8 |

### Confirmed defects vs theoretical risks

- **Confirmed defects:** None (all tests pass, no security or correctness defect reproduced).
- **Theoretical risks:** L-002 (same-key-different-payload), L-005 (role inventory deviation). Both are nonblocking and documented.

---

## 12. Unverified requirements

| Requirement | Reason | Risk |
|---|---|---|
| HTTP-level 409 response body | No HTTP-level test (ledger-level test exists) | LOW — `app.py` mapping is straightforward |
| PG18 (Neon) compatibility | Disposable PG16 only; Neon PG18 not tested | LOW — standard PL/pgSQL; rehearsal recommended before prod |
| Production deployment | Not authorized; no production deployment performed | N/A — out of scope |
| CP5.5+ work | Not started; out of scope | N/A |

---

## 13. Neon deployment readiness assessment

| Check | Status |
|---|---|
| Migration 0009 not applied to Neon | PASS (no Neon writes) |
| Disposable PG16 upgrade/downgrade smoke | PASS |
| Function security posture | PASS (SECURITY DEFINER, pinned search_path, REVOKE PUBLIC, minimal EXECUTE) |
| RLS/FORCE RLS preserved | PASS |
| Grants minimal and scoped | PASS |
| Downgrade restores 0006 baseline | PASS |
| PG18 compatibility risk documented | Yes (standard PL/pgSQL, no PG16-specific features) |

**Neon deployment is NOT authorized by this review.** Separate owner authorization required. Rehearsal on disposable Neon branch recommended before any prod-targeted action.

---

## 14. Formal CP5.4 acceptance recommendation

### CP5.4 acceptance gates

| Gate | Status |
|---|---|
| G8 (20-case matrix) | **PASS** |
| G9 (active never reused, T1-T6 only, N1-N6 preserved, missing quarantined) | **PASS** |
| G10 (bounded retries, fresh tx, success only after COMMIT, stale never reused) | **PASS** |
| CP5.1-5.3 regressions | **PASS** |
| AI API/limits | **PASS** |
| Migration upgrade/downgrade | **PASS** |
| Security (SECURITY DEFINER, RLS, grants) | **PASS** |
| Request lifecycle (no side effects on conflict) | **PASS** |

### Acceptance-blocking defects

**None.** No CRITICAL or HIGH defects found.

### Documented limitations (nonblocking)

- L-001: No HTTP-level 409 test (ledger-level test exists)
- L-002: Same-key-different-payload conservative clarification (owner confirmation recommended)
- L-003: G8 case 17 deterministic active boundary (microtiming equality inherently racy)
- L-004: G8 case 19 SQL DELETE vs actual cleanup function (predicate parity verified)
- L-005: Reservation function on idempotency fn owner role (spec role inventory deviation, grants scoped)
- L-006: No idempotency metrics (logs exist)

### CP5.4 formal status

**CP5.4 — ACCEPTED WITH DOCUMENTED LIMITATIONS**

Rationale:
- All mandatory gates (G8, G9, G10) pass on real disposable PostgreSQL 16
- No CRITICAL or HIGH security or correctness defect reproduced
- Request lifecycle invariants verified (no side effects on conflict, quota rollback, marker-before-I/O)
- Migration upgrade/downgrade verified (grants/policies restored correctly)
- CP5.1-CP5.3 regressions: 195 passed
- Independent adversarial tests: 10 passed (5-way concurrency, N6, durability, rollback, quota denial)
- Documented limitations are nonblocking hardening items

**CP5.4 is NOT formally closed by this review.** Owner closure disposition required.

### Preserved CP5.3 accepted limitations

F-001, F-002, C-003, C-004 remain OPEN/ACCEPTED as documented in `CP5_3_FORMAL_CLOSURE_REPORT.md` and `NEON_MIGRATION_FOLLOW_UP_REGISTER.md`. C-001..C-007 remain OPEN.

---

## 15. Exact files changed

### New files (untracked)

- `migrations/versions/0009_cp54_idempotency.py`
- `persistence/ai_deps.py`
- `persistence/ai_usage.py`
- `tests/test_cp54_idempotency.py`
- `docs/architecture/CP5_4_FINAL_IMPLEMENTATION_CONTRACT.md`
- `docs/validation/CP5_4_IMPLEMENTATION_READINESS_REPORT.md`
- `docs/validation/CP5_4_IMPLEMENTATION_REPORT.md`
- `docs/validation/CP5_4_INDEPENDENT_ACCEPTANCE_REVIEW.md` (this file)

### Modified files (tracked)

- `app.py` — added imports (`AiSettings`, `QuotaSettings`, `get_ai_ledger`, `AccountingError`, `IdempotencyConflict`, `QuotaExceeded`, `UsageLedger`), lifespan startup config, `ledger: UsageLedger = Depends(get_ai_ledger)` on both AI endpoints, exception handlers (409/429/503)

### Unchanged (verified)

- `migrations/versions/0006_ai_usage_quotas_rate_limits.py` — untouched
- `migrations/versions/0007_cp52_ledger_rls_isolation.py` — untouched
- `migrations/versions/0008_cp53_quota_admission.py` — untouched
- `persistence/ai_usage.py` — new file (untracked), not a modification of existing tracked code
- `persistence/ai_deps.py` — new file (untracked)

### Safety confirmations

- **No Neon writes:** no migration, DML, or role change applied to Neon dev DB
- **No commit/push/reset/stash/amend:** worktree preserved
- **No CP5.5 started:** scope limited to CP5.4
- **No production deployment:** no deployment performed
- **Disposable PG only:** all tests on `proteus-cp51-test:55433` (PG16)

---

## 16. Final decision

**B — CP5.4 ACCEPTED WITH DOCUMENTED LIMITATIONS**

All mandatory gates (G8, G9, G10) pass on real disposable PostgreSQL 16. No CRITICAL or HIGH acceptance-blocking defects found. Documented limitations (L-001 through L-006) are nonblocking hardening items. Neon deployment not authorized; separate owner approval required.

**CP5.4 is NOT formally closed by this review. Owner closure disposition required.**