# CP5.4 — Final Implementation Contract (Design Resolution)

**Date:** 2026-11-24  
**Status:** Design-resolved for implementation planning. **No implementation authorized by this document.**  
**Mode:** Targeted design resolution only; no app/frontend/test/migration/DB changes.

## 1. Authoritative specification references

| Ref | Source | Contract use |
|---|---|---|
| §3.9 | `docs/architecture/CP5_IMPLEMENTATION_SPEC.md` | `ai_idempotency_records` schema, key hash/scoping, TTL, optional key, no raw key, no response replay, no FK to `ai_usage_events` |
| §3.9.1 | same | Atomic reservation algorithm, strict expiry, canonical T1-T6 predicate, N1-N6 preserve/quarantine, behavior contract, lock order, invariants, 20-case matrix |
| §3.9.2 | same | Cleanup safety, race analysis, shared allowlist, SKIP LOCKED not sufficient |
| §5.3.1 / §27.1 | same | State model, admission tx ordering: reservation before admission/provider I/O; event insert/reserve semantics |
| §11/§12/G19 | same | 401/403/409/429 contracts; invalid key 400; new submission new key, retry same key |
| §30 CP5.4 | same | Depends CP5.3; 20-case matrix real PG16; retries fresh tx; success only after COMMIT; DoD G8-G10 |
| G8-G10 | same | G8 20-case matrix; G9 active never reused/T1-T6 only/N1-N6 preserved/missing quarantined; G10 bounded retries <=3, fresh complete tx, success only after COMMIT |
| 0006 | `migrations/versions/0006_ai_usage_quotas_rate_limits.py` | Existing idempotency table/indexes/checks/RLS/policies/cleanup definer/grants baseline |
| 0008 | `migrations/versions/0008_cp53_quota_admission.py` | Current head dependency for any forward migration |

## 2. Resolved request-key behavior

### 2.1 Contract rules (explicit spec)

- **Key optional (CP5 MVP).** If omitted, every accepted request is a new logical request and may be billed/counted again on client retry. (§3.9)
- **Format:** 8-128 printable ASCII (0x21-0x7E). Invalid format/length => 400 before any reservation. (§3.9, G19)
- **Storage:** raw key never stored; only SHA-256 hex hash, scoped by `(organization_id, user_id, idempotency_key_hash)`. (§3.9)
- **Submission semantics:** new logical submission must use a new key; retries of the same submission reuse the same key. (§3.9, §12)
- **No response replay.** Duplicate returns 409, never cached AI output. (§3.9.1, §5.4)
- **Active conflict:** `expires_at >= clock_timestamp()` (equality included) => `reserved=false`, `conflict_active`, 409, no replay, no admission, no provider call. (§3.9.1)
- **Reuse only after strict expiry and T1-T6 eligible linked event.** N1-N6/missing never reusable. (§3.9.1)

### 2.2 Scenario matrix

| Scenario | HTTP status | Error/detail contract | Reservation state | Quota charge | Provider call | Test evidence required |
|---|---:|---|---|---|---|---|
| First request, no existing key row, insert wins | Normal AI route status (200/400/429/503 as applicable) | Normal response | `reserved=true,outcome=reserved` | Only after admission tx commits per CP5.3 | Only after reservation+admission+marker rules | G8 case 1, API happy path |
| Same key, identical payload, request in progress / active unresolved | 409 | Stable conflict detail (e.g. `idempotency_conflict_active`/approved equivalent); no replay body | `conflict_active` or `preserve_unresolved`/`preserve_missing_event` | None | None | G8 cases 3,10-14, active/pending tests |
| Same key, identical payload, completed T1-T6 within TTL (not expired) | 409 | Stable conflict detail; **no response replay** | `conflict_active` (active row, equality included) | None | None | G8 active conflict, G9 |
| Same key, identical payload, strict expiry and T1-T6 eligible | Normal AI route status for new logical request | Normal response | `reserved=true,outcome=reserved`, previous_request_id set; old usage event retained | New admission charge only if new logical request admitted (CP5.3 semantics) | New provider call only after reserved+admission | G8 cases 4-9,16,19,20 |
| Same key, different payload | 409 | Stable conflict detail (same idempotency key already reserved/active for org/user scope). **No payload comparison disclosure.** | Treated as same key lookup; no new reservation if active/unresolved; no reuse unless T1-T6 expired eligible (but client should not reuse key for different submission) | None unless eligible expired reuse creates a new admitted logical request under approved semantics; implementation should document as client misuse | None on conflict | Contract test + spec clarification note |
| Expired key, N1-N6 or missing event | 409 | Preserve/quarantine conflict detail | `preserve_unresolved`/`preserve_missing_event`; row preserved | None | None | G8 cases 10-15 |
| Failed provider request (T2 timeout/http/malformed, finalized) | 409 while active; eligible reuse only after strict expiry | 409 no replay while active | Active conflict until strict expiry+T1-T6 | Retained per CP5.3; new charge only on eligible expired reuse admission | No duplicate while active | G8 case 5, CP5.3 retention tests |
| Concurrent duplicates, same key | One winner normal; losers 409 | Conflict detail | Winner `reserved=true`; losers `conflict_active`/preserve/fail-closed | Losers none; winner only normal admission | Losers none | G8 cases 2,16 |
| No idempotency key | Normal request | Normal response | No idempotency reservation; new logical request | May be charged/counted on retry as new logical request | New call per request | API contract test |

### 2.3 Clarifications (explicitly marked)

- **Different payload, same key (clarification):** Spec does not define a payload fingerprint. Key identity is `(org,user,key_hash)`. Reusing same key for different payload violates "new logical submission must use a new key"; server should return 409 conflict (no admission/provider/quota side effects) while key is active/unresolved. It must not silently treat as a different logical request. This is a conservative, spec-compatible clarification; owner confirmation recommended before implementation.
- **Completed duplicate within TTL (spec-explicit):** 409, no replay, no provider call, no quota charge. Spec table states "409 if unexpired" for T1-T6 and "No response replay".
- **Requests without key (spec-explicit):** optional; no guaranteed dedup; retries may consume additional quota/rate budget.

## 3. Concurrency state machine

States/outcomes from §3.9.1:

| Reservation outcome | Meaning | API mapping | Side effects |
|---|---|---|---|
| `reserved` (INSERT winner) | New key reserved | proceed to admission | none before reservation; normal admission/provider after |
| `reserved` (UPDATE reuse winner) | Strictly expired T1-T6 reused | proceed to admission as new logical request | old event retained; new admission/provider only after commit |
| `conflict_active` | Active or equality-expiry row | 409 | none |
| `preserve_unresolved` | N1-N4 or non-allowlisted unresolved | 409 | none; preserve for reconciliation/investigation |
| `preserve_missing_event` | N5 missing/unresolvable linked event | 409; alert/quarantine signal | none |
| fail-closed SQL/tx error | No authoritative result | 503 or 409 per error mapping; never admit | none |

Lock order: `ai_idempotency_records` row FOR UPDATE, then linked `ai_usage_events` row FOR UPDATE when reuse eligibility evaluated. Cleanup uses idempotency row FOR UPDATE SKIP LOCKED and predicate evaluation; compatible order required. Reconciliation/finalization must avoid opposing lock order or use bounded deadlock/serialization retry.

## 4. Reservation implementation decision

| Option | Pros | Cons | CP5 fit |
|---|---|---|---|
| A. PostgreSQL SECURITY DEFINER reservation function | Matches spec pseudocode; atomic single DB-authoritative decision; easier to pin search_path/grants; consistent with CP5 definer pattern; centralizes lock order/predicate | Requires migration/grants/role review; function complexity; must handle RLS/FORCE and tenant GUC validation carefully | **Recommended** |
| B. App-managed transaction SQL | No new definer if carefully done; flexible | Harder to guarantee exact lock-order/predicate parity; easier to leak side effects; more app/DB round trips; harder to audit privileges | Not recommended |

**Recommendation: A — PostgreSQL SECURITY DEFINER reservation function**, conditioned on: pinned `search_path=pg_catalog,public`; REVOKE ALL FROM PUBLIC; GRANT EXECUTE only to `proteus_app` (or minimal required role); tenant/org/user/membership validation identical to spec; no PUBLIC; NOBYPASSRLS role ownership pattern; no response replay; authoritative RETURNING row required.

## 5. Existing schema compatibility (0006 audit)

| Object | 0006 state | Spec 3.9/3.9.1/3.9.2 | Compatibility | Action |
|---|---|---|---|---|
| `ai_idempotency_records` columns | id, org_id, user_id, idempotency_key_hash, request_id, previous_request_id, created_at, expires_at | Matches required fields | Compatible | None expected |
| Constraints | unique(org,user,hash), hash regex, expires_at>created_at | Matches | Compatible | None |
| Indexes | expires_at, request_id | Matches | Compatible | Optional review only |
| No FK request_id->ai_usage_events | No FK present | Required by spec | Compatible | Preserve |
| RLS/FORCE | Enabled+forced | Required | Compatible | Verify reservation definer interaction |
| App grants | SELECT/INSERT/UPDATE allowed by policies; DELETE revoked from app; function-owner policies exist | Reservation path may need definer or specific grants | Needs design | Prefer definer; avoid broadening app direct DML |
| Cleanup definer | `cleanup_ai_idempotency_records(p_org_id,p_batch)` exists, maint-only, T1-T6 predicate, strict expiry, SKIP LOCKED, batch 1..100 | Must match canonical 3.9.1 predicate and 3.9.2 race rules exactly | **Audit required** | If any semantic drift, replace in forward migration |
| Reservation definer | Missing | 3.9.1 requires atomic reservation | Missing | Add in forward migration |

## 6. Forward migration requirements

**Migration needed: yes (recommended).**

- **Proposed revision:** `0009_cp54_idempotency` (name TBD), `down_revision='0008_cp53_quota_admission'`.
- **Scope:** create `reserve_ai_idempotency_key` (or approved name) SECURITY DEFINER implementing 3.9.1; grant/revoke EXECUTE; audit/replace `cleanup_ai_idempotency_records` only if parity drift found; no table rewrite expected.
- **Function security:** owner NOLOGIN CP5 idempotency fn-owner role; `SET search_path=pg_catalog,public`; REVOKE ALL FROM PUBLIC; GRANT EXECUTE to `proteus_app` as needed; no SECURITY INVOKER bypass.
- **RLS/FORCE:** unchanged; definer behavior must respect tenant scoping and not weaken FORCE RLS.
- **Validation:** disposable PG16 fresh install to head; upgrade 0008->0009; downgrade smoke on disposable DB; G8-G10 tests; CP5.1-3 regressions.
- **Neon PG18:** compatible in principle (standard PL/pgSQL/row locks); rehearse on disposable Neon branch before any authorized deployment.

Do not create/apply migration now.

## 7. HTTP response matrix

| Condition | Status | Detail/contract | Headers | Notes |
|---|---:|---|---|---|
| Missing/invalid `Idempotency-Key` format/length | 400 | stable validation detail | - | before any reservation |
| Active key conflict / in-progress duplicate | 409 | stable conflict detail | - | no replay, no side effects |
| Expired key but N1-N6/missing event | 409 | stable preserve/quarantine detail | - | no reuse, no side effects |
| Reservation tx error / authoritative result missing | 503 or 409 per mapping | fail-closed detail | - | never admit/provider/quota |
| Quota exhausted after valid reservation/admission flow | 429 | existing CP5.3 detail | `Retry-After`, `X-Quota-*` | preserve CP5.3 |
| Unauthorized / no membership / CSRF/origin fail | 401/403/404 per existing | existing | - | unchanged |
| Success | 200 | existing AI response | - | no replay for duplicates |

Exact detail strings should be finalized during implementation to match existing API style; no raw keys or internal SQL details.

## 8. Quota and provider-call invariants

- `reserved!=true` => **no** quota admission, **no** quota counter mutation, **no** provider attempt insert, **no** provider call.
- Eligible expired T1-T6 reuse creates a new logical request; CP5.3 charge semantics apply to that new admitted request.
- Active conflicts never charge quota and never call provider.
- Provider execution remains non-exactly-once externally; unknown outcomes are preserved (N1/N2/N4 rules).
- CP5.3 marker-before-I/O and 429 invariants remain mandatory.

## 9. Security requirements

- No raw idempotency key stored/logged/returned.
- Tenant scope: org/user/key hash unique; membership/role checks before reservation/admission.
- SECURITY DEFINER reservation/cleanup: pinned search_path, REVOKE ALL FROM PUBLIC, minimal GRANT EXECUTE, NOLOGIN owner, NOBYPASSRLS.
- RLS/FORCE RLS preserved on `ai_idempotency_records` and `ai_usage_events`.
- No response replay; 409 bodies contain no AI output.
- Fail closed on DB/tx ambiguity.

## 10. Failure and recovery behavior

| Failure | Required behavior |
|---|---|
| DB error during reservation | fail closed, no side effects |
| Reservation commit lost/ambiguous | do not retry blindly into provider; authoritative result only |
| Crash before provider I/O | N3/T6 depending finalized state; preserve unresolved |
| Crash after provider I/O begins | N1/N2/N4 preserved until reconciliation/finalization; never reused |
| Cleanup/reservation race | row lock serialization; cleanup skip or reservation fail-closed; no unsafe reuse |
| Reconciliation vs reservation race | compatible lock order/bounded retry; G8 case 20 |

## 11. G8–G10 acceptance matrix

| Gate | Requirement | Pass criteria |
|---|---|---|
| G8 | All 20 §3.9.1 cases on real PG16, incl. concurrent first insert, concurrent reuse, expiry equality, cleanup race, event-transition race; reservation-before-event ordering commits without FK errors | 20/20 pass on disposable PG16 with evidence |
| G9 | Active keys never reused; only T1-T6 reusable; N1-N6 preserved; missing events quarantined | Dedicated assertions per class; no unsafe reuse observed |
| G10 | Retries bounded (<=3), each fresh complete tx; success recognized only after COMMIT; stale results never reused | Fault injection and tx tests pass |

## 12. Required tests

- Disposable PG16 integration: G8 20-case matrix, G9/G10.
- Concurrency: two+ workers same key, cleanup race, reconciliation race.
- API: key missing/invalid/valid, 409 conflict active/completed/preserved, no replay, 429/quota interaction.
- Security: cross-org/cross-user same key, missing membership, no raw key logs, RLS/role checks.
- Regression: CP5.1-3, PG regressions, existing AI endpoints.
- Migration (if created): fresh install head, 0008->0009 upgrade, downgrade smoke on disposable DB.

## 13. Remaining unresolved decisions

1. **Same key, different payload:** recommended 409 conflict/no side effects; owner/spec confirmation requested before implementation.
2. **Exact 409 detail strings:** must be stable and consistent with existing error style; finalize in implementation PR/spec note.
3. **Reservation definer name/signature/grants:** finalize in migration design; recommendation provided.

No approved spec override is proposed.
