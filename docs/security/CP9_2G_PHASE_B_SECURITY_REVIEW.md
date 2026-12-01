# CP9.2G Phase B — Domain Verification Security Review

**Scope:** production implementation of DNS TXT domain ownership verification. No deployment. Findings distinguish verified controls, residual risks, blockers and deferred improvements.

## 1. Tenant isolation — VERIFIED

- All four new tables have ENABLE + FORCE RLS with `organization_id = public.current_organization_id()` policies.
- Application role has no DELETE on domain tables; evidence and audit are append-only.
- API tenant context derives from authenticated membership (`get_tenant_context`), not client-supplied IDs.
- Tests: cross-tenant domain/challenge reads return 404; restricted-role session cannot see another organization's rows; RLS policy and FORCE flags verified in PostgreSQL.

## 2. Domain takeover — VERIFIED with residual risk

- A DNS TXT record proves control of the configured verification name at verification time, not legal brand ownership. UI copy and documentation state this explicitly.
- Cross-tenant duplicate claims do not revoke an existing verification. A minimal claim index with definer functions returns only a boolean conflict result; the claiming organization is marked CONFLICTED and API reads expose CONFLICTED for both parties without revealing the other tenant's data.
- Residual: conflict resolution is flag-only; no manual adjudication workflow was implemented.

## 3. Challenge replay / guessing — VERIFIED

- 256-bit token, HMAC-SHA256 keyed digest at rest, constant-time comparison, single-use conditional status transition, 24h expiry, 3-attempt cap.
- Replay, incorrect token, expired, cancelled and rotated challenges all rejected in tests.
- Six parallel DB-level completion transitions produce exactly one winner.

## 4. Token leakage — VERIFIED

- Plaintext token returned only at creation/rotation; never stored, never in audit detail, never in verification history response. Test asserts digest matches and history body does not contain the token.
- Server key sourced from environment; no credentials committed. Production key management remains an owner decision.

## 5. DNS resolver abuse — VERIFIED

- TXT-only queries at server-constructed `_proteus-verify.<domain>` names; no client-controlled resolver, record type or arbitrary query name.
- 3 s timeout, 10-record and 4 KB caps; multi-string TXT reconstruction; CNAME not followed; no HTTP navigation.
- NXDOMAIN, timeout and SERVFAIL produce distinct safe outcomes and never imply non-ownership. Empty TXT is reported as propagation pending, not as a security failure.

## 6. Rate-limit bypass — VERIFIED

- Existing shared PostgreSQL limiter used for domain creation, challenge creation/rotation, verification and revocation; 3-attempt challenge cap enforced atomically in SQL.
- Parallel attempts cannot exceed the challenge cap because the conditional UPDATE is single-statement atomic.

## 7. Stale verification — VERIFIED

- 90-day validity enforced on reads via `effective_status`; no background cleanup required. Expired verification reports UNKNOWN and produces no risk points.
- Residual: the 90-day interval is an owner-approval default, not an approved production policy.

## 8. Unauthorized revocation — VERIFIED

- Revoke requires owner/admin role, active membership, CSRF and trusted origin; tenant-scoped row lookup returns 404 for foreign IDs.

## 9. Database privilege escalation — VERIFIED

- Migration creates no superuser and grants only required DML. Definer functions are granted EXECUTE only to `proteus_app`; raw claim-index table has no direct app grants. No SECURITY DEFINER function accepts arbitrary SQL or user-controlled query text.

## 10. TOCTOU / rotation races — VERIFIED

- Verification performs the DNS lookup outside the transaction, then re-locks the challenge row and checks status/org/domain before completion. A rotation or revocation during lookup yields CHALLENGE_INVALIDATED.
- Rotation atomically cancels pending challenges and issues a fresh one; the old token fails.

## 11. Audit-log exposure — VERIFIED

- Only safe reason codes and non-sensitive detail (challenge id, DNS record name, scope) are recorded. No token, raw TXT value or IP was added.

## 12. Rollback safety — VERIFIED / DEFERRED

- Migration downgrade verified on disposable PostgreSQL and drops policies, functions, index and tables cleanly. Application rollout is feature-scoped to a new router; removing the router restores prior API behavior. Persisted ownership records remain auditable.
- Deferred: no production staged rollout or live rollback drill was authorized.

## Blockers

None for Phase B implementation. Production deployment remains blocked on owner approval of key management, retention, conflict workflow, rate-limit policy and provider decisions.

## Residual risks / deferred improvements

1. Manual conflict adjudication UI/process.
2. Automated retention job for 12-month audit history (explicitly disabled).
3. Real licensed discovery provider integration and CT enrichment (explicitly disabled).
4. Live public DNS verification with a real customer-controlled domain (not authorized).
5. Production secret-management integration for `PROTEUS_DOMAIN_VERIFICATION_KEY`.

## Conclusion

The implemented controls cover the Phase A threat model. No critical correctness or security defect remains in the implemented scope. Deployment and production integration are not authorized by this checkpoint.
