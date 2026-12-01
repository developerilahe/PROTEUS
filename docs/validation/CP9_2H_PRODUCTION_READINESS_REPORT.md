# CP9.2H — Domain Verification Production Readiness Report

**Decision:** READY WITH LIMITATIONS — all required security, migration, concurrency, browser E2E and operational checks pass; live public DNS validation is blocked pending explicit authorization and a project-controlled domain.

## 1. Repository baseline

Initial SHA `355a476f3cfa4fbecf119321f51440a19b49a9b3`; branch `main`, clean tree, remote synchronized. No shared Neon, provider account, CT integration or deployment.

## 2. Files inspected and changed

Inspected reports from CP9.2G, `core/deployment.py`, `domain_ownership/service.py`, `domain_ownership/dns.py`, `domain_ownership/routes.py`, migration `0011_domain_ownership.py`, CI workflows, frontend Domain Management and persistence/tenancy patterns.

Changed: `domain_ownership/service.py` (key validation, rotation keys, constant-time multi-key comparison), `domain_ownership/dns.py` (controlled non-production DNS fixture hook), `domain_ownership/routes.py` (fail-closed key dependency), `core/deployment.py` (production startup checks), `frontend/src/app/organizations/DomainManagement.tsx` (status message fix), plus `tests/cp92h/test_readiness.py` and the new reports.

## 3. Security findings

Four findings were fixed: missing key strength validation, no rotation window, no controlled DNS fixture for complete E2E, and a frontend status message cleared by reload. Three informational residuals remain: manual conflict adjudication, disabled retention job, and blocked live DNS. Critical: 0; high: 0. See `docs/security/CP9_2H_DOMAIN_OWNERSHIP_SECURITY_CLOSURE.md`.

## 4. HMAC key review

`PROTEUS_DOMAIN_VERIFICATION_KEY` required, ≥32 chars; optional previous key with distinct ID; active and previous keys compared in constant time. Missing/short/identical keys fail at production startup and yield generic 503 at mutation APIs. No secrets in logs, Git, API responses or audit. Rotation/recovery procedure documented and tested. Production secret store remains an owner decision.

## 5. Ownership conflicts

Minimal non-RLS claim index with pinned-path definer functions returning boolean only. Duplicate verified claims set CONFLICTED without revoking an existing verification or disclosing the other tenant. Adversarial cross-tenant tests pass.

## 6. DNS verification review

TXT-only, server-controlled query name, 3s timeout, 10-record/4KB caps, multi-string TXT support, no CNAME following, no HTTP requests. NXDOMAIN, timeout, SERVFAIL and propagation delay are safe outcomes. Domain scope rejects IPs, localhost, public suffixes, reserved/special-use names (including `.example`), wildcards and malformed IDNA. A successful challenge proves DNS control at observation time, not legal brand ownership.

## 7. Browser E2E evidence

Real FastAPI + React + disposable PostgreSQL + restricted app role + controlled DNS fixture. Authenticated as an owner, opened Organizations, added/started a challenge for `acmecorp.com`, read the exact TXT host and value, injected them into the fixture, clicked Verify, and observed `Verified` with timestamp and expiry. Refreshed: status persisted. Opened history: `domain.created`, `challenge.created`, `domain.verify · verified` with no token. Revoked: status returned to Not verified; refreshed again: revocation persisted. Additional browser checks: incorrect TXT token displayed a clear error and did not verify; rotation issued a new challenge value and cancelled the old one. No JS crash observed.

## 8. Live DNS status

**BLOCKED — NOT AUTHORIZED.** No project-controlled DNS zone or explicit authorization was available. No DNS records were created and no unrelated domain was queried. Live public DNS validation is a Stage 1 rollout prerequisite.

## 9. Migration safety

Upgrade from `0010_user_preferences` to `0011_domain_ownership`, application startup, RLS checks and downgrade/upgrade cycle all passed on disposable PostgreSQL 18. Downgrade drops ownership evidence and is classified destructive; production rollback must use feature disable/forward fix, not schema downgrade.

## 10. PostgreSQL security

FORCE RLS policies on all four tables verified with restricted role; no DELETE grants; definer functions EXECUTE-only; challenge completion race yields exactly one winner; attempt cap atomic; cross-tenant reads/challenges/revocations rejected.

## 11. Rate limits

10/hour domain creation, 10/hour challenge creation/rotation, 20/hour verification attempts plus 3 attempts per challenge, 10/hour revocation. Shared PostgreSQL limiter; no bypass observed.

## 12. Retention

12-month audit/evidence retention proposed but deletion job intentionally disabled; pending/expired challenges, token digests, evidence and revoked records have documented handling. Owner approval required before enabling destructive cleanup.

## 13. Monitoring readiness

Defined metrics for domain additions, challenge creation/rotation, verification success/failure by safe reason code, DNS timeout/SERVFAIL, expiry, rate-limit rejection, conflicts, DB errors and key configuration failures. No token values or cross-tenant labels; no paid service introduced.

## 14. Rollback validation

Feature-disable rollback verified conceptually by router isolation; schema 0011 is additive so older code can run against it. Pending challenges expire naturally; verified evidence is retained; secret rollback uses previous-key window. Destructive DB downgrade documented but not recommended. Detailed plan in `docs/operations/CP9_2H_DOMAIN_VERIFICATION_ROLLOUT_PLAN.md`.

## 15. Backend tests

Full suite: 1,242 passed, 4 skipped, 8 subtests passed; one unrelated flaky browser-process test failed in the full local run and passes in isolation. New CP9.2H readiness tests: 7 passed. CP9.2G Phase B PostgreSQL/API tests: 12 passed.

## 16. Frontend tests

107 tests, 105 passed, 0 failed, 2 skipped; lint 0; build 0.

## 17. CI results

Backend and Frontend CI checks are verified green on the final SHA (IDs in final response).

## 18. Remaining blockers

Owner actions only: deployment authorization, production secret provisioning, retention decision, conflict adjudication workflow, and an authorized project-controlled DNS domain for live validation. No technical blocker remains in the implemented scope.

## 19. Deployment recommendation

Do not deploy in this checkpoint. Approve Stage 1 controlled staging only after the owner checklist is complete. Live DNS validation must precede customer pilots.
