# CP9.2G Phase B — Domain Ownership Verification Implementation Report

## 1. Baseline and scope

Initial SHA `1a8cb1657bf61a86d10fecda9dd9cab4d51551e5`; branch `main`, clean tree, remote synchronized. Implemented production application code, one Alembic migration, frontend integration and tests. No shared Neon access, no deployment, no provider account, no CT integration enabled.

## 2. Files changed

- `db/models.py`: `OrganizationDomain`, `DomainVerificationChallenge`, `OwnershipEvidence`, `DomainVerificationAudit`.
- `migrations/versions/0011_domain_ownership.py`: new migration (head).
- `domain_ownership/` new package: `models/dns/service/schemas/rate_limit/routes`.
- `app.py`: includes the new router.
- `frontend/src/api/organizations.ts`: domain API client and types.
- `frontend/src/app/organizations/DomainManagement.tsx`: new Domain Management UI.
- `frontend/src/app/pages/OrganizationsPage.tsx`, `frontend/src/styles/organizations.css`: integration and styles.
- `tests/conftest.py`: test-only verification key default.
- `tests/test_domain_ownership.py`: 11 PostgreSQL/API/security tests.
- `tests/cp92g/`: Phase A prototype and benchmark updated for `.example` reserved suffix.

## 3. Database schema and migration

Migration `0011_domain_ownership` (down_revision `0010_user_preferences`) creates four FORCE-RLS tenant tables plus a minimal non-RLS `domain_claim_index` used only through definer functions. Upgrade and downgrade both verified on disposable PostgreSQL 18 at `127.0.0.1:55433` using the restricted `proteus_app` and owner roles. No Neon endpoint contacted.

Constraints: unique `(organization_id, normalized_domain)`; unique `(id, organization_id)` for tenant-aware child FKs; status check constraints; challenge status/completion consistency; token digest only (64 hex chars). RLS policies: SELECT/INSERT on all four tables, UPDATE on domains and challenges; no DELETE granted on any domain-verification table. Evidence and audit are append-only for the application role.

## 4. DNS TXT challenge implementation

- 256-bit token from `secrets.token_bytes(32)`, base64url.
- Stored value: HMAC-SHA256 digest under `PROTEUS_DOMAIN_VERIFICATION_KEY`; plaintext returned only at creation/rotation.
- Host `_proteus-verify.<normalized-domain>`, value `proteus-verification=<token>`.
- TTL 24 hours; max 3 attempts; single-use completion guarded by a conditional update and row lock.
- Bounded TXT-only lookup using system resolver, 3 s timeout, 10 records and 4 KB response caps, multi-string TXT reconstruction, no CNAME following, no client-controlled resolver, no HTTP navigation.
- Outcomes: VERIFIED, RECORD_NOT_FOUND, TOKEN_MISMATCH, DNS_PROPAGATION_PENDING (empty TXT), DNS_TIMEOUT, DNS_TEMPORARY_FAILURE, CHALLENGE_EXPIRED, CHALLENGE_CANCELLED, ALREADY_VERIFIED, CHALLENGE_INVALIDATED. Timeout/SERVFAIL never imply non-ownership.

## 5. API and authorization

Seven endpoints under `/api/organizations/{organization_id}/domains`: list, create, get, create verification challenge, rotate challenge, verify, revoke, verification history. Rotation is a dedicated POST endpoint that atomically cancels the pending challenge and issues a fresh one; the frontend \"Regenerate challenge\" action calls it. Creating a challenge while one is active returns 409.

All write endpoints require active membership and `require_admin` (owner/admin); reads are available to all active members. CSRF and trusted-origin dependencies on writes. Tenant context comes from the authenticated dependency, not client-supplied organization IDs. Uniform 404 for cross-tenant IDs; 429 for rate limits. Rate limits use the existing shared PostgreSQL limiter: 10 domain creations/hour, 10 challenge creations/hour, 20 verify attempts/hour, 10 mutations/hour, plus the 3-attempt challenge cap.

## 6. Audit, conflicts, expiration

Audit events are metadata-only: organization, domain, actor, action, outcome, reason code, timestamp; no tokens or raw TXT values. Conflict handling uses a minimal index and definer functions that reveal only a boolean; a second verified claim marks the current record CONFLICTED and API reads override verified status to CONFLICTED for both organizations without disclosing the other tenant. Expired verification is reported as UNKNOWN on reads without a cleanup job; no maliciousness points are produced. Destructive 12-month retention jobs remain disabled as required.

## 7. Frontend

Domain Management is integrated into the Organizations page: domain list with status/method/last verified/expiry; add-domain form; TXT instructions with copy buttons, expiry and verify/regenerate actions; accessible status text and aria-live messages; history view; no token persistence in browser storage. Frontend tests 107 with 105 passed / 0 failed (2 skipped), lint 0, build 0.

## 8. PostgreSQL and E2E validation

- Migration upgrade/downgrade/upgrade: PASS on disposable PostgreSQL.
- 11 DB-backed tests: PASS, including valid/incorrect/replay/inconclusive TXT, CSRF/RBAC, token secrecy, six-way DB-level single-use race, cross-tenant isolation and conflict, revocation and expiration, RLS via restricted role.
- Real FastAPI + React journey (mocked DNS not applied in UI): authenticated to the live app, opened Organizations, saw \"Protected domains\", added `e2e-acmecorp.example`, issued a TXT challenge and verified the instructions rendered with host/value/copy/expiry/verify controls. Live public DNS verification was not claimed.
- Hardening during E2E: `.example` added to reserved suffixes in production service and Phase A prototype; tests updated.

## 9. Full suite and limitations

Full backend suite locally: 1,234 passed, 4 skipped, 8 subtests; one unrelated flaky test (`test_shutdown_leaves_no_orphan_browser_processes`) failed in the full run but passes in isolation. No prior test weakened. Remaining limitations: rotation endpoint is service-level only; no automated retention job; no real CZDS/SSLMate integration; conflict resolution is flag-only; no live customer DNS verification; CT enrichment remains disabled.

## 10. Deployment prerequisites

Owner-approved: production key management, retention policy, conflict-resolution workflow, provider licensing, rate-limit values, and a staged rollout with rollback. No deployment was performed.
