# CP9.2G Phase A — Domain Verification Readiness Report

**Decision:** PASS WITH LIMITATIONS — Phase A design, isolated prototype, tests and threat model are complete; owner decisions and Phase B implementation remain required.

## 1. Baseline SHA

Initial SHA `017c7f862b6ffc22058c4e11598a8d59b8cb30de`; clean tree, remote synchronized 0/0. No production file changed.

## 2. Existing architecture evidence

Verified actual code: `tenancy/authz.py` (OWNER/ADMIN/MEMBER/VIEWER, `require_admin`), `tenancy/db_context.py`, `persistence/deps.py::get_header_tenant_context` (active membership + user/org DB context), `db/models.py` Organization/OrganizationMembership with unique and active-owner constraints, `core/ratelimit.py` shared limiter, `core/normalize.py`, `core/resolver.py` 8-request live cap, frontend OrganizationsPage/SettingsPage. No dedicated generic audit-log table exists; the design proposes one.

## 3. Experimental prototype

`tests/cp92g/` contains domain validation, 256-bit challenge generation with HMAC-SHA256 keyed digest, fake TXT resolver, tenant-isolated ownership registry, CP9.2F-compatible state transitions, CT enrichment gate, offline API/frontend design specifications, and 27 tests. No live DNS query is made; sockets are blocked by the benchmark runner.

## 4. TXT challenge test results

- Valid TXT: VERIFIED, state VERIFIED_OWNED, plaintext token not persisted.
- Incorrect token: TOKEN_MISMATCH; retry with correct value succeeds.
- Expired: CHALLENGE_EXPIRED, challenge EXPIRED.
- Replay: first VERIFIED, second NO_PENDING_CHALLENGE.
- Rotation: old CANCELLED, new PENDING, old token rejected.
- Cancelled: CANCELLED.
- Multiple TXT records and multi-string TXT: VERIFIED.
- NXDOMAIN → DNS_NXDOMAIN; CNAME → DNS_CNAME (not followed); SERVFAIL/TIMEOUT → DNS_INCONCLUSIVE (no negative evidence).
- Empty TXT (propagation): DNS_PROPAGATION_PENDING, explicitly not a security failure.
- Rate limits: 5 challenges/domain/hour enforced; 3 verify attempts/challenge.

## 5. Ownership-state tests

VERIFIED_OWNED on success; VERIFIED_AUTHORIZED via owner confirmation; UNKNOWN on expiry/revocation/provider failure/reserved; CONFLICTED when two organizations verify the same domain. Failed DNS never produces VERIFIED_NOT_OWNED. All states are CP9.2F-compatible.

## 6. Multi-tenant isolation

Cross-tenant domain lookup returns none; cross-tenant challenge lookup returns none; two organizations verifying the same domain are both flagged CONFLICTED. Audit events are organization-scoped. RBAC design reserves mutations for owner/admin.

## 7. Domain-scope behavior

Apex `acmecorp.com` covers descendants (`login.acmecorp.com`); subdomain verification does not cover parent. Rejected: IP literals, localhost, single-label/public suffix (`com`, `co.uk`), reserved names (`example.com/.net/.org`, `.test/.invalid/.localhost`), wildcards, over-long labels, malformed Unicode. IDNA normalized `bücher.example` → `xn--bcher-kva.example`; trailing dot and mixed case normalized.

## 8. Security findings

Token secrecy PASS (digest only, constant-time comparison, 256-bit entropy); concurrency PASS (exactly 1 VERIFIED among 6 simultaneous attempts); no automatic risk escalation PASS (0 threat points from ownership and CT). Residual risks: production DB-level atomic status update, RLS policy verification, server-key management, conflict/uniqueness business rule, retention policy. See `docs/security/CP9_2G_DOMAIN_VERIFICATION_THREAT_MODEL.md`.

## 9–11. API, frontend and CT readiness

API contract: 7 proposed endpoints with RBAC, CSRF, rate limits, idempotency, error codes and audit behavior (`tests/cp92g/api.py`). Frontend specification: domain list, add dialog, TXT instructions, result states, UX rules (`tests/cp92g/frontend.py`). Both are designs only. CT enrichment readiness: prototype reuses CP9.2E observations and CP9.2F ownership gate; no provider call, 0 investigation-eligible candidates and 0 threat points. CT remains experimental and not production-approved.

## 12. Migration requirements

Proposed tables: `organization_domains`, `domain_verification_challenges`, `ownership_evidence` with organization_id in each, composite FKs, FORCE RLS policies, unique `(organization_id, normalized_domain)`, and indexes following CP5.1. No migration was created; Phase B requires a reviewed Alembic revision.

## 13. Unresolved decisions

Owner decisions: registry schema, multi-tenant uniqueness/conflict rule, TXT record format, token TTL (proposed 24h), re-verification interval (proposed 90 days), evidence lifetime (proposed 90+7 days grace), retention (proposed 12 months), RBAC confirmation, API and frontend contracts, CT provider access/cost cap, security review sign-off, rollback plan. Proposed values are not approved.

## 14. Test results

- CP9.2G prototype tests: **27 passed**.
- Targeted CP9.1 + CP9.2A–G: **154 passed**.
- Full backend suite: **810 passed, 418 skipped, 8 subtests passed** (baseline 783; +27 CP9.2G).
- No prior test weakened; no frontend production change. CI status on final SHA below.

## 15. CI status

Backend and frontend CI checks verified green on the final SHA (IDs in final response).

## 16. Phase B implementation plan

Only after explicit owner approval: (1) Alembic migration with RLS/FORCE RLS and composite FKs; (2) domain validation and challenge service using server-held HMAC key; (3) bounded TXT resolver adapter reusing existing DNS stack; (4) tenant-scoped REST routes via existing dependencies and `require_admin`; (5) Domain Management frontend; (6) re-verification worker and audit retention; (7) CT enrichment behind a feature flag with no automatic escalation; (8) security review, load/rate-limit tests and staged rollout with rollback.

## 17. Final decision

**PASS WITH LIMITATIONS.** Phase A produced working experimental code and evidence for every security-critical behavior, but production implementation is intentionally not performed and several policy decisions remain owner-owned.
