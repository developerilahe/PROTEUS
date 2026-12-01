# CP9.2G Phase A — Domain Ownership Verification Design

**Status:** design and isolated prototype only. No production migration, endpoint, frontend change or deployment.

## 1. Current architecture evidence

- Multi-tenancy: `tenancy/context.py`, `tenancy/authz.py` (OWNER/ADMIN/MEMBER/VIEWER; `require_admin`), `tenancy/db_context.py` (`set_organization_context`), `persistence/deps.py::get_header_tenant_context` validates active membership from `X-Organization-Id` and sets both user and organization DB context.
- Data model: `db/models.py::Organization`, `OrganizationMembership` with unique org/user, active-owner and RLS-oriented table args; CP5.1 added RLS/FORCE RLS conventions for organization-scoped tables.
- Rate limits: `core/ratelimit.py::SharedRateLimiter`, `tenancy/rate_limit.py` uses shared PostgreSQL-backed limits as availability controls.
- Domain normalization: `core/normalize.py` (`to_ascii`, `registrable_domain`, `is_valid_domain`, `MULTI_PART_SUFFIXES`).
- DNS stack: `core/resolver.py::DynamicResolver` (8-request live cap), `core/enrichment/dns.py`, `core/discovery/secure_http.py` allowlisted fetch.
- Frontend: `frontend/src/app/pages/OrganizationsPage.tsx`, `SettingsPage.tsx`, `frontend/src/api/organizations.ts`.
- CP9.2F ownership model and CP9.2E candidate observation schema are reused, not copied into production.

## 2. DNS TXT verification workflow

1. Owner/admin opens Domain Management and submits a domain.
2. Backend normalizes/validates (`_proteus-verify.<normalized_apex_or_subdomain>`).
3. Backend creates a pending `OrganizationDomain` and a 256-bit single-use challenge.
4. Frontend shows TXT host and `proteus-verification=<token>` once; only a keyed digest is persisted.
5. Customer adds the TXT record at their DNS provider.
6. Customer clicks Verify; backend performs a bounded TXT-only lookup at the server-controlled name.
7. Exact keyed-digest match marks the challenge VERIFIED and the domain VERIFIED_OWNED, with timestamps and evidence.
8. Failures are classified; transient failures never become negative ownership evidence.
9. Re-verification, rotation, revocation and conflict handling follow the lifecycle below.

## 3. Domain normalization and validation

Accepted: valid ASCII/IDNA DNS name, 2+ labels, label ≤63, total ≤253, normalized to lowercase ASCII, trailing dot stripped, mixed case folded. Rejected: IP literals, localhost, wildcard labels, single-label/public-suffix-only names (`com`, `co.uk`), reserved/special-use names (`example.com/.net/.org`, `.test`, `.invalid`, `.localhost`), malformed Unicode, over-long labels. IDNA example: `bücher.example` → `xn--bcher-kva.example`.

Scope: verification of `acmecorp.com` covers that exact name and descendants (`login.acmecorp.com`); verification of a subdomain does not cover its parent; verification of an apex does not cover explicitly authorized/delegated subdomains owned by another party.

## 4. Token lifecycle and security

- 32 random bytes (256 bits) from `secrets.token_bytes`, base64url encoded.
- Stored value: HMAC-SHA256 digest under a server-side key; plaintext never persisted or logged.
- Binding: organization_id + organization_domain_id + normalized domain + server-controlled TXT name.
- Expiry: 24 hours proposed default.
- Single use: on success challenge becomes VERIFIED; replay returns `NO_PENDING_CHALLENGE`.
- Rotation cancels the pending challenge and issues a fresh one; old token fails.
- Attempts: max 3 per challenge; rate limits 5 challenges/domain/hour and 10/organization/hour.
- Constant-time digest comparison via `hmac.compare_digest`.
- Concurrency: registry lock; exactly one winner in a 6-thread race prototype.

## 5. Ownership registry and schema proposal

Proposed tables (no migration created):

- `organization_domains`: id, organization_id, normalized_domain, display_domain, scope (apex/subdomain), verification_status, verification_method, verified_at, verification_expires_at, last_checked_at, created_by, created_at, updated_at, revoked_at. Unique `(organization_id, normalized_domain)`.
- `domain_verification_challenges`: id, organization_id, organization_domain_id (composite FK with organization_id), token_digest, dns_record_name, created_at, expires_at, completed_at, cancelled_at, attempt_count, challenge_status.
- `ownership_evidence`: id, organization_id, organization_domain_id, evidence_type, evidence_reference, observed_at, collected_at, expires_at, provenance, verification_method.

Follow CP5.1 conventions: organization_id in every table, FK composite `(id, organization_id)` where applicable, `FORCE ROW LEVEL SECURITY` with `USING/CHECK organization_id = current_setting(...)` and a SECURITY DEFINER context setter, indexes on `(organization_id, created_at)`. No global uniqueness on normalized_domain unless owner approves a business rule; conflicts are flagged instead.

## 6. RLS and RBAC

Reuse `tenancy.authz`: view roles owner/admin/member/viewer; add/issue/verify/rotate/revoke restricted to owner/admin (`require_admin`). API tenant context must come from `get_header_tenant_context` (active membership), never a client-supplied organization_id alone. CSRF middleware on state-changing routes. RLS prevents cross-tenant reads even if an endpoint mistakenly omits a filter.

## 7. Verification state transitions

Challenge: `PENDING → VERIFIED | EXPIRED | CANCELLED | FAILED`. Ownership: `UNKNOWN → VERIFIED_OWNED → UNKNOWN (expiry/revocation); UNKNOWN → VERIFIED_AUTHORIZED → UNKNOWN; any verified state + second verified org/domain → CONFLICTED`.

A failed DNS lookup, NXDOMAIN, SERVFAIL, timeout or propagation delay does **not** imply VERIFIED_NOT_OWNED. Challenge expiration does not imply maliciousness. Conflict is never silently resolved.

## 8. Re-verification, revocation, audit

Proposed defaults requiring owner approval: re-verification every 90 days (shorter than CP9.2F's proposed 365 days because DNS control can change and 365 days is too long for a monitoring product), reminder at day 75, evidence grace 7 days, retention 12 months after revocation. One audit event per add/issue/rotate/verify/revoke/conflict with organization, actor, domain, outcome and timestamp; no token in audit detail.

## 9. Proposed REST API

`GET/POST /api/organizations/{org_id}/domains`; `GET .../domains/{domain_id}`; `POST .../verification-challenges`; `POST .../verify`; `POST .../revoke`; `GET .../verification-history`. Full request/response, RBAC, CSRF, rate-limit and error-code contract in `tests/cp92g/api.py`. No production route was created.

## 10. Frontend UX specification

Domain list shows domain, status, method, last verified and expiry. Add-domain dialog validates client-side but trusts server. Instructions show TXT type, server-controlled host, value, copy buttons, expiry and verify/regenerate actions. States include verified, pending propagation, expired, DNS unavailable, incorrect TXT and conflict; no success before backend confirmation; propagation delay is not a security failure; accessible status indicators and responsive layout. Specification in `tests/cp92g/frontend.py`; no production frontend change.

## 11. CT enrichment integration

`Verified organization domain → existing candidate discovery → CP9.2F ownership gate → bounded CT enrichment → existing evidence assessment`. SSLMate CT Search remains experimental and is never called by the prototype. CT observations carry provider, issuance id, observed/collected timestamps, provenance, historical freshness and failure state; they never produce risk points by themselves. Prototype result: 0 investigation-eligible CT candidates and 0 threat points for an unknown-ownership candidate.

## 12. Operational considerations and rollback

Rate-limit defaults are availability controls, not authorization. DNS lookups are TXT-only at server-controlled names with timeout, record-count and byte caps; no user-controlled resolver. Cache hits must not bypass ownership checks. Rollback: per-source feature flag, restore permutation-only discovery, preserve persisted evidence, and audit any ownership decisions used. No Redis/Celery/Kafka introduced.

## 13. Owner approval gate for Phase B

Required decisions: registry schema, domain uniqueness/conflict policy, TXT record format, 24h token expiry, 90-day re-verification and evidence lifetime, RBAC matrix, API contracts, frontend UX, CT provider access and cost cap, retention, security review, rollback. Proposed defaults are not approved values.
