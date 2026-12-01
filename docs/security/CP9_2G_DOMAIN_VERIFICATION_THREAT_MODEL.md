# CP9.2G Phase A — Domain Verification Threat Model

**Scope:** proposed DNS TXT ownership verification for a multi-tenant SaaS. Prototype evidence only; no production deployment.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Cross-tenant domain takeover | Membership-checked tenant context from `X-Organization-Id`; RLS on all domain/challenge/evidence tables; registry reads/writes scoped by organization_id; prototype confirms cross-tenant domain and challenge reads return none | RLS policy correctness must be tested in Phase B with real PostgreSQL; application-layer checks alone are insufficient |
| Challenge disclosure across tenants | Token shown once in creation response; only keyed digest persisted; challenge read API scoped to organization | Frontend must avoid caching instructions in shared state; audit detail contains no token |
| Token guessing | 256 bits entropy from `secrets.token_bytes`; HMAC-SHA256 digest under server key | Server key management and rotation must be designed in Phase B |
| Token replay | Single-use status transition; replay returns `NO_PENDING_CHALLENGE`; prototype confirms one winner on replay | Requires transactional update in production to avoid races between read and status write |
| Rotated/cancelled token use | Rotation cancels old challenge; cancelled challenges cannot verify; prototype confirms old token fails | Clock skew between cancellation and propagation must be handled |
| DNS spoofing / cache poisoning | Exact expected value match via constant-time digest comparison; TXT-only query at server-controlled name; no arbitrary resolver endpoint | Public DNS is untrusted; DNSSEC validation is advisory only and not assumed for MVP |
| Delegated subdomain ambiguity | CNAME at verification name is reported and never followed; verification scope covers exact name and descendants only; delegated/authorized subdomains require separate proof | Authoritative delegation rules need owner business decision |
| Stale ownership | 90-day proposed re-verification, 7-day grace, evidence expiry returns UNKNOWN; prototype confirms expiry → UNKNOWN | Interval is a proposed default, not approved; domain transfer can occur between checks |
| Conflicting ownership claims | Same domain verified by two orgs sets CONFLICTED in both; CP9.2F eligibility blocks CONFLICTED; prototype confirms both states | Global exclusivity vs multi-tenant conflict policy needs owner decision |
| Rate-limit bypass | 5 challenges/domain/hour, 10/org/hour, 3 verify attempts/challenge, shared PostgreSQL limiter convention | Distributed bypass across org identities requires abuse monitoring |
| DNS resolver abuse | No user-controlled query name, record type or resolver; bounded TXT records (10) and response bytes (4096); timeouts and retries capped | Resolver availability remains an external dependency |
| Audit-log exposure | Audit events include org, actor, domain, outcome and timestamps; no token value | Retention and log access policy need owner approval |
| Domain transfer / takeover after verification | Re-verification and revocation APIs; evidence expiry; conflict handling | Transfer detection is periodic, not instantaneous |
| Unauthorized verification by member/viewer | RBAC matrix uses existing `require_admin` for mutations; viewers only read | Must be enforced on every proposed endpoint in Phase B |
| TOCTOU / concurrent verification | Prototype uses a lock and single-use transition; exactly one VERIFIED among 6 concurrent attempts | Production needs DB-level conditional update (`WHERE status='PENDING'`) rather than process lock |
| Maliciousness escalation from ownership | Ownership association produces no threat points; CP9.2F gate used for CT; prototype confirms 0 points | Future integrations must keep this separation |
| NXDOMAIN/SERVFAIL misinterpreted | Inconclusive failure classes never produce `VERIFIED_NOT_OWNED`; propagation delay returns distinct reason | Misconfigured DNS can still delay verification; UX must explain it neutrally |
| Internal/special-use domain verification | IP, localhost, public suffix, reserved names and wildcards rejected in prototype | Production must align with authoritative suffix list policy |

## Security review conclusion

The prototype demonstrates the required security-critical behavior offline: bounded, credential-free, tenant-isolated, single-use, expiring, auditable verification with safe conflict and failure handling. The main residual risks are production-concurrency enforcement, RLS correctness, server-key management and unresolved business policy (uniqueness, delegation, retention). Phase B must address these before any production use.
