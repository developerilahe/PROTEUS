# CP9.2H — Domain Ownership Security Closure

**Decision:** no critical or high-severity findings remain in the implemented scope. Production deployment is not authorized by this checkpoint.

## 1. Threat review and findings

| ID | Severity | Component | Finding | Root cause | Remediation | Status |
|---|---|---|---|---|---|---|
| F-01 | Medium | HMAC key config | Any non-empty string accepted as verification key; no startup validation; weak/predictable keys possible in production | `server_key()` only checked presence | Require ≥32 characters, reject empty/short/identical previous key, validate at production startup via `core.deployment.validate_production_config()`, generic 503 at API on invalid config | REMEDIATED + tested |
| F-02 | Medium | Key rotation | Changing the key silently invalidated all pending challenges; no rotation window | Single-key verification | Active + optional previous key, both compared in constant time; key IDs via env for operator labeling; retired key removed after 24h challenge window | REMEDIATED + tested |
| F-03 | Low | E2E fixture | No controlled DNS fixture existed, forcing mocked unit tests only | System resolver only | Test-only JSON fixture hook with path env; rejected by production startup validation; no customer data | REMEDIATED + tested |
| F-04 | Low | Frontend | Verification error/success message was cleared immediately by the post-action reload | `load()` reset status | `load()` no longer clears status; errors remain visible | REMEDIATED + browser retest |
| F-05 | Info | Conflict handling | Cross-tenant duplicate claims flag both parties but require manual adjudication | No support workflow in MVP | Safe unresolved CONFLICTED state; boolean-only definer functions; documented manual process | RESIDUAL (accepted for pilot) |
| F-06 | Info | Retention | 12-month audit retention proposed but destructive job intentionally absent | Owner approval required | Schema/policy hooks only; no deletion job | RESIDUAL (owner decision) |
| F-07 | Info | Live DNS | No project-controlled authorized DNS zone available | Authorization gate | Live public DNS validation reported BLOCKED | RESIDUAL (rollout prerequisite) |

Critical findings: **0**. High findings: **0**.

## 2. Key management and rotation

- Env vars: `PROTEUS_DOMAIN_VERIFICATION_KEY` (required, ≥32 chars), optional `PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY` (≥32 chars, different from active), optional key IDs for operator labeling.
- Missing/short/identical keys fail closed at startup in production and return a generic 503 on mutation endpoints without exposing the reason or value.
- HMAC-SHA256 digests; plaintext token returned only on creation/rotation; no secrets in Git, logs, API responses or audit records.
- Rotation procedure: set new key as active and old key as previous with IDs; keep previous for ≥24h (the challenge TTL); verify successful completions; remove previous key. Emergency revocation: remove previous key and cancel pending challenges. Accidental key loss: challenges created under the lost key fail as TOKEN_MISMATCH; revoke and reissue — no ownership evidence is fabricated.
- Key backup/recovery is an owner responsibility; no production secret store was introduced.

## 3. Tenant isolation and conflict safety

- FORCE RLS and tenant policies verified on all four ownership tables using the restricted application role.
- Definer functions for conflict checking use a minimal non-RLS claim index and reveal only a boolean; no function exposes another organization's identity, domains, challenges or evidence. Search paths are pinned; EXECUTE only to `proteus_app`.
- Adversarial checks: cross-tenant reads 404; cross-tenant revocation/rotation/challenge access rejected; duplicate claims cannot hijack a verified record; both parties see CONFLICTED.

## 4. DNS verification security

- Server-constructed TXT name, TXT-only, system resolver or test fixture, 3s timeout, 10 records/4KB caps, multi-string TXT support, CNAME not followed, no HTTP requests, no SSRF regression.
- NXDOMAIN/timeout/SERVFAIL/fixture errors are safe outcomes and never imply non-ownership; empty TXT is propagation pending.
- Domain scope: apex and descendant only; public suffixes, IPs, localhost, reserved/special-use names including `.example`, wildcards and malformed IDNA rejected; successful challenge proves DNS control at observation time, not legal brand ownership.

## 5. Concurrency, RLS and privileges

- Six-way DB completion race yields exactly one VERIFIED transition.
- Conditional updates plus row locks prevent replay, rotation/revocation races and stale completions.
- 3-attempt cap is atomic in SQL; rate limits use the existing shared limiter.
- Application role has no DELETE on domain tables; evidence and audit are append-only; no definer accepts arbitrary SQL.

## 6. Remediation verification

All remediated findings have regression tests (`tests/cp92h/test_readiness.py`, `tests/test_domain_ownership.py`) and browser retests: incorrect TXT message visible, rotation issues a new value, verified/revoked states persist. Full backend and frontend checks are green in CI.

## 7. Security decision

**No critical or high-severity defect remains.** The feature is technically ready for a controlled staging approval once owner actions (secret provisioning, retention, conflict workflow, live domain authorization) are complete. This checkpoint does not authorize deployment.
