# CP9.2H — Domain Verification Rollout and Operations Plan

Status: plan only. No deployment stage was executed.

## 1. Environment requirements

- PostgreSQL with migration `0011_domain_ownership` applied by the migration role.
- Application connects as restricted `proteus_app`; no BYPASSRLS.
- One backend worker (MVP constraint), HTTPS public base URL and explicit allowed origins.
- `PROTEUS_DOMAIN_VERIFICATION_KEY` provisioned from the platform secret store; never in Git or images.
- Test fixture env `PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE` must be unset in staging and production; startup rejects it.

## 2. HMAC key provisioning and rotation

1. Generate ≥32 characters from a CSPRNG; store as the active secret.
2. Set optional `PROTEUS_DOMAIN_VERIFICATION_KEY_ID` (e.g. `2026-11-a`) for operator labeling.
3. Rotation: set new key active and old key as `PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY` with a distinct ID; keep for ≥24h; confirm no challenges remain under the old key; remove it.
4. Emergency: remove previous key and cancel pending challenges; reissue challenges; never fabricate ownership evidence.
5. Lost key: revoke affected verifications through the normal audited path, then reissue. Backups of the secret are owner-controlled.

## 3. Migration procedure

- Preflight: confirm head `0010_user_preferences`, backup, verify no long-running writes.
- Apply `0011_domain_ownership` with the migration role; verify application startup and `/health/ready`.
- Downgrade drops tables, policies and functions and is destructive to ownership evidence: do not use on a populated production database. Use forward-fix or feature-disable rollback instead.
- Tested upgrade/downgrade/upgrade on disposable PostgreSQL.

## 4. Rate limits (MVP matrix)

| Action | Limit | Dimension |
|---|---|---|
| Domain creation | 10/hour | authenticated user |
| Challenge creation | 10/hour | user |
| Challenge rotation | 10/hour | user |
| Verification attempt | 20/hour | user, plus 3 attempts per challenge |
| Revocation | 10/hour | user |

Limits are availability controls, not authorization. Monitor 429 rates; adjust only with evidence.

## 5. Retention

- Pending challenges: retain until expiry (24h) plus operational audit window; no destructive job enabled.
- Expired/completed challenges and token digests: retain as audit metadata; digests are not secrets but should follow the same retention as verification events.
- Ownership evidence and verification history: proposed 12 months; deletion job intentionally disabled pending owner approval.
- Revoked records: retain metadata for audit; status already UNKNOWN.
- Backups must follow the same policy; documented as owner decision.

## 6. Monitoring

Metrics (no token values, no cross-tenant metadata): `domain_add_total`, `challenge_created_total`, `challenge_rotated_total`, `verify_success_total`, `verify_failure_total{reason}`, `dns_timeout_total`, `dns_temporary_failure_total`, `challenge_expired_total`, `rate_limit_rejected_total`, `ownership_conflict_total`, `database_error_total`, `verification_key_config_invalid_total`. Use existing structured logging/monitoring; high-cardinality labels only for reason codes.

## 7. Staged rollout

| Stage | Scope | Entry criteria | Exit / rollback triggers |
|---|---|---|---|
| 0 Isolated validation | disposable PG, mocked DNS, real FE/BE | CI green, migration tested | any security test failure → stop |
| 1 Controlled staging | staging env, project-controlled domain, fixture/authorized DNS | owner secret provisioned, production config validation passes | key/config errors, DNS failures, RLS errors → disable router |
| 2 Internal pilot | internal organizations only | stage 1 monitoring clean for one cycle | conflicts, 429 surge, UX defects → revert router |
| 3 Limited customer pilot | small approved cohort | stage 2 evidence, retention/conflict process documented | unauthorized transition or tenant isolation issue → immediate disable |
| 4 General availability | all tenants | owner approval and operational evidence | standard incident process |

No deployment was executed in this checkpoint.

## 8. Rollback

- Application: remove/disable `domain_ownership_router`; prior API behavior restored. Schema 0011 remains compatible with older app versions (additive tables only).
- Pending challenges: disabling the router leaves them PENDING; they expire naturally. Re-enable only after reviewing key configuration.
- Verified ownership: retained as evidence; no destructive cleanup.
- Secret rotation rollback: restore previous key as active while keeping current as previous for 24h.
- DNS failures: display safe outcomes; never revoke ownership automatically.
- Database restoration: last resort; migration downgrade is destructive and not recommended on populated databases.

## 9. Incident response

1. Disable router / rotate key for suspected token exposure.
2. Revoke affected verifications through audited API; notify owners.
3. Review `domain_verification_audit` by organization/domain/reason code.
4. Preserve evidence; do not delete records during incident.
5. Re-enable after fix and browser E2E rerun.

## 10. Operator checklist and approvals

- [ ] Secrets provisioned and rotation IDs recorded.
- [ ] Production config validation passes (key length, HTTPS, origins, one worker, no fixture).
- [ ] Migration applied and health check green.
- [ ] Rate limits and monitoring observed.
- [ ] Retention and conflict workflow approved.
- [ ] Project-controlled DNS domain authorized for live validation (currently missing).
- [ ] Staged rollout and rollback owner sign-off.

Owner approvals required: deployment authorization, secret management, retention deletion job, conflict adjudication process, live DNS domain authorization, provider/cost decisions.
