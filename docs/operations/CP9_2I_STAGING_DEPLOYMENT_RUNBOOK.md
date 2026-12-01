# CP9.2I Gate B — Staging Deployment Runbook (NOT TO BE EXECUTED)

**Status:** template only. Gate B authorization has not been granted. Do not execute any step until the owner decisions in `CP9_2I_OWNER_APPROVAL_CHECKLIST.md` are approved and the domain-ownership feature conflict is resolved.

## 0. Blocker precondition

**RESOLVED by CP9.2I-R.** The owner approved Option A and the validated feature was restored while preserving the teammate's unrelated changes (`docs/validation/CP9_2I_R_DOMAIN_OWNERSHIP_INTEGRATION_RECOVERY_REPORT.md`). The remaining preconditions below still require explicit owner authorization; no step has been executed.

## 1. Preconditions

- Written Gate B authorization with named operator and change window.
- Restore decision for domain-ownership feature (or formal retirement).
- Dedicated staging backend, frontend and PostgreSQL identities.
- Explicit staging environment marker verified independently of the database URL.
- Owner-provided, project-controlled DNS test domain and TXT modification permission.
- Secrets available in the approved secret store; no values in Git, chat or logs.

## 2. Environment identification

- [ ] Confirm `PROTEUS_ENV=staging` from the deployment platform, not from a local file.
- [ ] Confirm database identity with two independent checks (platform resource ID + read-only role query such as `current_database()`, `inet_server_addr()`, not the URL alone).
- [ ] Abort if identity is ambiguous or matches shared Neon development/production.
- [ ] Confirm frontend/backend origins are HTTPS and staging-specific.

## 3. Secret provisioning

- [ ] Generate `PROTEUS_DOMAIN_VERIFICATION_KEY` (≥32 chars, CSPRNG) and record only its ID.
- [ ] Set optional previous key/ID only during a documented rotation window.
- [ ] Set `PROTEUS_RATE_LIMIT_SECRET` (≥16 chars) from the staging secret store.
- [ ] Confirm `PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE` is unset; production-grade startup validation rejects it.
- [ ] Verify startup fails closed with missing/short keys.

## 4. Backup and migration

- [ ] Take a verified staging database backup; record backup ID and restore check.
- [ ] Confirm migration head is `0010_user_preferences` or an approved forward path.
- [ ] Apply migration `0011_domain_ownership` with the migration role only.
- [ ] Verify tables, FORCE RLS, policies, definer grants and restricted app privileges.
- [ ] Run `/health/ready` and existing API smoke tests.

## 5. Deployment

- [ ] Deploy backend with staging env; deploy frontend build with staging API origin.
- [ ] Confirm authentication, organization selection and unrelated smoke scans still work.
- [ ] Confirm Domain Management is only reachable for authenticated active members.

## 6. Authorized live DNS test

- [ ] Add the authorized domain in staging Domain Management.
- [ ] Generate challenge; record TXT host and value securely (never in permanent reports).
- [ ] Publish the exact TXT record at the approved DNS provider.
- [ ] Wait for propagation; perform one bounded verification request.
- [ ] Confirm VERIFIED in UI, refresh, inspect history, revoke, refresh again.
- [ ] Remove temporary TXT record if authorized; record safe evidence (timestamps and outcome only).
- [ ] Abort and report if the domain or DNS permission is not explicitly approved.

## 7. Monitoring

Observe safe metrics: verification success/failure by reason, DNS timeout/SERVFAIL, challenge expiry, rate-limit rejection, conflicts, DB errors, invalid key configuration. No tokens, raw TXT values or sensitive tenant IDs in logs or labels.

## 8. Rollback

- Disable the domain-ownership router/feature flag; older app versions remain schema-compatible.
- Pending challenges expire naturally; verified evidence is preserved.
- For key compromise: remove previous key and cancel pending challenges; reissue.
- Do not run destructive migration downgrade on a populated staging database; use forward fix.
- Restore database backup only as a last resort with owner approval.

## 9. Incident response and cleanup

- Disable feature, rotate key, preserve audit records, notify owner, review audit by domain/reason, re-enable only after browser E2E rerun.
- Remove temporary DNS records, temporary fixtures and disposable test data after the test window.
- Collect evidence: timestamps, safe reason codes, migration ID, health checks, screenshots with tokens redacted.

## 10. Operator sign-off

No step in this runbook has been executed. Gate B requires explicit owner authorization.
