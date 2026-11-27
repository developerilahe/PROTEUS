# CP9.2I Gate A — Staging Readiness Report

**Decision:** GATE A BLOCKED — OWNER ACTION REQUIRED. Staging authorization and infrastructure are still missing.

> **CP9.2I-R update:** Sections 1–2 record the historical Gate A state at `86ef44e4`, when the teammate commit had removed the feature. The owner subsequently approved Option A, and `CP9.2I-R` restored the validated domain-ownership implementation while preserving the teammate's unrelated work. The integration conflict described below is therefore **RESOLVED**; see `docs/validation/CP9_2I_R_DOMAIN_OWNERSHIP_INTEGRATION_RECOVERY_REPORT.md`. Staging, DNS and deployment remain blocked pending owner authorization. Line 17 below overstates the `.env.example`/staging-template scope: the staging template was not modified by the teammate commit, and the validated `.env.example` also lacked that key.

## 1. Repository baseline and conflict

- CP9.2H baseline: `524b473f5a58f620ab63964046a7723bec649839`.
- On preflight, origin/main advanced to `9bfa8aa1` — `refactor: remove domain ownership feature`.
- The teammate change was integrated with a fast-forward (`git merge --ff-only`); no teammate work was overwritten, reset or deleted.
- Final integrated SHA for this audit: `9bfa8aa1083ca8e0667176979bb52aaf48db66b9`.

The teammate commit removes:
- `OrganizationDomain`, `DomainVerificationChallenge`, `OwnershipEvidence`, `DomainVerificationAudit` from `db/models.py`.
- `domain_ownership_router` import and registration in `app.py`.
- Verification-key and DNS-fixture checks from `core/deployment.py`.
- Domain API client functions and types from `frontend/src/api/organizations.ts` and the Domain Management mount from `OrganizationsPage.tsx`.
- `PROTEUS_DOMAIN_VERIFICATION_KEY` and related settings from `.env.example` / staging template.
- It leaves the `domain_ownership/` package, `tests/test_domain_ownership.py`, `tests/cp92h/`, migration `0011_domain_ownership.py`, and `DomainManagement.tsx` in the repository.

## 2. Concrete impact

- `pytest` cannot collect: `tests/test_domain_ownership.py` and `tests/cp92h/test_readiness.py` fail with `ImportError: cannot import name 'DomainVerificationAudit' from 'db.models'`.
- `npm run lint` fails: `DomainManagement.tsx` imports API functions that no longer exist.
- `npm test` passes (107 tests, 105 passed, 0 failed, 2 skipped) and `npm run build` succeeds, but TypeScript lint is red.
- CI on the integrated HEAD is therefore red before any CP9.2I change. No deployment was attempted.

This is a pre-existing integration defect introduced by the teammate commit, not by CP9.2I work. It cannot be resolved without an owner decision: either restore the domain-ownership production feature (overwriting the teammate's removal) or formally retire the feature and remove its orphaned code/tests/migration.

## 3. Environment inventory

| Component | Status | Evidence |
|---|---|---|
| Backend hosting | OWNER ACTION REQUIRED | no deployment workflow in `.github/workflows`; only uvicorn commands used in local validation |
| Frontend hosting | CONFIGURED BUT NOT VERIFIED | `frontend/serve.mjs` static server exists; staging template mentions Cloudflare Pages; no verified staging deployment |
| PostgreSQL | PROPOSED | `deploy/staging.env.example` references an isolated staging Neon database; no staging database identity provided |
| Secret injection | PROPOSED | env-var placeholders in `.env.example` and `deploy/*.env.example`; no secret store integrated |
| DNS | MISSING | no staging DNS zone or challenge domain identified |
| HTTPS | CONFIGURED BUT NOT VERIFIED | production config guard requires HTTPS and explicit origins; staging values are placeholders |
| CI/CD deployment | MISSING | CI builds/tests only; no deploy stage |
| Logging/monitoring | PROPOSED | application logs only; no staging metrics pipeline identified |
| Backup/restore | OWNER ACTION REQUIRED | migration runbook describes backup verification; no staging backup identity provided |

## 4. Environment isolation design

Gate A design (not executed): dedicated staging database with distinct identity, restricted application role and separate migration role; dedicated HMAC key and rate-limit secret; staging-only frontend/backend origins; no Neon development or production credentials; startup guard must verify an explicit `PROTEUS_ENV=staging` marker and an independently supplied database identity before any migration. Database URLs must never be printed or inferred solely from hostname.

## 5. Secret management

`PROTEUS_DOMAIN_VERIFICATION_KEY` (active, ≥32 chars), optional previous key and IDs must be provisioned from the owner secret store. Startup must fail closed when missing/invalid (verified in CP9.2H before the removal). After the teammate commit the production startup guard no longer validates this key and the staging template no longer provisions it — another direct consequence of the removal.

## 6. Migration and rollback

`0011_domain_ownership` still exists in `migrations/versions`, but its ORM models were removed. Applying it on a staging database would create tables with no application mapping. Downgrade is destructive. Feature-disable rollback remains the preferred strategy only if the feature is restored.

Migration rehearsal was verified on disposable PostgreSQL in CP9.2H; no new rehearsal was executed in Gate A because the target feature is absent.

## 7. Live DNS authorization

**LIVE DNS TEST — BLOCKED PENDING OWNER AUTHORIZATION.** No project-controlled domain or DNS modification permission was provided. No records were created or queried.

## 8. Conflict, retention and monitoring

The CP9.2H manual conflict policy, 12-month retention proposal (destructive cleanup disabled), and monitoring metric list remain documented but are not actionable while the feature is removed from production. All owner decisions remain PENDING.

## 9. Security findings

No new critical/high finding was introduced by Gate A. The blocking issue is integration: an approved feature was removed after its readiness review, leaving orphaned code, failing tests and failing lint. Resolving it requires owner authorization.

## 10. Tests and CI

- Backend: collection error (2 modules) on integrated HEAD; no test execution.
- Frontend: tests pass, build passes, lint fails (11 missing exports).
- CI on integrated HEAD is red before CP9.2I commits. No CP9.2I files were added to production code.

## 11. Gate B readiness

**NOT READY.** Gate B must not be executed. Owner must choose: restore the feature on a new branch with explicit approval, or retire it and remove orphaned artifacts. Only then can staging authorization, DNS domain approval and secrets be decided.
