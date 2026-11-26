# CP8 Staging Readiness Report

**Initial SHA:** `f1086d146932c32aeacdabcedbfca3a88a42a33a`
**Final SHA:** `12c159929aef50ffdf37e106e81b8dc24a6f0810` (the documentation commit recording these identifiers is the current tip).
**Status:** PREPARED — awaiting explicit owner approval. No infrastructure was provisioned and no hosted deployment was performed.

## Changes implemented

- `fly.toml`: one-process Fly manifest with 1 GB shared VM, min/auto machine count 1, no auto-stop, `/health/live` check, explicit one-worker env, no secrets.
- `scripts/write_pages_redirects.mjs`: generates Cloudflare Pages `_redirects` from an approved HTTPS `PROTEUS_API_ORIGIN`; no hardcoded domain.
- `deploy/staging.env.example`: sanitized staging placeholders using production-grade security guards.
- `scripts/verify_staging.py`: read-only HTTP, database revision/role/RLS checks and optional sandboxed Chromium launch gate; prints no secrets.
- `tests/test_cp8_deployment_manifest.py`: manifest, template and redirect-script invariants.
- `docs/deployment/CP8_STAGING_DEPLOYMENT_PLAN.md`: provider choice, cost, setup, migration, smoke tests, rollback and the owner approval request.

## Local validation

- Full backend suite on isolated PostgreSQL: **939 passed, 2 skipped, 1 failed** — only the documented Windows-local FUP-QA-001 browser-cleanup flake. A separate orchestrator test failed once during a run with concurrent browser load and passed in isolation and on the clean rerun; no code change was needed. Alembic head `0010_user_preferences`, exit 0.
- Manifest/config tests: 5 passed.
- Frontend: 86 tests passed, lint 0, production build 0.
- Backend Docker image: previously built successfully in CP7 with Chromium 1255 and non-root runtime; no staging-specific Dockerfile change was made.
- Production configuration guard: passes with a valid HTTPS staging configuration; fails closed on insecure origins, short secret or multi-worker settings.
- Health endpoints: liveness 200; readiness 200/503 with/without database availability.
- Shared Neon: revision `0010_user_preferences`, unchanged data counts, recovery branch preserved. Read-only only.

## GitHub CI

Backend run `45779070676` (check `139769812199`) and frontend run `45779070711` (check `139769812287`) both completed with **success** on `12c15992`.

## Security verification

No credentials, domains or endpoints were hardcoded; manifest and templates contain placeholders only. Single-worker topology is enforced in `fly.toml`, Dockerfile and production config guard. CSRF, secure cookies, same-origin `/api/*` routing, organization authorization and RLS are preserved. `scripts/verify_staging.py` prints no URLs, tokens or secrets.

## Infrastructure readiness

Repository artifacts are ready. Missing external prerequisites: owner Fly.io/Cloudflare/Neon accounts and payment methods, approved staging hostname/DNS, separate staging Neon database and credentials, provider secrets, and verification of Fly.io Chromium sandbox support.

## Outstanding blockers and owner approval gate

The owner must approve the exact plan in `docs/deployment/CP8_STAGING_DEPLOYMENT_PLAN.md`: providers, topology, ~$12–25/month recurring cost, domain/DNS decision, secrets, database isolation, rollback and known limitations. No cloud resources, DNS changes, secrets or deployments are authorized by this task. Playwright sandbox compatibility on the selected Fly runtime is explicitly unverified and is a hard gate before hosted browser validation.

## Decision

**PREPARED, AWAITING OWNER APPROVAL.** No blocking code or configuration defect was found in local validation; deployment remains intentionally unexecuted.
