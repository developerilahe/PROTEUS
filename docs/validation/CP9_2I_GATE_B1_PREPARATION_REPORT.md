# CP9.2I Gate B1 — Staging Preparation Report

## 1. Scope and result

Gate B1 only: repository/deployment audit, architecture design, offline artifact preparation, documentation and local validation. No cloud resources, external database connections, deployments, migrations or DNS changes.

- Baseline SHA: `0a07dffec2c22bc9b73b4d2f41085eb8277e2df1`
- Final SHA: recorded in the final checkpoint response after commit/push.
- Gate B1 decision: **PASS — READY FOR OWNER AUTHORIZATION**.

## 2. Repository preflight

Branch `main`, clean working tree, local and remote synchronized, no uncommitted teammate work. Alembic head `0011_domain_ownership`. No new teammate commits after the baseline.

## 3. Existing deployment capabilities

Already present and preserved: `Dockerfile` (Python 3.14 slim, non-root, Chromium + OS libraries, healthcheck, one uvicorn worker), `fly.toml` (one 1 GB shared machine, HTTPS, one process, no auto-stop), `.dockerignore`, `deploy/staging.env.example`, `deploy/production.env.example`, `deploy/requirements.txt`, `scripts/write_pages_redirects.mjs`, `scripts/verify_staging.py`, `scripts/ci/verify_chromium_sandbox.py`, `tests/test_cp8_deployment_manifest.py`, and `docs/deployment/CP8_STAGING_DEPLOYMENT_PLAN.md`. CI workflows build/test only; no deploy stage.

## 4. New configuration changes

- `deploy/staging.env.example`: added placeholder HMAC key, key ID, optional previous key/ID, explicit DNS-fixture prohibition note, and staging database marker placeholder. Required because production startup validation fails closed without the HMAC key.
- `scripts/verify_staging.py`: corrected expected migration revision from `0010_user_preferences` to `0011_domain_ownership` and extended the read-only RLS/FORCE RLS check to all four domain ownership tables.
- `tests/test_cp8_deployment_manifest.py`: added tests for the staging HMAC placeholders and the current migration head target.
- New reports: staging architecture, this preparation report, and the Gate B owner approval package. No competing deployment system was introduced.

## 5. Hosting comparison and recommendation

See `docs/architecture/CP9_2I_GATE_B_STAGING_ARCHITECTURE.md`. Current provider rates (checked 2026-11-28): Fly shared-cpu-1x 1 GB `iad` ≈ $6.70/mo; Cloudflare Pages Free $0 (500 builds/mo, unmetered static bandwidth); Neon Free $0 (100 CU-hours/project, limited storage) or Launch $0.106/CU-hour plus $0.35/GB-month (typical staging estimate $5–20/mo). VPS fallback ≈ $7–9/mo estimate with higher operational burden. Recommendation: Fly + Pages + separate Neon; VPS fallback if the Fly Chromium sandbox gate fails.

## 6. Security considerations

Single-worker constraint is enforced in code and manifest. Browser sandbox remains enabled; no `--no-sandbox`. Same-origin `/api/*` proxy preserves cookies/CSRF. Database identity must be proven by platform resource ID plus a database-side marker; `db_safety.py` test guards remain unchanged. No real secrets, hosts or account identifiers were added.

## 7. Database isolation and migration

Dedicated staging database with fresh credentials, TLS `verify-full`, restricted `proteus_app` and migration-only `proteus_owner` roles, no shared Neon dev/prod data. Migration procedure is documented; `0011_domain_ownership` SQL was validated on disposable PostgreSQL in Gate A-R. No external migration was executed.

## 8. Playwright readiness

`Dockerfile` installs Chromium and required OS libraries; `scripts/ci/verify_chromium_sandbox.py` and `scripts/verify_staging.py --browser-gate` provide offline/post-deploy checks. Navigation/extraction timeouts and concurrency semaphore are configured in `core/inspection/browser.py`. The browser sandbox on the chosen Fly runtime remains **UNVERIFIED** and must be gate-checked before accepting staging; no sandbox weakening is permitted.

## 9. Frontend readiness

Production build, SPA fallback and `_redirects` generation are prepared; teammate `serve.mjs`, package scripts, Proteus scene and CSS remain untouched. Domain Management is mounted under organization scope; tokens are never persisted client-side.

## 10. Local validation (executed)

- Backend manifest/template tests including the two new tests.
- Full available backend suite (offline Mode A where no database is configured; database-backed tests skip with clear reasons).
- Frontend tests, TypeScript lint and production build.
- Secret-placeholder scan of changed files.
- Exact results are recorded in the final checkpoint response; CI on final SHA is verified after push.

## 11. Outstanding owner decisions

B-01 through B-15 in `docs/operations/CP9_2I_GATE_B_OWNER_APPROVAL_PACKAGE.md`. Technical preparation is complete; staging and DNS remain blocked on authorization and infrastructure identities.

## 12. Gate B1 decision

**PASS — READY FOR OWNER AUTHORIZATION.** Gate B2 must not begin until B-01–B-08 and B-14–B-15 (and B-09/B-10 if live DNS validation is desired) are explicitly approved.
