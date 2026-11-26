# CP7 MVP Deployment Readiness Report

**Initial SHA:** `b3b0756c71db22cfe375456d62ec389489ac8e30`
**Final SHA:** `5c6f1278b23dbcbfd009993639f8c71d3e66d663` (the documentation commit recording these identifiers is the current tip).

## Architecture inventory

Backend starts with `uvicorn app:app --host 0.0.0.0 --port 8000 --workers 1`. Frontend is built to `frontend/dist` and served statically. FastAPI owns API routes, static legacy UI, health endpoints and `BackgroundTasks` scan execution. Persistence is PostgreSQL via SQLAlchemy/asyncpg; Alembic head is `0010_user_preferences`. Auth uses cookies, CSRF and explicit origin validation; tenancy uses header selection plus membership checks and RLS. Playwright Chromium is used for website inspection; screenshots are live artifacts, not durable objects.

## Implemented safeguards

- `core/deployment.py::validate_production_config()` runs at startup in production and fails closed on: missing/short rate-limit secret, insecure cookies, HTTP/localhost/wildcard origins, non-HTTPS public URL, and worker counts other than 1. No secret values are included in errors.
- Liveness `GET /health/live` and readiness `GET /health/ready`; readiness checks only database availability with no secrets, scans, AI calls or browser navigation.
- `Dockerfile` and `.dockerignore`: Python 3.14 slim, locked dependency source, Playwright Chromium plus OS libraries, non-root runtime, `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, explicit one-worker command, health check.
- `deploy/production.env.example`: sanitized production template with placeholders only.
- `docs/deployment/MVP_DEPLOYMENT_GUIDE.md`: architecture, hosting options, costs, migration procedure, secrets, health checks, backup/recovery, rollback and deployment checklist.
- Regression tests: `tests/test_deployment_readiness.py` covers production guard failures and health endpoint behavior.

## Hosting recommendation

Option A (lowest cost): Cloudflare Pages Free + Render Free web service + separate Neon Free project, ~$0/month. Free web services sleep and can interrupt background scans; not recommended for real users.

Option B (preferred): Cloudflare Pages Free + one always-on Fly.io 1 GB shared VM (~$6.70/month) or Render Starter 512 MB (~$7/month) + separate Neon Launch project (~$5–20/month typical). Estimated total **~$12–25/month** excluding domain/IPv4. Single process only; no horizontal scaling.

## Database separation and migration safety

The shared Neon development project is never a production target. The guide requires a separate production Neon project, restricted `proteus_app` runtime DSN, separate migration-owner DSN, pre-migration snapshot/branch, revision verification, controlled `alembic upgrade head`, schema/RLS verification, then application startup. Application startup never runs migrations. Alembic downgrade is not treated as a backup.

CP6.2 recovery branch `cp62-migration-0010-recovery` remains present and untouched. Shared Neon read-only checks confirmed revision `0010_user_preferences`, unchanged data counts and restricted `proteus_app`.

## Browser and worker topology

The Dockerfile installs Chromium and OS dependencies and launches with the existing `chromium_sandbox=True` path; do not use `--no-sandbox`. Deployment-level egress deny-by-default is recommended alongside application SSRF protections. Only one backend worker/process is supported; this is enforced by the configuration guard and Docker command. Multi-replica deployment is not supported.

## Persistence and logging limitations

Scans, findings, clusters, summaries and URL-inspection metadata persist in PostgreSQL. Screenshots remain ephemeral live artifacts and references may disappear after restart; the API fails closed rather than fabricating evidence. Logs contain no secrets by design; no hosted observability stack is added for MVP.

## Validation

- Production config/health tests: 2 passed.
- Backend full suite on isolated PostgreSQL: **936 passed, 2 skipped, 1 failed**. The only failure is the documented Windows-local FUP-QA-001 browser-cleanup flake; Linux CI passes. Alembic head `0010_user_preferences`, exit 0.
- Frontend tests: 86 passed; lint 0; build 0.
- Docker image build: succeeded locally as `proteus-cp7-backend:test`, including Chromium 1255 and OS libraries; non-root runtime user `proteus`; in-image `import app` smoke check passed. Full container runtime network smoke remains a deployment-provider check.
- Shared Neon: preserved; no writes from this task.

## Remaining blockers / owner actions

Owner must approve public deployment and provider choice, provision a separate production Neon project and secrets, configure HTTPS domains/origins, and decide production mailer behavior. GitHub backend CI still uses disposable local PostgreSQL; isolated Neon CI branches remain blocked by the documented legacy role issue. Screenshot durability would require an owner-approved object store later.

## Decision

**READY WITH LIMITATIONS.** Technical deployment safeguards are implemented and validated; no critical security or runtime blocker remains. Public deployment requires explicit owner approval and provisioning actions above.

## GitHub CI

Backend run `45774860210` (check `139755956496`) and frontend run `45774860298` (check `139755956265`) both completed with **success** on `5c6f1278`.
