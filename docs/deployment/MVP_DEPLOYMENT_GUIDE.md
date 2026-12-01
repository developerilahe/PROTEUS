# PROTEUS MVP Deployment Guide

Deployment readiness is **not** deployment authorization. Do not expose PROTEUS publicly without explicit owner approval. This guide assumes a separate production Neon project; the existing Neon development project (including branch `production` and recovery branch `cp62-migration-0010-recovery`) is never a production target.

## 1. Recommended architecture

```text
Browser -> HTTPS -> React static site (CDN)
                 |
                 v  /api/*
          FastAPI backend (ONE process, 1 worker)
                 |
                 v
      Neon PRODUCTION project (separate from development)
```

- Frontend: production build from `frontend/` (`npm ci && npm run build`), served as static assets.
- Backend: `Dockerfile` image, `uvicorn app:app --host 0.0.0.0 --port 8000 --workers 1`.
- Database: separate Neon project, migration head `0010_user_preferences`.
- Browser: Playwright Chromium installed in the backend image with OS dependencies.
- Health: `GET /health/live` and `GET /health/ready`.

### Worker topology

Only **one backend process with one worker** is supported. `BackgroundTasks` owns in-flight scans, and restart recovery is implemented for persisted queued scans, not for distributed execution. Do not start multiple workers or replicas. `PROTEUS_WEB_CONCURRENCY`/`WEB_CONCURRENCY` must be `1` in production; the Dockerfile and configuration guard enforce this.

## 2. Hosting options

Current provider facts were checked against official pricing/limits pages (2026).

### Option A — Lowest-cost MVP (not recommended for real users)

- React: Cloudflare Pages Free (unmetered static bandwidth, 500 builds/month).
- Backend: Render Free web service (512 MB, sleeps after ~15 min idle, ~1 min wake).
- Database: separate Neon Free project (100 CU-hours, 1 GB storage, 10 branches).

Estimated cost: **$0/month** within limits.

Trade-off: free web services sleep and can interrupt background scans; Neon Free scale-to-zero adds cold starts. Suitable only for a private demo where sleeps are acceptable.

### Option B — Reliable low-cost MVP (preferred)

- React: Cloudflare Pages Free.
- Backend: one Fly.io shared-cpu Machine, 1 GB RAM, always-on in one region (~$6.70/month before IPv4/egress) or Render Starter 512 MB (~$7/month).
- Database: separate Neon Launch project, usage-based; typical small-app spend ~$5–20/month depending on compute hours and storage.

Estimated cost: **~$12–25/month**, excluding domain and paid IPv4 where applicable.

Trade-off: small but predictable always-on backend; adequate for Playwright with correct OS dependencies and a non-root runtime. Vertical scaling is the only supported scaling path.

## 3. Minimum resources

- Backend: 1 vCPU, 1 GB RAM, persistent process, outbound HTTPS, ability to install/run Chromium with sandboxing.
- Database: Neon PostgreSQL 16/18-compatible project, TLS, pooled and direct connection strings.
- Frontend: static hosting with HTTPS.
- No Redis, Celery, Kafka, Kubernetes or object store is required for this MVP.

## 4. Environment configuration

Copy `deploy/production.env.example` and fill values in the hosting provider's secret store. Never place values in Git.

Production startup fails clearly when:
- `DATABASE_URL` is missing or not Neon/PostgreSQL with TLS.
- `PROTEUS_RATE_LIMIT_SECRET` is shorter than 16 characters.
- `PROTEUS_ALLOWED_ORIGINS` is empty, wildcard, HTTP, localhost or 127.0.0.1.
- `PROTEUS_PUBLIC_BASE_URL` is not HTTPS.
- Secure cookies are disabled or worker count is not 1.

Local development and CI keep permissive defaults and do not require production secrets.

## 5. Database separation and migration

1. Create a **separate** Neon project for production. Never use the shared development project.
2. Record the production branch ID, host and expected database name in an internal deployment record.
3. Verify current Alembic revision read-only (`SELECT version_num FROM alembic_version`); expect `0010_user_preferences` for a new production branch after migration.
4. Verify a recovery mechanism: Neon point-in-time restore/branches and a snapshot created before migration.
5. Run migrations with an authorized migration-owner DSN (`MIGRATION_DATABASE_URL`) as a separate deployment step:
   `python -m alembic upgrade head`.
6. Verify schema, RLS/FORCE RLS, grants and row counts. Never run migrations from application startup.
7. Start the application with the restricted `proteus_app` runtime DSN (`DATABASE_URL`).
8. Perform read-only readiness checks via `/health/ready` and a login probe.

Failure handling: stop, preserve logs and revision evidence, restore from the pre-migration snapshot/branch, and coordinate with users. Alembic downgrade is not a backup.

## 6. Backend packaging

```bash
docker build -t proteus-backend:mvp .
docker run --env-file <secured-env-file> -p 8000:8000 proteus-backend:mvp
```

The image installs pinned dependency ranges from `deploy/requirements.txt`, installs Chromium and OS libraries, runs as non-root, exposes port 8000, and uses an explicit one-worker command. `.dockerignore` excludes `.env`, Git data, tests and local artifacts.

If container builds are unavailable in the target environment, deploy the same source with the documented commands and install Playwright dependencies explicitly.

## 7. Frontend deployment

```bash
cd frontend
npm ci
npm run build
```

Publish `frontend/dist` to the static host. Configure the host's SPA fallback to `index.html`. The frontend calls `/api/*` on the same origin through the reverse proxy; keep `PROTEUS_API_TARGET` as a server-side Vite-only variable for local development and never expose it to browser bundles.

## 8. Playwright and browser security

- Chromium binaries and OS libraries must be present in the backend image.
- Launch with `chromium_sandbox=True` in a non-root container with compatible seccomp/user-namespace settings; do not use `--no-sandbox`.
- Browser cleanup is PID-scoped and bounded; verify no orphan processes after shutdown.
- Keep SSRF protections: private/loopback/link-local/metadata blocking, IPv4-mapped IPv6 handling, redirect validation and request interception.
- Add deployment-level egress deny-by-default where the provider supports it.

Use fixture mode or explicitly authorized targets for deployment validation. Do not scan arbitrary public websites.

## 9. Health, logs and operations

- Liveness: `GET /health/live` → `{"status":"ok","service":"proteus"}`.
- Readiness: `GET /health/ready` → 200 when the database manager reports available, otherwise 503. No secrets, scans, AI calls or browser navigation.
- Logs must never contain passwords, session/CSRF tokens, API keys, raw cookies, sensitive prompts or responses.
- Inspect provider logs for startup failures, database errors, auth failures, browser failures, quota/rate-limit rejections and background task exceptions.
- Request correlation IDs are emitted by the application where available; do not add a hosted observability stack for the MVP.

## 10. Persistence limitations

Scans, findings, clusters, summaries and URL-inspection metadata are persisted in PostgreSQL. Screenshots remain tied to live browser artifacts and are not durably stored; screenshot references can disappear after restart. Do not claim persistent screenshot evidence. The API already fails closed when a screenshot artifact is unavailable.

## 11. Backup, recovery and rollback

- Before each migration, create a Neon snapshot/branch and record its identity internally.
- Backups: use Neon point-in-time restore and snapshots for the production project; store no dumps in Git.
- Rollback application: redeploy the previous image tag and keep the database schema compatible.
- Rollback schema: restore from snapshot/branch after stopping writes; do not rely solely on downgrade.
- Verify restored application with health checks, login probe and read-only scan/history queries.

## 12. Deployment checklist

1. Owner approves production deployment and provider choice.
2. Separate Neon production project created with TLS and restricted roles.
3. Production secrets configured in provider secret store; `.env` never committed.
4. Production origins/URL use HTTPS; cookies Secure; worker count 1.
5. Pre-migration snapshot/branch created and recorded.
6. Controlled Alembic migration executed and verified.
7. Backend image built and started with one worker; `/health/live` and `/health/ready` return expected codes.
8. Frontend production build published with SPA fallback and HTTPS.
9. Login probe succeeds with an authorized production identity; no teammate/development records touched.
10. Logs checked for secret leakage and startup errors.
11. Browser sandbox verified in the runtime; no `--no-sandbox`.
12. Rollback image tag and database snapshot recorded before announcing availability.

## 13. Known limitations

- No automatic production deployment in CI.
- Single backend process only; no horizontal scaling.
- GitHub backend CI still uses a disposable local PostgreSQL service; isolated Neon CI branches remain blocked by the documented legacy role issue.
- Screenshot artifacts are not durable object storage.
- Registration is invitation-only; production email delivery requires an owner decision (`PROTEUS_MAILER` currently supports `unconfigured` or `file`).
