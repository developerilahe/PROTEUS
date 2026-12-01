# CP8 Controlled Staging Deployment Plan

**Status:** PREPARED — awaiting explicit owner approval. No cloud resource has been created and no external deployment has occurred.

## 1. Selected architecture

```text
Owner-approved staging domain (HTTPS)
        |
        v
Cloudflare Pages: React static build
  /api/* -> 200 rewrite to approved Fly backend origin /api/:splat
        |
        v
Fly.io: ONE 1 GB shared-cpu Machine, ONE uvicorn worker
        |
        v
Separate Neon staging database (not the shared development project)
```

Same-origin `/api/*` routing is preferred: session cookies remain `SameSite=Lax` and CSRF/origin validation is preserved without cross-site cookie exceptions. Cloudflare Pages supports `_redirects` proxy rules; the generated file is written from `PROTEUS_API_ORIGIN` by `scripts/write_pages_redirects.mjs` after the frontend build, so no domain is hardcoded. Reverse proxy must preserve `Origin`, `X-Forwarded-Proto`, cookies and CSRF headers.

## 2. Providers, cost and accounts

| Component | Provider | Plan | Estimated recurring cost |
|---|---|---|---|
| Frontend | Cloudflare Pages | Free | $0 within 500 builds/month and unmetered static bandwidth |
| Backend | Fly.io | 1 shared CPU, 1 GB RAM, always-on, 1 region | ~$6.70/month; +$2/month if dedicated IPv4 needed |
| Database | Neon | Separate staging project, Launch usage-based | ~$5–20/month typical; higher if always-on compute |
| Domain/DNS | Owner-owned registrar/Cloudflare | Staging subdomain | Domain renewal only; no new purchase assumed |

Potential one-time charges: none expected. DNS changes are reversible. Provider accounts and a payment method are required; none have been created.

## 3. Prepared repository artifacts

- `fly.toml`: one `app` process, `min_machines_running = 1`, `auto_stop_machines = false`, 1 GB shared VM, `/health/live` check, no secrets.
- `Dockerfile` / `.dockerignore`: non-root image with Chromium 1255 and OS libraries (validated in CP7).
- `deploy/staging.env.example`: sanitized placeholders; staging uses production-grade guards (`PROTEUS_ENV=production`).
- `scripts/write_pages_redirects.mjs`: generates Cloudflare `_redirects` only from an approved HTTPS origin.
- `scripts/verify_staging.py`: read-only HTTP/database checks plus an optional sandboxed Chromium launch gate; prints no secrets.
- `tests/test_cp8_deployment_manifest.py`: validates manifest invariants and placeholders.

## 4. Secrets and configuration

Set through provider secret stores only; never in Git:

- `DATABASE_URL` — restricted runtime role on the isolated staging Neon database.
- `MIGRATION_DATABASE_URL` — migration-owner role, supplied only to the migration job.
- `PROTEUS_RATE_LIMIT_SECRET` — at least 16 characters.
- `PROTEUS_ALLOWED_ORIGINS` and `PROTEUS_PUBLIC_BASE_URL` — exact HTTPS staging frontend origin.
- `PROTEUS_API_ORIGIN` — backend HTTPS origin for Pages rewrite generation.
- Optional provider keys only if staging AI/live enrichment is explicitly approved.

Production guard rejects HTTP/localhost/wildcard origins, insecure cookies, short secrets and worker counts other than 1.

## 5. Database setup and migration

1. Create/verify a **separate** Neon staging project or explicitly isolated staging database with separate credentials. Never use the shared development project or branch `cp62-migration-0010-recovery`.
2. Verify target host/database identity, TLS, role attributes and current Alembic revision read-only.
3. Verify recovery: Neon branch/PITR and pre-migration snapshot recorded internally.
4. Run `python -m alembic upgrade head` with `MIGRATION_DATABASE_URL` only after approval; target `0010_user_preferences`.
5. Verify RLS/FORCE RLS, grants and restricted `proteus_app` runtime role.
6. Start application with `DATABASE_URL`; application startup never migrates.

## 6. Deployment commands (post-approval only)

```bash
# Backend (after replacing placeholders and setting secrets)
fly launch --no-deploy --config fly.toml --dockerfile Dockerfile
fly secrets set DATABASE_URL=... MIGRATION_DATABASE_URL=... PROTEUS_RATE_LIMIT_SECRET=... \
  PROTEUS_ALLOWED_ORIGINS=https://STAGING.example.com \
  PROTEUS_PUBLIC_BASE_URL=https://STAGING.example.com
fly deploy --config fly.toml --ha=false

# Frontend (after replacing placeholders)
npm --prefix frontend ci
npm --prefix frontend run build
PROTEUS_API_ORIGIN=https://BACKEND.fly.dev node scripts/write_pages_redirects.mjs
# Publish frontend/dist to the approved Cloudflare Pages project.
```

Do not run migrations in `fly deploy`; run them as the controlled step above. Deploy exactly one machine:

`fly scale count 1 --config fly.toml`

## 7. Browser and scan runtime gate

Before accepting staging, run inside the deployed backend image:

```bash
python scripts/verify_staging.py --browser-gate
```

This must launch Chromium with `chromium_sandbox=True`. Fly.io's runtime seccomp/user-namespace configuration for the Chromium sandbox is **not yet verified**. If the gate fails, stop; do not add `--no-sandbox`. Use a dedicated staging VM with a verified seccomp profile or disable website inspection for staging and report the limitation.

## 8. Health and monitoring

- `GET /health/live` — process liveness; Fly health check target.
- `GET /health/ready` — 200 only when database is available, otherwise 503.
- Use provider-native logs and health status; no separate monitoring stack.
- Do not log credentials, cookies, tokens or sensitive prompts.
- Inspect: startup failures, 5xx responses, DB connection errors, browser launch failures, failed scans and rate-limit rejections.

## 9. Smoke-test plan (post-approval only)

Infrastructure: frontend HTTPS reachable; `/api/*` rewrite reaches backend; health endpoints correct; database revision `0010_user_preferences`; runtime role restricted.

Authentication: login, logout, refresh, expired-session redirect, CSRF rejection without token, protected-route redirect and return destination.

Product: organization selection, fixture-mode scan creation, terminal state, refresh restore, backend restart recovery, history, settings, preference save/persistence, organization switching, cross-user isolation, F-2 URL state, F-3 context.

Browser: sandboxed Chromium launch, cleanup, bounded concurrency, no uncontrolled public scans, no paid AI calls.

Security: no tenant leakage, no insecure cookies, no wildcard CORS, no exposed secrets, no unsafe redirects.

## 10. Rollback

- Application rollback: redeploy the previous approved image tag or `fly deploy` the prior release; database schema remains compatible.
- Database rollback: stop writes, restore from pre-migration snapshot/branch; do not rely on downgrade alone.
- DNS rollback: revert staging subdomain record.
- Verify health checks, login and read-only scan/history queries after rollback.

## 11. Owner approval gate — required before any external action

The owner must explicitly approve all of the following:

1. Frontend provider: **Cloudflare Pages** (approved staging project name/subdomain).
2. Backend provider: **Fly.io** (app name, region, 1 GB shared VM, one machine).
3. Database provider: **Neon separate staging project/database** (not shared development).
4. Exact topology: same-origin `/api/*` rewrite to the approved Fly backend origin.
5. Expected recurring cost: **~$12–25/month** (Fly ~$6.70, Neon ~$5–20, Pages $0; optional IPv4 +$2).
6. Potential one-time charges: none expected; domain renewal remains owner-owned.
7. Required accounts: Fly.io, Cloudflare, Neon, with payment methods configured by owner.
8. Domain/DNS decisions: staging hostname and who controls the DNS record.
9. Required secrets: runtime/migration DSNs, rate-limit secret, HTTPS origins, optional provider keys.
10. Database isolation strategy: separate project/credentials, restricted roles, RLS, pre-migration snapshot, revision verification.
11. Rollback strategy: previous image tag plus Neon snapshot/PITR, DNS revert.
12. Known risks: Playwright sandbox support on Fly is unverified; free-tier alternatives are unsuitable for background scans; screenshots remain ephemeral; GitHub backend CI still uses disposable local PostgreSQL.

**Stop here.** Do not provision, deploy, change DNS, or configure production secrets until the owner approves this exact plan.
