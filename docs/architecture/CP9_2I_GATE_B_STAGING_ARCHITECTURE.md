# CP9.2I Gate B — Minimal Staging Architecture (PREPARED, NOT DEPLOYED)

Status: design only. No accounts, cloud resources, DNS records or deployments were created.

## 1. Architecture

```text
Owner-controlled staging hostname (HTTPS, Cloudflare-managed certificate)
        |
        v
Cloudflare Pages: React static build + generated _redirects
  /api/*  --proxy (status 200 rewrite)-->  Fly backend /api/*
  /*      -- SPA fallback ---------->     index.html
        |
        v
Fly.io: ONE shared-cpu-1x 1 GB Machine, ONE uvicorn worker
  Dockerfile (Python 3.14 slim + Chromium + OS libraries, non-root)
  /health/live, /health/ready
        |
        v
Separate Neon staging database (distinct project/branch, never shared dev/prod)
  restricted proteus_app role (runtime) / proteus_owner role (migration job only)
  database-side staging marker + platform resource ID for identity
```

Same-origin `/api/*` proxying preserves `SameSite=Lax` cookies, trusted-origin checks and CSRF headers. `scripts/write_pages_redirects.mjs` generates `_redirects` from `PROTEUS_API_ORIGIN` and rejects non-HTTPS/localhost origins.

## 2. Single-process constraints

- `core/deployment.py` rejects `PROTEUS_WEB_CONCURRENCY != 1` under production guards.
- FastAPI `BackgroundTasks` and startup scan recovery assume one process owns in-flight work; `fly.toml` pins one machine, one process, `auto_stop_machines = false`, `min_machines_running = 1`, one vCPU and 1 GB RAM.
- Do not add replicas, Redis, a queue, Kubernetes or auto-scaling. Staging must not be used to test multi-worker behavior.

## 3. Hosting comparison (evidence-based)

Prices checked 2026-11-28 against current provider documentation and public pricing summaries; estimates are labelled.

| Option | Cost (verified / estimate) | Backend | Frontend | Database | Browser | HTTPS | Secrets | Logs | Rollback | Complexity |
|---|---|---|---|---|---|---|---|---|---|---|
| **Recommended: Fly.io + Cloudflare Pages + isolated Neon** | Fly shared-cpu-1x 1 GB `iad` **$6.70/mo verified** (Fly pricing/docs; region-dependent), Pages Free **$0 verified** (500 builds/mo, unmetered static bandwidth, 1 build at a time), Neon Free **$0 verified** (100 CU-hours/project, 0.5–1 GB storage depending source; 7-day PITR on Launch), Neon Launch **$0.106/CU-hour verified, ~$5–20/mo typical estimate** | Docker/FastAPI native | Static React, SPA rewrite | Separate Neon project, TLS verify-full, branching/PITR | Chromium install in Dockerfile; sandbox gate **unverified on Fly** — must run `verify_staging.py --browser-gate` | Fly and Pages managed certificates | Provider secret stores | Provider-native logs | Redeploy previous image; Neon branch/PITR restore | Low |
| Fallback: small VPS (e.g. Hetzner CX23/CPX02) | ~**$7–9/mo estimate** from public 2026 comparison; no free tier | Docker or uvicorn + systemd | Nginx static | Self-managed PostgreSQL or external Neon | Full control; sandbox usually workable with tuned seccomp | Self-managed certbot/ACME | Files/env with OS permissions | Journald + logrotate | VM snapshot + image tag | Medium/high |
| Container-based local staging (disposable Docker) | **$0** on existing hardware | Local container | Local static server | Disposable local PostgreSQL | Verified locally in Gate A-R | Not public | Local env only | Local logs | Recreate container | Low, but not shareable |
| Render/Railway managed app | Free/$5–$20+/mo estimate; usage-based | Docker/native | Static | Managed Postgres add-on | Browser install possible; sandbox unverified | Managed | Provider secret store | Provider logs | Re-deploy prior release | Low, higher cost |

**Recommendation:** Fly.io + Cloudflare Pages + a separate Neon project (Free tier, upgrade to Launch only if limits are exceeded). It reuses artifacts already in the repository (`Dockerfile`, `fly.toml`, `deploy/staging.env.example`, `scripts/write_pages_redirects.mjs`, `scripts/verify_staging.py`, `tests/test_cp8_deployment_manifest.py`), avoids new paid infrastructure beyond the owner-approved Fly machine, and keeps browser inspection possible with an explicit sandbox gate. Fallback: a small VPS if Fly's Chromium sandbox gate fails or outbound browser navigation is unacceptable.

**Verified price detail:** Fly shared-cpu-1x 1 GB ≈ $6.70/mo in `iad`/`ewr`; dedicated IPv4 +$2/mo; egress $0.02/GB in NA/EU; no free tier for new orgs (short trial only). Cloudflare Pages Free: 500 builds/month, 1 concurrent build, 20,000 files, unmetered static bandwidth; Workers/Pages Functions free cap 100k requests/day (we use static proxy rewrites, not Functions). Neon: Free $0 with 100 CU-hours/project; Launch $0.106/CU-hour and $0.35/GB-month storage, no monthly minimum; scale-to-zero after 5 idle minutes. All figures should be re-checked before purchase.

## 4. Backend deployment

- Runtime: Python 3.14 slim image, non-root `proteus` UID 10001, `PROTEUS_WEB_CONCURRENCY=1`.
- Dependencies: `deploy/requirements.txt`; Chromium installed via `python -m playwright install chromium` with OS libraries already listed in `Dockerfile`.
- Startup: `uvicorn app:app --host 0.0.0.0 --port 8000 --workers 1`; `validate_production_config()` runs in app lifespan and fails closed on weak HMAC keys, insecure cookies, non-HTTPS origins, DNS fixtures and worker counts other than 1.
- Health: `/health/live` for process liveness (Fly check), `/health/ready` for database readiness.
- Shutdown: lifespan stops `BrowserService` and DB manager; the known flaky orphan-process test must be monitored, not hidden.
- Browser: sandbox stays enabled (`chromium_sandbox=True`); no `--no-sandbox`. Bounded concurrency via asyncio semaphore, navigation timeout 15s, extraction timeout 10s. Outbound navigation is restricted by existing SSRF protections. If the Fly sandbox gate fails, stop and use the VPS fallback or disable inspection with a documented limitation.

## 5. Frontend deployment

- `npm ci && npm run build`; `frontend/dist/_redirects` generated from approved HTTPS API origin.
- `serve.mjs`, package scripts, Proteus scene and CSS changes from the teammate commit remain untouched.
- Auth redirects use same-origin `/login` and `safeReturnPath`; organization context is supplied by `OrganizationProvider`; Domain Management is mounted for active owner/admin members only.
- API errors are normalized in `frontend/src/api/`; no tokens in localStorage/sessionStorage.

## 6. Database isolation and identity

- Dedicated Neon project/branch with separate credentials, TLS `verify-full`. No shared development or production database, no production data, no `NEON_*` variables in CI/app runtime.
- Two independent identity checks before writes: (1) platform resource/project ID supplied by the operator, (2) database-side query of `current_database()`, `current_user`, `inet_server_addr()` plus a staging marker row created only in the verified target. Never infer identity from the URL hostname alone.
- Abort on ambiguous identity, unexpected host/port/database, missing marker, or marker mismatch. Reuse `db_safety.py` patterns; do not weaken Mode A/B behavior.
- Roles: `proteus_app` (restricted runtime, `NOBYPASSRLS`), `proteus_owner` (migration only). Bootstrap scripts in `deploy/dev/init/` are reusable templates; staging must create fresh credentials in the owner secret store.

## 7. Migration procedure (documented, not executed)

1. Verify staging identity and record platform resource ID.
2. Confirm backup/PITR recovery point and record it internally.
3. Read current Alembic revision; expected pre-state `0010_user_preferences`.
4. Review SQL of `0011_domain_ownership` (already validated in CP9.2H/CP9.2I Gate A-R).
5. Run `python -m alembic upgrade head` with the migration-owner credential only.
6. Verify `0011_domain_ownership`, four domain tables, FORCE RLS and policies, definer functions and restricted grants via `scripts/verify_staging.py --database-url ...` (now checks the four domain tables).
7. Start the app with the restricted runtime role, then check `/health/live` and `/health/ready`.
8. Rollback decision: feature-disable; do not use destructive downgrade on a populated database.

## 8. Secrets

Never committed. Staging secret store holds `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `PROTEUS_RATE_LIMIT_SECRET` (≥16 chars), `PROTEUS_DOMAIN_VERIFICATION_KEY` (≥32 chars) and key ID, optional previous key/ID for a bounded rotation, exact HTTPS `PROTEUS_ALLOWED_ORIGINS` / `PROTEUS_PUBLIC_BASE_URL`, `PROTEUS_API_ORIGIN`, and `PROTEUS_STAGING_DB_MARKER`. DNS fixtures stay unset. Optional provider keys remain empty. Startup validation fails closed; see the owner approval package for rotation and lost-key procedures.

## 9. DNS validation (Gate B2 only)

Owner must approve the exact domain, zone, provider, TXT create/remove permission, test window and operator. Only then generate a challenge, publish the exact TXT record, verify once, capture safe evidence, revoke, and remove the record. No public queries to arbitrary domains.

## 10. Operations

- Monitoring: provider logs plus `/health/live`, `/health/ready`, verification success/failure reason codes, DNS timeouts, rate-limit 429s, HMAC config failures, browser launch failures, scan failures. Provisional alerts: 5xx >2% over 10 min, `/health/ready` 503 twice, any HMAC startup failure, any browser launch failure. Never log tokens, TXT values, cookies or tenant identifiers.
- Retention: 12-month audit retention proposed; destructive cleanup job stays disabled.
- Conflicts: manual evidence-based adjudication by an authorized operator; no automatic takeover or cross-tenant disclosure.
- Rollback: redeploy previous image/tag; feature-disable via router removal and redeploy; rotate or remove previous HMAC key; forward-fix schema; restore Neon branch/PITR only with owner approval for catastrophic data loss.
