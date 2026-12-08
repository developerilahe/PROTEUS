# FINAL-02 Deployment Proposal (not executed)

## Scope

Concrete hosting proposal derived from the actual repository configuration:
`fly.toml`, `Dockerfile`, `frontend/vercel.json`, `deploy/production.env.example`,
`deploy/dev/init/01_roles.sh`, `02_cp5_roles.sh`, `03_die07b_role.sh`, and previous
deployment reports. No deployment was performed.

## Components

### Frontend

- Static Vite build (`npm run build`) served from the `dist/` output.
- Existing `frontend/vercel.json` already rewrites `/api/:path*` and `/me` to a
  backend host. Replace the placeholder target with the production backend URL
  at deploy time; do not commit credentials or hostnames into source.
- Minimum free-tier hosting: Vercel Hobby (or equivalent static host with
  rewrites). Bandwidth/build minutes on free tier are sufficient for a demo;
  commercial traffic requires a paid tier.

### Backend

- `Dockerfile` builds Python 3.14 slim + Chromium (Playwright) and runs uvicorn
  with `--workers 1`. Single worker is mandatory (BackgroundTasks and scan
  recovery assume one in-process owner). `fly.toml` already pins one shared CPU,
  1 GB RAM, one machine, HTTPS, `/health/live` checks, and never autostops.
- Change `app = "proteus-staging-REPLACE"` only after owner approval.
- Expected cost: Fly.io shared-cpu-1x/1 GB is within the free allowance for a
  single always-on machine; beyond that, approximately USD 5-10/month. Chromium
  image size increases build time but not runtime cost.

### PostgreSQL

- Use a managed PostgreSQL 16 instance with TLS (Neon free tier or equivalent).
  The repository already validates `sslmode=verify-full` in production.
- A disposable local PostgreSQL 16 container is used for CI and verification.
  Never point verification at the shared/hosted database.
- Restricted roles (created only by privileged bootstrap):
  - `proteus_app` — runtime, no CREATEROLE/BYPASSRLS, RLS-enforced DML.
  - `proteus_owner` — migrations only, separate `MIGRATION_DATABASE_URL`.
  - `proteus_maint`, `proteus_operator` — maintenance with bounded privileges.
  - `proteus_cp5_*_fn_owner`, `proteus_die07b_fn_owner`,
    `proteus_demo_pool_fn_owner` — NOLOGIN definer owners, pinned search_path.
- Run the three init scripts in `deploy/dev/init/` on a fresh cluster, then
  `alembic upgrade head` before starting the app (never on app startup).

## Environment variables

Populate from `deploy/production.env.example`; supply secrets only through the
host's secret store (`fly secrets set` / Vercel environment settings):

- `DATABASE_URL` (restricted `proteus_app`, pooled or direct, verify-full)
- `MIGRATION_DATABASE_URL` (controlled migration job only)
- `PROTEUS_RATE_LIMIT_SECRET` (>=16 chars), `PROTEUS_MAILER=unconfigured`
- `PROTEUS_ALLOWED_ORIGINS` / `PROTEUS_PUBLIC_BASE_URL` (explicit HTTPS only)
- Optional server-side provider keys; **do not enable demo mode in production**

Free-tier restrictions that must be preserved:
- One backend worker/machine.
- No always-on autostop bypass beyond the single pinned machine.
- `PROTEUS_AI_DEMO_MODE` unset/false; no anonymous provider access.

## Migrations

1. Bootstrap roles (privileged identity, not Alembic).
2. Provision disposable marker in local/CI only.
3. `python db_safety.py` (fail closed on external/shared DB).
4. `python -m alembic upgrade head` (head = `0024_nullable_investigation`).
5. Start backend only after migrations succeed.

Verified locally: fresh migration to head, downgrade 0024 -> 0023, re-upgrade,
and `alembic current` = `0024_nullable_investigation (head)`.

## HTTPS and rollback

- `fly.toml` sets `force_https = true`; frontend static host must use HTTPS.
- Rollback: stop new backend machine, restore previous image tag, and run
  `alembic downgrade 0023_demo_pool_function_owner` only where data permits.
  The 0024 downgrade re-adds NOT NULL, so it is safe only when no standalone
  URL evidence rows exist.
- No database backup/restore is performed by this proposal; the owner must
  arrange snapshots before any production migration.

## Cost summary

| Item | Free tier | Beyond free |
|---|---|---|
| Frontend static host | Vercel Hobby | usage-based bandwidth |
| Backend (1 shared CPU, 1 GB) | Fly allowance | ~USD 5-10/month |
| PostgreSQL 16 | Neon free (capped) | usage-based storage/compute |
| AI inference | none enabled in production | provider keys required |
| Intelligence providers | none enabled | API keys required |

Zero expenditure was incurred during this validation.
