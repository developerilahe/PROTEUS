# FINAL-02B Deployment Authorization Proposal (AWAITING OWNER APPROVAL)

**Status:** NOT APPROVED — no hosted resources created.
**Release candidate:** `7a7b6ca08204716af9f74b7b0e245175333a6bed`
**Date:** 2026-12-08

## Preflight results

| Item | Finding |
|---|---|
| Branch / HEAD | `main` / `7a7b6ca0` (release candidate, pushed to origin/main) |
| Working tree | 1 commit ahead of origin — no; currently in sync. Teammate changes preserved uncommitted (`core/temporal/*` line endings, benchmark artifacts) |
| Migration head | `0024_nullable_investigation` (verified in repo and locally) |
| CI on exact SHA | Backend success (2987 passed / 77 skipped / 0 failed), Frontend success (157 passed / 2 skipped / 0 failed), Evaluation success (203 passed / 16 skipped) |
| CI skip reconciliation | Total test count unchanged (3,064). 56 tests moved from pass to skip because optional research deps (`numpy`, `sklearn`, `pyarrow`) are not installed in the CI runner — no coverage removed; skip reasons are collection-time import errors, not disabled assertions |
| Deployment config | `fly.toml` (Fly.io, free tier retired), `Dockerfile` (Python 3.14 slim + Chromium), `frontend/vercel.json` (API rewrites to a backend), `deploy/production.env.example` |
| Local auth | No `fly`, `vercel`, `wrangler`, `render`, `netlify`, `koyeb`, or `gh` CLI installed. No hosting provider credentials present in environment. Owner sign-in required. |

## Recommended zero-cost architecture

| Layer | Provider | Exact plan | Why |
|---|---|---|---|
| Frontend | **Cloudflare Pages** | Free (no card required; static builds, unlimited requests/bandwidth within fair use) | Static Vite build; edge rewrites can proxy `/api/*` to backend for same-origin auth; no commercial-use restriction for a capstone demo |
| Backend | **Render** | Free Web Service (Hobby workspace, $0) — 512 MB RAM, 0.1 vCPU, Docker deploy | Only remaining major PaaS with a genuine ongoing free container tier for new accounts |
| PostgreSQL | **Neon** | Free — 0.5 GB storage/project, 100 CU-hours/month, scale-to-zero after 5 min | Managed PG16, TLS, custom-role creation via SQL; 0.5 GB fits synthetic demo data |

Proposed service names: `proteus-demo-fe` (Pages), `proteus-demo-api` (Render), `proteus-demo-db` (Neon branch `main`).
Proposed region: Render `oregon` (US West) / Neon `us-east-2`; Cloudflare global edge.
Expected recurring cost: **$0.00/month**. No payment method entered. No automatic overages on these plans (limits cause pause/sleep, not billing).

## Fallback zero-cost architecture

| Layer | Provider | Exact plan |
|---|---|---|
| Frontend | Netlify Free (or Vercel Hobby **only if** owner confirms non-commercial capstone use) | Free |
| Backend | Render Free Web Service (same) | $0 |
| PostgreSQL | Supabase Free (500 MB DB, pauses after 7 days inactivity) | $0 |

Koyeb free Starter is **closed to new signups since 2026-02-17**; Fly.io free allowance is **legacy-only**; Railway removed its free tier — all excluded.

## Pricing references (verified 2026-12-08)

- Render: https://render.com/docs/free and https://render.com/pricing — Free web service 512 MB / 0.1 CPU, sleeps after 15 min idle, 750 instance-hours/workspace/month; free Postgres expires in 30 days (we will NOT use Render Postgres).
- Cloudflare Pages: https://pages.cloudflare.com/ — free static hosting with proxy rewrites.
- Neon: https://neon.com/pricing — Free: $0/month, 0.5 GB storage, 100 CU-hours, 100 projects.
- Fly.io: https://fly.io/pricing — new accounts have no free tier (excluded).
- Koyeb: https://www.koyeb.com/pricing — new accounts require Pro $29/mo (excluded).

## Database security compatibility

Neon supports custom SQL roles. Required: `proteus_owner` (migration owner, CREATEROLE, NOLOGIN-safe where appropriate, NOBYPASSRLS), `proteus_app` (runtime, LOGIN, NOBYPASSRLS, not table owner), `proteus_maint`, `proteus_operator`, and NOLOGIN definer owners including `proteus_demo_pool_fn_owner`. Neon roles created via SQL do not inherit `neon_superuser` privileges — explicit grants required. PostgreSQL 18 CREATEROLE auto-admin membership must be verified. RLS/FORCE RLS and definer functions preserved; no privilege weakening.

## Required environment variables (names only; values via provider secret store)

- `DATABASE_URL`, `MIGRATION_DATABASE_URL`
- `PROTEUS_RATE_LIMIT_SECRET`, `PROTEUS_DOMAIN_VERIFICATION_KEY`
- `PROTEUS_ALLOWED_ORIGINS`, `PROTEUS_PUBLIC_BASE_URL`
- `PROTEUS_COOKIE_SECURE`, `PROTEUS_COOKIE_SAMESITE`
- `PROTEUS_MAILER`, `PROTEUS_WEB_CONCURRENCY=1`
- Demo (only if separately approved for live use): `PROTEUS_AI_DEMO_MODE`, `PROTEUS_AI_DEMO_PROVIDER`, `PROTEUS_AI_DEMO_MODEL`, `PROTEUS_AI_DEMO_ANONYMOUS`, `PROTEUS_AI_DEMO_ORGANIZATIONS`

## Known limitations (disclosed before deployment)

1. Render Free 512 MB / 0.1 CPU: local backend startup RSS ≈ 125 MB; headless Chromium during URL inspection may push memory near/over 512 MB. Must be measured; if insufficient, report blocker rather than remove functionality.
2. Render Free sleeps after 15 min idle (~1 min cold start). Wake before presentation. 750 h/month is ample for 5–10 evaluators.
3. Neon Free 0.5 GB and 100 CU-hours: sufficient for synthetic data; scale-to-zero adds reconnect latency.
4. Cross-origin auth: use Cloudflare edge rewrite for `/api/*` to keep same-origin cookies; if not possible, set `SameSite=None; Secure` and verify browser behavior. Do not disable CSRF.
5. Vercel Hobby is non-commercial only — avoided in recommended path.
6. No local provider CLIs/credentials: owner must sign in through each official provider UI and grant access or provide tokens through the provider secret store (never in chat).

## Rollback

Application rollback: redeploy previous SHA `18bc9a08` (or earlier validated tag). Database: Neon branching/PITR (6 h) where available; do **not** downgrade migration 0024 if standalone evidence exists. No destructive DB operations against the hosted demo DB.

## Owner actions required

1. Explicitly approve (or amend) this exact configuration.
2. Sign in / create accounts at Cloudflare Pages, Render, Neon through official sites; provide deployment access or tokens via provider secret store (not chat).
3. Confirm whether the capstone/early-stage startup demonstration is non-commercial if Vercel fallback is used.
4. Separately approve any live AI inference (max 4 attempts) and any model-availability lookup.

**No services, databases, migrations, migrations state, or subscriptions have been created. Awaiting approval.**
