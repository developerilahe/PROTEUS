# FINAL-02B — Hosted Deployment Report

**Status:** Deployed and operational (same-origin). Hosted live AI and live
intelligence-provider verification are separate and NOT EXECUTED.

## Deployment

| Item | Value |
|---|---|
| Public application URL (frontend + backend, same origin) | https://proteus-vo4g.onrender.com |
| Backend API base | https://proteus-vo4g.onrender.com/api |
| Backend host | Render — service `PROTEUS` (`srv-dcc4h840916s73eg9blg`), plan **free**, region **frankfurt**, Docker runtime, `/health/live` check |
| Database | Neon — project `proteus-demo-db` (`icy-recipe-41627670`), PostgreSQL **16.16**, region **aws-eu-central-1 (Frankfurt)**, branch `main` (`br-cold-feather-bg6ejmmz`) |
| Validated application code SHA | `9b699b52a4d08585c54ab65852cb8c1e62bc95bf` |
| Migration head | `0024_nullable_investigation` |
| Runtime DB identity | `proteus_app` (LOGIN, NOBYPASSRLS, no CREATEROLE, not table owner) |
| Migration identity | `proteus_owner` (LOGIN, NOBYPASSRLS) |
| Transaction pooler | `ep-jolly-bonus-bgmvux02-pooler.c-9.eu-central-1.aws.neon.tech` |

The backend (`Dockerfile`, uvicorn, one worker) serves the built SPA from
`/static` and returns `index.html` for client routes. Both components are on the
same HTTPS origin, so session cookies and CSRF are first-party.

## Deploy sequence actually executed

1. Measured service memory locally (~125 MB RSS at startup).
2. Repaired `app.py` lifespan indentation (was `IndentationError`, failing every deploy).
3. Restored Playwright + `playwright install chromium` in the image (Chromium preserved; sandbox not disabled).
4. Rotated the exposed `proteus_app` password via the Neon API; updated Render
   `DATABASE_URL`, `PROTEUS_DATABASE_URL`, `PROTEUS_DB_APP_PASSWORD`,
   `MIGRATION_DATABASE_URL`, `PROTEUS_DB_SSLMODE=verify-full`,
   `PROTEUS_DOMAIN_VERIFICATION_KEY`, `PROTEUS_MAILER=unconfigured`.
5. Bootstrapped missing `proteus_demo_pool_fn_owner` and `proteus_die07b_fn_owner`
   (NOLOGIN/NOBYPASSRLS), granted schema CREATE to fn owners, ran migrations to head.
6. Granted `proteus_app` least-privilege DML on all tables/sequences (as `proteus_owner`).
7. Seeded synthetic demo orgs/scans (org A `8264782d-…`, org B `f1b1cdf4-…`).
8. Fixed the SPA: asset paths under `/static`, client-route fallback, same-origin API base,
   and explicit `AVAILABLE` status handling. Rebuilt `static/`.
9. Set server-controlled Kilo demo env for the two synthetic orgs only (no inference invoked).

## Verification summary

- `/health/live` 200, `/health/ready` `{"status":"ready","database":"ok"}`.
- Browser login (form) succeeds; deep-link refresh retains session; logout 204 → `/me` 401.
- Seeded investigation returns 4 findings and 20,034 bytes of results.
- Cross-tenant scan access returns 404.
- Hosted landing and Evidence Architecture render with visible Three.js canvases.

See `FINAL_02_HOSTED_SECURITY_VALIDATION_REPORT.md`, `FINAL_02_OPERATIONAL_RUNBOOK.md`,
`FINAL_02_ZERO_COST_HOSTING_ASSESSMENT.md`, and `manifests/final02_*`.

## Known limitations

- Render free sleeps after 15 idle minutes (~1 min cold start); wake before presenting.
- Render free is 512 MB / 0.1 CPU; Chromium live URL inspection was not exercised here.
- SMTP ports (25/465/587) blocked on Render; mailer is unconfigured (integration preserved).
- Render filesystem is ephemeral; durable state lives in PostgreSQL only.
- Cloudflare Pages not used: the same-origin Render app already serves the SPA.
- The organization settings badge still shows the stored mode (`Disabled`) while the
  status line and assistant panel correctly show `AI AVAILABLE` for demo orgs (cosmetic).
- A DB check constraint (`ck_org_ai_model`) predates the nvidia model, so no BYOK config
  row is stored for the demo orgs; anonymous demo mode resolves at request time.
