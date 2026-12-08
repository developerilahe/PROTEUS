# FINAL-02B — Deployment Readiness Report

## Preflight

| Item | Value |
|---|---|
| Branch / HEAD (at validation start) | `main` / `311b4c96` (descendant of release candidate `7a7b6ca0`) |
| Migration head | `0024_nullable_investigation` |
| Deploy blocker found | `app.py` lifespan `IndentationError` (all Render deploys `update_failed`) |
| Missing runtime config | `PROTEUS_DOMAIN_VERIFICATION_KEY`, `PROTEUS_MAILER` absent |
| DB mismatch | Render pointed at PG18 project (`proteus-demo-pg16`); approved `proteus-demo-db` is PG16 |
| Exposed credential | `proteus_app` password appeared in a prior report → rotated |

## Corrections applied (minimal, deployment-only)

1. `app.py`: repaired the `try/finally` structure in `app_lifespan` (import works).
2. `Dockerfile` + `deploy/requirements.txt`: restored Playwright and
   `playwright install chromium`; removed the default Chromium-sandbox disable.
3. `static/index.html` + rebuilt bundle: assets under `/static`, same-origin API
   base, client-route fallback, and explicit `AVAILABLE` status handling.
4. `scripts/create_demo_data.py`: skip the optional org-AI BYOK row (schema
   `ck_org_ai_model` predates the nvidia model; demo resolves anonymously).
5. Test-harness expectation: none weakened in this task.

## Readiness verdict

- Application reachable over HTTPS with a healthy database: **YES**.
- Synthetic demo data seeded and retrievable: **YES**.
- Restricted runtime role + RLS verified: **YES**.
- Hosted live AI: **NOT EXECUTED** (awaiting separate approval).
- Hosted live intelligence providers: **NOT EXECUTED**.

## CI status (validated code SHA `9b699b52a4d08585c54ab65852cb8c1e62bc95bf`)

Hosted CI for the exact final commit is reported in the FINAL-02B closure message.
