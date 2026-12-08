# FINAL-02B — Hosted Security Validation Report

Application-level operational security validation (not a penetration test or formal
certification). Executed against the deployed SHA `9b699b52a4d08585c54ab65852cb8c1e62bc95bf`.

## Results

| Control | Result | Evidence |
|---|---|---|
| HTTPS | PASS | `https://proteus-vo4g.onrender.com`; Render `force_https`; Neon TLS |
| Database TLS | PASS | `PROTEUS_DB_SSLMODE=verify-full`; `DatabaseSettings` builds an `ssl` context with hostname verification |
| Restricted runtime role | PASS | `proteus_app`: `rolsuper=false`, `rolbypassrls=false`, `rolcreaterole=false`, not a table owner (68 tables owned by `proteus_owner`) |
| No admin role as runtime | PASS | `pg_stat_activity` shows the app session as `proteus_app`, not `neondb_owner` |
| Migration/runtime separation | PASS | migrations use `proteus_owner`; runtime uses `proteus_app` |
| NOLOGIN definer owners | PASS | `proteus_cp5_*_fn_owner`, `proteus_die07b_fn_owner`, `proteus_demo_pool_fn_owner` are NOLOGIN, NOBYPASSRLS |
| RLS + FORCE RLS | PASS | organizations/scans findings/reports/conversations/evidence/usage events ENABLE+FORCE; membership tablen ENABLE only (documented design) |
| Tenant isolation | PASS | org B cannot read org A scan (HTTP 404) |
| Authentication | PASS | form login 200; `/api/auth/me` 200 |
| Session security | PASS | `PROTEUS_COOKIE_SECURE=true`; session persists across refresh |
| Logout | PASS | POST logout 204; `/me` 401 afterwards |
| CSRF | PASS | login/logout require CSRF+trusted origin; same-origin frontend supplies token |
| Role authorization | PASS | AI ledger dependency enforces owner/admin/member |
| Secret exposure | PASS | no DB URL/keys in the SPA bundle (Railway default removed); credentials only in Render secret store |
| Stack traces public | PASS | errors return generic `Internal Server Error`; tracebacks only in Render logs |
| Test-provider controls | PASS | demo activation is server env only; no public API toggle |
| Password rotation | PASS | exposed `proteus_app` password rotated via Neon reset_password; Render secrets updated |

## Not tested here

- SSRF and request-size limit behavior were not re-exercised against the hosted app
  (covered by the repository's controlled test suite; no live provider requests were authorized).
- Chromium sandbox behavior under Render free memory was not exercised (no live URL inspection).
- No external penetration testing was performed against Render or Neon.

## Residual risk notes

- Render free uses a shared host; noisy-neighbour CPU contention is possible.
- The demo AI env is enabled for the two synthetic orgs; only invited members of those
  orgs can invoke it. Rate limits and quotas from the application remain in force.
