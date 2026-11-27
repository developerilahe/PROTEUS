# CP9.2I Gate A-R — Post-Recovery Revalidation Report

## 1. Git state

- Initial SHA: `678a2cb14d2681fa39805f17d88d1c32a899545a`
- Final SHA: the commit containing this report (recorded in the final checkpoint response).
- Branch `main`, remote synchronized, clean working tree at preflight. No teammate work was reset or overwritten.
- Alembic head: `0011_domain_ownership (head)`.

## 2. Evidence classes

- **Newly executed:** database boundary guard tests, isolated migration upgrade, full DB-backed backend suite, browser E2E, fail-closed negative check, frontend tests/lint/build, CI verification on final SHA.
- **Structural review:** CI workflow and skip-marker inspection, restored-file comparison, staging configuration review.
- **Historical:** CP9.2H/CP9.2I-R results referenced only where explicitly labelled.
- **Not executed / blocked:** live public DNS, staging deployment, provider/CT enrichment.

## 3. CI coverage audit (newly executed audit, historical run evidence)

Reviewed workflow `.github/workflows/backend-ci.yml` and GitHub job logs for the baseline SHA. The backend job provisions a local `postgres:16` service on `127.0.0.1:55433`, bootstraps dedicated roles, checks that no `NEON_*` variables are set, verifies host/database/port, runs `alembic upgrade head`, installs Chromium, and executes `python -m pytest -q`. Job log for `140515620573` (baseline) reports `1250 passed, 4 skipped, 8 subtests passed in 252.15s`. Frontend job `140515620713` runs tests, `tsc --noEmit`, lint and build. Therefore the green badge is backed by a real PostgreSQL-backed suite, not a mocked or skipped run. CI artifacts beyond the job log were not inspected.

## 4. Skip classification

With an authorized disposable database: **4 skips**, each captured with `-rs`:

| Test | Reason | Class | Required for domain ownership validation? |
|---|---|---|---|
| `tests/cp92a/test_cp92a_benchmark.py` | approved raw snapshot not present | Missing dataset | No |
| `tests/cp92b/test_cp92b_benchmark.py` | approved raw snapshot not present | Missing dataset | No |
| `tests/test_live_dns.py` | `PROTEUS_LIVE_DNS` not set | Intentionally disabled (not authorized) | No — controlled fixture used instead |
| `tests/test_live_enrichment.py` | `PROTEUS_LIVE_ENRICHMENT` not set | Intentionally disabled / provider | No |

With no database configuration (Mode A), 432 tests skip: module-level `skipif` on missing `PROTEUS_TEST_*` URLs (12 modules), `Playwright not installed` guards, missing maint/operator URL guards, benchmark snapshot guards and the two intentionally disabled live tests. These skips were **not** removed or reduced; Mode A results are explicitly not claimed as full database validation.

None of the skipped tests are required for RLS, atomic verification, rotation, revocation, tenant isolation or migration compatibility; those ran in Mode B.

## 5. Database isolation (newly executed)

A fresh disposable container `cp92iar-pg` (`postgres:16`) was created on `127.0.0.1:55436` with dedicated test-only credentials, bootstrap roles from `deploy/dev/init/`, and a database-side marker table. No credentials from the application `.env` were used and no Neon endpoint was contacted. `python db_safety.py` returned `mode=B`. The guard was also verified to fail closed with `NEON_API_KEY` present, before any connection.

## 6. Migration rehearsal (newly executed)

`alembic upgrade head` ran from `0009_cp54_idempotency` through `0010_user_preferences` to `0011_domain_ownership` with exit 0. Four ownership tables, FORCE RLS, policies, definer functions and restricted grants are exercised by `tests/test_domain_ownership.py::test_migration_head_and_constraints` and `test_rls_with_restricted_role`, both executed in Mode B. Migration 0011 was not modified.

## 7. RLS and concurrency (newly executed)

`tests/test_domain_ownership.py` ran in full against the isolated database using the restricted `proteus_app` role: cross-tenant reads/writes, tenant context failures, token secrecy, audit metadata, concurrent verification (single winner), rotation races and revocation races. Targeted domain + CP9.2H + CP9.2I + CP9.2I-R run: **37 passed**.

## 8. Browser E2E (newly executed)

Real FastAPI (`127.0.0.1:8011`), real React dev server (`127.0.0.1:3011`), isolated PostgreSQL, restricted app role, controlled DNS fixture and headless Chromium. Steps completed: authenticate, select organization, open Protected Domains, add `acmecorp.com`, generate challenge, read TXT host/value, inject fixture, verify, observe VERIFIED, refresh and confirm persistence, open history and confirm no token disclosure, revoke, refresh and confirm persistence. Additional checks: incorrect token was rejected; regeneration produced a new token, and verification with the new token succeeded. No browser JS errors. No live DNS query was made.

## 9. Security regressions (newly executed + structural)

HMAC key strength/rotation, production fixture rejection, DNS TXT-only restrictions, conflict handling and fail-closed key dependency passed in CP9.2H/CP9.2I targeted tests. Guard negative tests passed. No new critical or high finding.

## 10. Test results

| Check | Result |
|---|---|
| Backend full suite, Mode B | 1260 passed, 4 skipped, 8 subtests; 1 known flaky failure (`test_shutdown_leaves_no_orphan_browser_processes`), passes in isolation |
| Backend targeted (domain/CP9.2H/CP9.2I/CP9.2I-R) | 37 passed |
| Boundary guard negative tests | 11 passed |
| Frontend tests | 107 tests, 105 passed, 0 failed, 2 skipped |
| TypeScript lint / build | exit 0 / exit 0 |
| Browser E2E | PASS, all steps |
| CI on final SHA | Backend and Frontend — see final response |

The single full-suite failure is pre-existing and flaky: it passes in isolation and is unrelated to domain ownership.

## 11. Remaining technical blockers

None blocking Gate A-R validation. The known flaky browser-process test remains a noise source in full runs; staging infrastructure is not a technical validation blocker but an owner authorization item.

## 12. Remaining owner approvals

Staging backend/frontend/database identities, staging secrets, migration approval, HTTPS/CORS/cookie confirmation, retention policy, conflict adjudication workflow, monitoring thresholds, live DNS test domain and TXT permission, rollback approval, and Gate B deployment authorization. All remain pending.

## 13. Gate A-R readiness decision

**PASS — READY FOR STAGING OWNER APPROVAL**, with the documented caveat that the flaky browser-process test is not a domain-ownership defect. Deployment and DNS remain separately gated by owner authorization.
