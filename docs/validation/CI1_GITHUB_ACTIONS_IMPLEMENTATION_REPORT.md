# CI-1 — Secure GitHub Actions Implementation and Local Validation Report

**Date:** 2026-11-25
**Role:** owner-authorized local DevSecOps implementation (no publication)
**Final decision:** **B — CI IMPLEMENTATION COMPLETE WITH DOCUMENTED LIMITATIONS**

## 1. Executive summary

Two minimal, least-privilege GitHub Actions workflows were implemented in a new isolated branch/worktree from the verified `main` baseline: `backend-ci.yml` (Python 3.14 + disposable PostgreSQL 16, full pytest suite, Alembic validation, DSN fail-closed guard) and `frontend-ci.yml` (Node 24, `npm ci`/test/lint/build). Both use safe `pull_request`/`push`/`workflow_dispatch` triggers and `permissions: contents: read`, with no secrets, deployment steps, or production connections.

Structural/YAML validation passed 31/31 checks. A fresh PG16 container reproduced the service design, including the repository role-bootstrap scripts. Local full-suite runs on this `main`-based CI branch produced **870 backend passed, 2 skipped** and **45 frontend passed, 2 skipped**, with lint/build exit 0. Actual GitHub execution cannot be verified until the workflows are published; this is the documented limitation behind decision B.

## 2. Exact baseline SHA

- Remote: `https://github.com/developerilahe/PROTEUS.git`; `git fetch origin main` → `origin/main = 2d6ee4c6fd448d777cdaecfccec8927250203143`.
- No advance since the PR #6 audit; PR #6 remained open at `a56d56d…`, head unchanged; PR #3 open at `c122323…`; PR #5 merged (`2d6ee4c…`).
- Protected workspaces unchanged: `C:\Users\hm\PROTEUS` @ `bc245cd…` (96 dirty entries), `C:\Users\hm\PROTEUS-clean` @ `d651203…`, PR #6 worktree @ `a56d56d…`.

## 3. New branch and worktree

- Branch: `chore/ci-github-actions-foundation` (created from `origin/main`, tracking it).
- Worktree: `C:\Users\hm\AppData\Local\Temp\opencode\ci-github-actions-foundation`.
- HEAD: `2d6ee4c6fd448d777cdaecfccec8927250203143`; no commit made; no push.

## 4. Files created

- `.github/workflows/backend-ci.yml`
- `.github/workflows/frontend-ci.yml`
- `docs/validation/CI1_GITHUB_ACTIONS_IMPLEMENTATION_REPORT.md` (this report)

No application code, test, dependency, migration, lockfile, or settings file was modified.

## 5. Backend workflow design

Job `Backend Tests` on `ubuntu-latest`, 30-minute timeout. Steps: checkout → Python 3.14 (`cache: pip`) → PostgreSQL client install → `pip install -r requirements.txt` (the repository's shim to `deploy/requirements.txt`) → `python -m playwright install --with-deps chromium` → role bootstrap → DSN fail-closed guard → DB readiness → `python -m alembic upgrade head` → `python -m pytest -p no:cacheprovider -q`.

Suite coverage: all backend unit/integration tests, tenancy/RLS, persistence, CP5.1–5.4 quota/idempotency, Domain Discovery, AI provenance and grounding regressions, and browser-inspection tests. No test is skipped or weakened to obtain green CI.

## 6. Frontend workflow design

Job `Frontend Tests, Lint and Build` on `ubuntu-latest`, 20-minute timeout, `working-directory: frontend`, Node 24 with npm cache keyed to root `package-lock.json`. Steps: checkout → setup-node → `npm ci` → `npm test` → `npm run lint` → `npm run build`. Existing scripts used verbatim.

## 7. PostgreSQL service configuration

`postgres:16` service with `POSTGRES_USER=postgres`, `POSTGRES_PASSWORD=ci-superuser-password`, `POSTGRES_DB=proteus`, host port `55433:5432`, and a `pg_isready` health check (10 s interval, 5 s timeout, 15 retries). All seven `PROTEUS_*_DATABASE_URL` values point to `127.0.0.1:55433/proteus` with dedicated CI-only users (`proteus_app`, `proteus_owner`, `proteus_maint`, `proteus_operator`, `postgres`) and CI-only passwords. Port 55433 was chosen because two repository migration tests assert host `127.0.0.1`, database `proteus`, and port not in `{5432, 55432}` (`tests/test_cp52_remediation.py:303–304`, `tests/test_cp53_quotas.py:652–653`).

**Role bootstrap:** the repository's `deploy/dev/init/01_roles.sh` and `02_cp5_roles.sh` create the required roles and NOLOGIN function owners. Direct service mounting was rejected because those scripts carry CRLF line endings, producing `cannot execute: required file not found` in a Linux container (verified in a local trial container). Instead, the runner streams each script through `tr -d '\r' | sh -s`, executing the exact repository scripts. A fresh PG16 container with this approach created all nine required roles successfully.

## 8. Runtime versions

Python 3.14 (matches the local validation interpreter), PostgreSQL 16.16, Node.js 24.21.0. All were exercised locally and passed; no dependency changes were needed.

## 9. Environment isolation

- `GEMINI_API_KEY=test-key`, `PROTEUS_MAILER=unconfigured`, SSL mode `disable` for the disposable service.
- A fail-closed Python guard rejects any non-empty `NEON_*` variable and any DSN whose host is not `127.0.0.1`/`localhost`, whose database is not `proteus`, or whose port is 5432/55432.
- No GitHub secrets are injected; no production credentials, Neon DSNs, or real AI provider keys appear in either workflow.

## 10. Security permissions

`permissions: contents: read` on both workflows; no `pull_request_target`; no `secrets.*` interpolation; no deployment, publish, release, or image-build action; official actions only (`actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`); explicit timeouts; no artifact uploads.

## 11. Local validation commands

```
python -c "import yaml; ... BaseLoader ..."                     -> both workflows parse
python ci1_workflow_check.py                                    -> CI1_WORKFLOW_CHECK=31/31, exit 0
docker run postgres:16 (POSTGRES_DB=proteus, host 55435)        -> exit 0
tr -d '\r' < deploy/dev/init/*.sh | sh -s                       -> BOOTSTRAP=0, 9 roles created
python -m alembic upgrade head                                  -> exit 0 (head 0009_cp54_idempotency)
python -m pytest -p no:cacheprovider -q --tb=line               -> 870 passed, 2 skipped, exit 0 (181.22s)
cd frontend && npm ci / npm test / npm run lint / npm run build -> exit 0 / exit 0 / exit 0 / exit 0
```
Local port 55435 was used only because 55433 is already occupied on this machine; the workflow uses 55433. All DSNs were verified to target the disposable container; Neon variables were cleared.

## 12. Backend test results

On the CI branch (`main` baseline, no PR #6 changes): **870 passed, 2 skipped, 2 warnings, 8 subtests passed, exit 0**. The 2 skips are the two pre-existing live-proxy/optional tests. FUP-QA-001 did not recur. An initial run against a `proteus_ci` DB on port 5432 produced 2 failures with signature `assert ('127.0.0.1', 'proteus_ci') == ('127.0.0.1', 'proteus')`; root cause was the tests' documented disposable-DB guard, fixed by aligning the workflow service to DB `proteus` on port 55433 — no test was modified.

## 13. Frontend test results

On the CI branch: `npm ci` exit 0; `npm test` **45 passed, 2 skipped** (47 tests total), exit 0; `npm run lint` exit 0; `npm run build` exit 0. These counts are the `main` baseline, not PR #6's 67/2; PR #6 adds its own suites.

## 14. Workflow lint results

YAML parsed with PyYAML 6.0.3 using `BaseLoader` (preserves the `on:` key). The custom structural checker verified triggers, job names, permissions, service image/port/health, DSN locals, bootstrap/CRLF handling, action refs, runtimes, step commands, no secrets, no unsafe event, no deployment, timeouts, npm scripts and cache path: **31/31 PASS**.

## 15. PR #6 compatibility assessment

`requirements.txt`, `deploy/requirements.txt` and `pytest.ini` are byte-identical between the CI branch and PR #6's worktree. PR #6's `frontend/package.json` `test` script includes `tests/ai-analyst-contract.test.mjs` and `tests/ai-cache-isolation.test.mjs`, so `npm test` in the published workflow will execute the new cache-isolation suite. PR #6 has no workflow files, so it will inherit these checks automatically once they land on `main`. PR #6's added backend tests (provenance, grounding) are collected by the unchanged full `pytest` command, and its mocked tests need no provider credentials or browser binaries beyond those already installed. PR #6 head remained unchanged; it was not modified.

## 16. Known limitations

- No GitHub Actions run has occurred; workflow execution, runner image behavior, and GitHub-side check reporting remain unverified until publication.
- Branch protection/rulesets are not configured by this task; independent review of PR #6 remains pending.
- FUP-QA-001 is an intermittent known baseline failure and was not suppressed; a future CI run could reproduce it.
- Playwright browser tests require `--with-deps chromium` on the runner; this was validated locally only at the role/bootstrap and test level.
- The CRLF workaround executes repository init scripts via `sh -s`; if those scripts change to require bash-only syntax, the step must be revisited.

## 17. Exact intended status-check names

- **Backend Tests** (`.github/workflows/backend-ci.yml`)
- **Frontend Tests, Lint and Build** (`.github/workflows/frontend-ci.yml`)

These are the job names intended to become required checks in a separately authorized branch-protection task. No protection was configured here.

## 18. Scope and secret audit

Git status shows only the two new workflow files plus this report (no application/test/dependency/migration/CI-settings changes). Local scan: no `secrets.*`, tokens, private keys, credential DSNs, or Neon identifiers in the workflows. No protected workspace, PR #3, PR #6, GitHub main, branch protection, repository settings, or Neon state was modified. No commit or push was made.

## 19. Publication readiness

Ready for the separately authorized independent CI security review and dedicated CI PR publication. Not published in this task. GitHub execution remains the final proof.

## 20. Recommended next action

**B — CI IMPLEMENTATION COMPLETE WITH DOCUMENTED LIMITATIONS.** Next authorized sequence: independent review of the two workflows → local commit + dedicated CI PR → verify GitHub check runs for both job names pass on PR #6 → owner-authorized branch protection requiring those checks and one independent approval → then reconsider PR #6 merge readiness. Do not merge PR #6 in this phase.

---

**Confirmation:** no commit, push, PR, approval, merge, settings change, workflow publication, protected-workspace change, Neon change, application-code change, or test weakening occurred. Temporary validation containers and audit scripts live only in the local disposable/audit environments.
