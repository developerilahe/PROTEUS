# CI-1 — Independent GitHub Actions Security and Reliability Acceptance Report

**Date:** 2026-11-25
**Reviewer role:** independent DevSecOps / GitHub Actions security / PostgreSQL security / Python-FastAPI / React-TypeScript CI auditor
**Mode:** READ-ONLY ACCEPTANCE — no workflow/code/test edits, commits, pushes, PRs, approvals, merges, settings, or Neon changes
**Final decision:** **B — ACCEPTANCE PASSED WITH NON-BLOCKING LIMITATIONS**

## 1. Executive decision

The two workflows are safe and reliable enough for publication as a dedicated CI PR. No blocking security or reliability defect was found. Structural audit 31/31, DSN fail-closed adversarial suite 11/11, PostgreSQL 16 bootstrap reproduced with all 9 required roles, backend full suite **870 passed / 2 skipped**, frontend **45 passed / 2 skipped** with lint/build exit 0. Non-blocking residuals: mutable action tag refs, a pipeline failure-masking edge case in the bootstrap step, unbounded Python dependency lower bounds, untrusted-PR execution of bootstrap scripts with disposable DB credentials, and the unavoidable fact that GitHub-side execution has not yet occurred. GitHub runtime is explicitly marked unverified.

## 2. Exact repository baseline

- Remote `https://github.com/developerilahe/PROTEUS.git`; `git fetch origin main` → `origin/main = 2d6ee4c6fd448d777cdaecfccec8927250203143` (unchanged; no workflow files on main — `git ls-tree origin/main -- .github/workflows` empty).
- CI branch `chore/ci-github-actions-foundation`, worktree `C:\Users\hm\AppData\Local\Temp\opencode\ci-github-actions-foundation`, HEAD `2d6ee4c…`, merge-base with main `2d6ee4c…`, no staged changes.
- PR #6 open @ `a56d56d…`; PR #3 open @ `c122323…`; PR #5 merged (`2d6ee4c…`); PR #6 review still requested from `RinAliyeva`, no reviews submitted; PR #6 status `pending`, 0 checks.
- Protected workspaces unchanged: `C:\Users\hm\PROTEUS` @ `bc245cd…` (96 dirty entries), `C:\Users\hm\PROTEUS-clean` @ `d651203…`, PR #6 worktree @ `a56d56d…`.
- CI worktree unchanged after its report: only `.github/`, `docs/validation/CI1_GITHUB_ACTIONS_IMPLEMENTATION_REPORT.md`, and local `node_modules/` untracked.

## 3. Branch/worktree and source files reviewed

Reviewed actual contents (not the summary) of:
- `.github/workflows/backend-ci.yml` (148 lines)
- `.github/workflows/frontend-ci.yml` (45 lines)
- `docs/validation/CI1_GITHUB_ACTIONS_IMPLEMENTATION_REPORT.md`
- Supporting repository files: `requirements.txt`, `deploy/requirements.txt`, `pytest.ini`, `db/config.py`, `tests/conftest.py`, `tests/test_cp52_remediation.py:298–304`, `tests/test_cp53_quotas.py:647–653`, `deploy/dev/init/01_roles.sh`, `deploy/dev/init/02_cp5_roles.sh`, `frontend/package.json`.

## 4. Workflow structure assessment

Independent YAML parse with PyYAML `BaseLoader` (preserves `on:`): both documents valid. Independent structural checker: **31/31 PASS**. Triggers are `pull_request` → `main`, `push` → `main`, `workflow_dispatch`; no `pull_request_target`, no path filters, no concurrency/cancellation keys, no deployment triggers. Job names are exactly **Backend Tests** and **Frontend Tests, Lint and Build**; both are unambiguous and usable as GitHub required check contexts (job-level `name`, no duplicate names). Timeouts: 30 min backend, 20 min frontend.

## 5. Trigger and permission analysis

`permissions: contents: read` on both workflows (verified line 11–12 in each). No `secrets.*` interpolation, no write token, no elevated events. `pull_request` from forks receives a read-only token; no deploy credentials are used. The only credentials present are disposable CI database passwords declared in workflow env, never repository secrets.

## 6. Supply-chain security assessment

Official actions only: `actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`. These are **mutable major-version tags, not immutable commit SHAs** — a residual supply-chain risk (LOW/MEDIUM); recommend SHA pinning in a future hardening task. Dependency installation: frontend uses `npm ci` with committed root `package-lock.json` (reproducible). Python uses `python -m pip install -r requirements.txt`, whose files use lower bounds (`fastapi>=0.110`, etc.) with no lock/constraints — reproducible only to a lower bound (LOW reliability risk). `pip check` on the local Python 3.14 environment reported "No broken requirements found." No third-party actions, no artifact uploads, no caches of secrets.

## 7. PostgreSQL 16 isolation findings

Service `postgres:16` with `POSTGRES_DB=proteus`, user `postgres`, host port `55433:5432`, `pg_isready` health check (10 s/5 s/15 retries). All seven test/DSN env values point to `127.0.0.1:55433/proteus` with dedicated CI users and CI-only passwords. Port 55433 satisfies the repository's disposable-DB guards at `tests/test_cp52_remediation.py:303–304` and `tests/test_cp53_quotas.py:652–653` (host `127.0.0.1`, DB `proteus`, port not in {5432, 55432}). `db/config.py:15–18` confirms no fallback to a plain `DATABASE_URL`, so the guard covers the effective application DSN source.

## 8. DSN fail-closed test results

The guard code was extracted programmatically from the workflow step and executed with controlled environments: **11/11 PASS**:
- baseline safe DSNs → exit 0;
- non-empty `NEON_DATABASE_URL` → exit 1; non-empty `NEON_API_KEY` → exit 1;
- remote production host → exit 1; wrong database name → exit 1; port 5432 → exit 1; port 55432 → exit 1;
- missing DSN → exit 1; malformed DSN (`not-a-url`) → exit 1; empty DSN → exit 1;
- unrelated `DATABASE_URL=postgresql://u@remote.example/prod` → exit 0 (not consumed by the application, so not a fail-open path).

Guard checks every enumerated effective DSN, not a single optional variable. No external database connection was made during testing.

## 9. Role-bootstrap findings

Workflow lines 73–88 stream the two trusted repository scripts with `tr -d '\r' | sh -s` under `set -eu`, using `PGHOST=127.0.0.1`, `PGPORT=55433` and CI-only passwords. CRLF normalization is safe for these shell/SQL scripts and was required because mounting them directly into a Linux container failed with `cannot execute: required file not found` (shebang with CR). In a fresh disposable PG16 container the exact approach created **all 9 required roles** (`proteus_app`, `proteus_owner`, `proteus_maint`, `proteus_operator`, 5 NOLOGIN CP5 function owners); `BOOTSTRAP=0`, PostgreSQL 16.16. Scripts are repository content, connect only via PGHOST/PGPORT to the local service, and require no privileged container.

**Failure propagation test (disposable container):** inner script `exit 7` → pipeline exit 7 (correct); partial script `exit 1` → pipeline exit 1 (correct); **missing input file → `tr` error but `sh -s` exits 0, pipeline reported success**. This is a LOW reliability defect (CI1-002): later Alembic/test steps still fail closed, so it cannot produce a false green job, but the bootstrap step itself can appear successful. Recommend `set -o pipefail` or an explicit input-file existence check.

## 10. Alembic migration assessment

`python -m alembic upgrade head` runs against `PROTEUS_MIGRATION_DATABASE_URL` (CI local DSN), executed after bootstrap and guard. Independently reproduced: migration head `0009_cp54_idempotency` reached with exit 0; full suite then passed. RLS/tenancy and CP5 migration tests executed against the intended CI roles and passed. No production database was contacted. Migration errors propagate (no `|| true`, no `continue-on-error`, no `set +e` — 0 suppression matches).

## 11. Backend runtime compatibility

Local Python **3.14.7**, `pip check` clean; FastAPI/SQLAlchemy/asyncpg/Alembic/Pydantic/pytest/Playwright imports and full suite worked. Ubuntu-runner differences remain (GHA-hosted image, apt-installed `postgresql-client`, `playwright install --with-deps chromium`), so Python 3.14 compatibility on the runner is **GitHub-only unverified**. Chromium provision step present at line 68. Full pytest command at line 148; no hidden skips or test exclusions (`pytest.ini` only sets markers and loop scope); `PYTHONDONTWRITEBYTECODE=1` and `-p no:cacheprovider` avoid artifact writes.

## 12. Frontend runtime compatibility

Local Node **v24.21.0**. Commands from the workflow were reproduced in an isolated audit copy of `frontend/` (junctioned to existing `node_modules`, CI worktree untouched): `npm test` exit 0 — **45 passed, 2 skipped**; `npm run lint` exit 0; `npm run build` exit 0. `npm test` uses `node --test` (non-watch, no interactive mode). `npm ci` reproducibility was previously validated by the implementation run; the audit run reused the installed tree. Cache keyed to root `package-lock.json`; no credentials in cache config. GitHub runner execution remains unverified.

## 13. Independent test results

```
structural audit                 -> CI1_STRUCTURAL_AUDIT=31/31, exit 0
DSN guard adversarial            -> CI1_GUARD_ADVERSARIAL=11/11, exit 0
fresh PG16 bootstrap             -> BOOTSTRAP=0, 9 roles, PG 16.16
backend full suite (CI branch)   -> 870 passed, 2 skipped, 2 warnings, 8 subtests, exit 0 (178.23s)
frontend tests                   -> 45 passed, 2 skipped, exit 0
frontend lint / build            -> exit 0 / exit 0
```
No Neon DSNs, no real provider credentials. FUP-QA-001 did not recur; not suppressed.

## 14. Failure-path test results

Static: all `run` steps rely on GitHub's default fail-fast (`bash -e`); 0 occurrences of `|| true`, `continue-on-error`, `set +e`, `2>/dev/null`, or `exit 0`. Executed: DSN guard failures (9 adversarial cases), bootstrap inner/partial failure and missing-file edge case (above). Not executed in a GitHub runner: apt install failure, pip install failure, PG service unavailability at runner level, Chromium install failure, Alembic failure at runner level, individual backend test failure, frontend test/lint/build failure at runner level — these are inferred from shell semantics and documented as **unverified GitHub-only behavior** (CI1-005).

## 15. PR #6 compatibility

PR #6 head unchanged (`a56d56d…`), contains no `.github/workflows` (API 404), so it will inherit these checks when they land on `main`. Its `deploy/requirements.txt` and `pytest.ini` are byte-identical to the CI branch; its `frontend/package.json` `test` script (verified via GitHub API decode) includes both `tests/ai-analyst-contract.test.mjs` and `tests/ai-cache-isolation.test.mjs`. The full `pytest` command will collect PR #6's added provenance/grounding tests (accepted baseline 898 passed / 2 skipped); `npm test` will run PR #6's extended suite (accepted baseline 67 passed / 2 skipped). No additional browser or provider requirements were introduced by PR #6.

**Trigger limitation:** a workflow added to `main` generally does not create checks on an already-open PR until a new synchronizing event on that PR (e.g., an authorized push to its branch, reopening, or an "Update branch" action). Do not push empty commits or trigger workflows during this audit. The recommended owner-authorized approach after CI publication/merge is to synchronize PR #6 through a normal repository action and then verify both checks appear and pass.

## 16. Scope and secret audit

Only `.github/workflows/backend-ci.yml`, `.github/workflows/frontend-ci.yml` and the implementation report are new; no application code, tests, migrations, dependencies, lockfiles, AI grounding, CP5, tenancy/RLS, Domain Discovery, or protected-workspace files changed. Local secret scan: 0 token/key/private-key patterns; the two `secrets.` matches are comment text ("never receives write tokens or secrets."), not interpolations. No secret values exposed in this report.

## 17. Findings register

| ID | Severity | File/line | Evidence | Impact | Blocking? | Remediation / regression |
|---|---|---|---|---|---|---|
| CI1-001 | LOW/MED | both workflows, `uses:` lines | Mutable `@v4/@v5` tags, not SHA-pinned | Supply-chain drift risk | No | Pin actions to commit SHAs; verify withDependabot-free pinned refs |
| CI1-002 | LOW | `backend-ci.yml:87` | Missing input file: `tr` fails, `sh -s` exits 0 → step passes | Partial bootstrap can be silently skipped; later steps still fail closed | No | Add `set -o pipefail` or `-f "$script"` guard; regression: missing-file test must fail |
| CI1-003 | MEDIUM | `backend-ci.yml:5,73–88` | `pull_request` executes PR-supplied `deploy/dev/init/*.sh` with CI superuser DB password | Untrusted fork code could misuse disposable CI DB credentials; no production secrets | No | Run trusted inline SQL from workflow, or restrict bootstrap to same-repo PRs |
| CI1-004 | LOW | `requirements.txt`, `deploy/requirements.txt` | `>=` lower bounds, no lock/constraints | Python install not fully reproducible on runners | No | Add constraints file/pinned CI requirements |
| CI1-005 | LOW | both workflows | No GitHub run yet | Runner behavior unverified | No | Publish CI PR, observe both checks, then require them |
| FUP-QA-001 | LOW/MED | pre-existing test | Not reproduced this review | Intermittent flake | No | Monitor only; do not skip |

No CRITICAL or HIGH finding. No fail-open to an external database was found.

## 18. Acceptance criteria matrix

| Criterion | Result |
|---|---|
| Workflow syntax | PASS (31/31 structural) |
| Triggers correct/safe | PASS |
| Permissions least privilege | PASS |
| PostgreSQL isolation fail closed | PASS (11/11 guard) |
| Role bootstrap reproducible | PASS (9 roles; minor CI1-002) |
| Migration execution safe | PASS |
| Backend full suite | PASS (870/2) |
| Frontend full suite | PASS (45/2) |
| Lint/build failure propagation | PASS (static; GitHub execution unverified) |
| Python 3.14 compatible | PASS locally; GitHub-only unverified |
| Node 24 compatible | PASS locally; GitHub-only unverified |
| Playwright provisioned | PASS locally; GitHub-only unverified |
| PR #6 compatibility | PASS |
| Secrets | PASS |
| Scope CI-only | PASS |
| Existing workspaces preserved | PASS |
| GitHub runtime explicitly unverified | PASS |

## 19. GitHub-only validation limitations

No workflow has run on GitHub; action tag resolution, ubuntu-latest package availability, `playwright install --with-deps` behavior, service-container networking at port 55433, and actual check reporting cannot be confirmed locally. These are explicitly **unverified**, not failures. Do not treat zero checks on PR #6 as CI success.

## 20. Recommended next action

**B — ACCEPTANCE PASSED WITH NON-BLOCKING LIMITATIONS.** Next separately authorized step: commit the CI branch and publish it as a dedicated CI PR; verify real GitHub Actions execution of **Backend Tests** and **Frontend Tests, Lint and Build** (including on PR #6 after a safe synchronizing event); only then configure required checks and one independent approval, and reconsider PR #6 merge readiness. No merge or approval is authorized by this review.

---

**Confirmation:** no workflow, application, test, dependency, settings, or protected-workspace modification; no commit, push, PR, approval, merge, Neon access, branch/worktree deletion, or real-provider call occurred. All temporary harnesses and containers are outside the protected worktrees.
