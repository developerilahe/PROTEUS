# PROTEUS — CP1 PostgreSQL Foundation Report

**Date:** 2026-11-22
**Scope:** Database infrastructure only. No identity, tenancy, scan persistence, URL-inspection persistence, AI persistence, or API behavior changes.
**Result:** **CP1 — PASS** (foundation scope).

---

## 1. Initial architecture findings

| Area | Finding |
|---|---|
| Runtime | Single-process FastAPI under Granian (1 worker). |
| Startup/shutdown | `app_lifespan` starts a Playwright `BrowserService` and a separate inspection orchestrator, then stops them on shutdown. No database existed. |
| Configuration | Environment variables only (`PROTEUS_API_TARGET`, `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`). No central settings module. |
| Persistence | None. `scan_jobs: dict[UUID, ScanJob]`; screenshots on disk; screenshot references in memory. |
| Dependencies | `fastapi`, `uvicorn`, `pydantic`, `pytest`, `dnspython`, `playwright`. Python 3.14 venv. |
| Tests | `pytest` (398 passed, 1 skipped at CP0.5); frontend `node --test`; no PostgreSQL tests; no CI workflows in the repository. |
| Shell/test DB | Docker Desktop installed; engine was stopped. A real PostgreSQL 16 container was used for validation on port 55432. |

**How PostgreSQL was introduced without disrupting the scanner**
- The engine is created in the FastAPI lifespan, not at import.
- Missing configuration leaves the manager disabled; unreachable PostgreSQL is logged and the app still starts.
- No existing route was changed or made DB-dependent.
- The scanner remains in-memory exactly as before.
- Malformed database configuration fails startup loudly (a configuration error, not an availability outage).

**Conflicts with approved decisions**
- None. SQLAlchemy async, Alembic, separate roles, and `FORCE ROW LEVEL SECURITY` were all compatible with the current code. No synchronous DB calls were introduced.

---

## 2. Database architecture implemented

```
db/
├── __init__.py
├── base.py       declarative Base + naming convention (no tables)
├── config.py     env-driven settings + URL validation + password masking
├── engine.py     async engine, sessionmaker, startup/ping/session/shutdown
└── deps.py       reserved FastAPI session dependency (not used by routes yet)
migrations/
├── env.py        async Alembic environment (migration-owner URL only)
├── script.py.mako
└── versions/
    ├── 0001_baseline.py
    └── 0002_rls_foundation.py
alembic.ini
```

- **No business tables** were created. `0001_baseline` is intentionally a no-op; `0002_rls_foundation` creates a single stable SQL function for future policies.
- **No `metadata.create_all()`** anywhere.
- **No synchronous database operations** in request paths. The session factory is async.
- **Lifecycle:** engine creation and connection verification happen during lifespan startup; disposal on shutdown. `DatabaseManager.session()` refuses to hand out sessions when unavailable.
- **Configuration:** `PROTEUS_DATABASE_URL` (application role) and `PROTEUS_MIGRATION_DATABASE_URL` (migration owner). Optional pool/echo/timeout variables.

---

## 3. Dependency and configuration changes

**Added to `requirements.txt` (installed in the venv):**

```
sqlalchemy[asyncio]>=2.0     # installed 2.1.9
asyncpg>=0.30                # installed 0.32.0
alembic>=1.14                # installed 1.20.1
```

No other dependency was added. `starlette.responses` used by CP0.5 is already part of FastAPI.

**Environment variables**

| Variable | Purpose |
|---|---|
| `PROTEUS_DATABASE_URL` | Application role URL (`postgresql+asyncpg://...`). |
| `PROTEUS_MIGRATION_DATABASE_URL` | Migration-owner URL; used only by Alembic. |
| `PROTEUS_DB_ECHO` | SQL echo (default false). |
| `PROTEUS_DB_POOL_SIZE` | Pool size (default 5). |
| `PROTEUS_DB_MAX_OVERFLOW` | Overflow (default 5). |
| `PROTEUS_DB_POOL_TIMEOUT` | Pool wait (default 10 s). |
| `PROTEUS_DB_CONNECT_TIMEOUT` | Connect timeout (default 5 s). |

- `.env` is already gitignored. No credentials are committed.
- `DatabaseSettings.masked_url` is used for logs; passwords never appear.
- URL validation requires the `postgresql+asyncpg` driver and a host/database.

---

## 4. Migration structure and commands

| Revision | Purpose |
|---|---|
| `0001_baseline` | Empty baseline; establishes the Alembic graph/version table without inventing entities. |
| `0002_rls_foundation` | Creates `public.current_organization_id()` (reads transaction-local `app.current_organization_id`). Downgrade drops it. |

Commands (from the repository root, migration-owner URL set):

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic history
.\.venv\Scripts\python.exe -m alembic downgrade base   # test/scratch only
```

Observed:

```
0001_baseline -> 0002_rls_foundation (head), CP1 RLS foundation: tenant-context helper.
0002_rls_foundation (head)
```

Migration upgrade, downgrade to base, and re-upgrade were exercised by tests against the PostgreSQL container.

---

## 5. Database role design

| Role | Purpose | Privileges |
|---|---|---|
| `proteus_owner` (dev) / `proteus_test_owner` (tests) | Migration owner | Login, database owner, `USAGE, CREATE` on `public`, owns future tables; **not** a superuser in the dev/test setup. |
| `proteus_app` / `proteus_test_app` | Application role | Login, `CONNECT`, `USAGE` on `public`, DML on future tables via default privileges; **no `CREATE`**, does not own tables. |

- The bootstrap/compose script sets `ALTER DEFAULT PRIVILEGES` so tables created by the owner grant `SELECT/INSERT/UPDATE/DELETE` to the application role (and sequence usage).
- The application role is used by `PROTEUS_DATABASE_URL`; Alembic uses `PROTEUS_MIGRATION_DATABASE_URL`.
- Tests prove the app role cannot `CREATE TABLE` in `public`, can perform DML on an owner-created table, and does not own it.

---

## 6. RLS foundation and limitations

**Implemented foundation**
- `public.current_organization_id()`:
  ```sql
  SELECT NULLIF(current_setting('app.current_organization_id', true), '')::uuid
  ```
- Intended per-transaction context:
  ```sql
  SELECT set_config('app.current_organization_id', '<uuid>', true);
  ```
  The `true` argument makes it transaction-local; pooled connections cannot leak tenant context.
- A scratch-table probe test proves the mechanism:
  - `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`.
  - Policy uses `public.current_organization_id()` for both `USING` and `WITH CHECK`.
  - App role sees only the matching organization; without context sees zero rows.
  - The table owner is also subject to the policy because of `FORCE`.

**Limitations (explicit)**
- **No production tenant tables or policies exist yet.** CP3 must create them with `ENABLE` + `FORCE RLS` and the application role must not own them.
- No route sets tenant context yet; CP3 will add the dependency that runs `set_config(..., true)` inside the same transaction as the query.
- The RLS probe lives in tests only and is dropped after use.
- `current_organization_id()` returns NULL when context is absent; policies must treat NULL as no access.

---

## 7. Local development setup

Files:

- `docker-compose.dev.yml` — PostgreSQL 16 on `127.0.0.1:55432`, named volume, healthcheck.
- `deploy/dev/init/01_roles.sh` — creates `proteus_owner` and `proteus_app` from env passwords, sets ownership/default privileges.
- `deploy/dev/.env.example` — placeholders only (no secrets).
- `deploy/dev/README.md` — setup steps.

Quick start (PowerShell):

```powershell
Copy-Item deploy/dev/.env.example .env
# edit the three password placeholders
docker compose -f docker-compose.dev.yml up -d
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:<password>@127.0.0.1:55432/proteus'
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:<password>@127.0.0.1:55432/proteus'
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Then start FastAPI as usual. Initialization runs only on an empty volume; resetting the volume is destructive and must be deliberate.

---

## 8. Test environment requirements

- A **real PostgreSQL** instance (SQLite is not used for any PostgreSQL-specific test).
- Two URLs, normally pointing at a dedicated test database:
  - `PROTEUS_TEST_MIGRATION_DATABASE_URL` (owner)
  - `PROTEUS_TEST_DATABASE_URL` (application role)
- `deploy/dev/test_db.sql` documents creating a dedicated `proteus_test` database and the two roles with psql variables (no passwords in the file).
- Tests skip with an explicit reason when the URLs are absent; they never use a developer's personal database or production credentials.
- The tests create/migrate/drop only objects inside the configured test database; the RLS probe table is dropped in `finally`.

**Validation instance used for this report:** PostgreSQL 16.16 in a Docker container on `127.0.0.1:55432`, dedicated database and roles. Test-only credentials were local and are not committed.

---

## 9. Test commands and actual results

```powershell
# PostgreSQL-specific CP1 tests (25 total)
.\.venv\Scripts\python.exe -m pytest tests\test_db_config.py tests\test_db_postgres.py tests\test_app_db_lifecycle.py -q
# 25 passed

# Full backend suite
.\.venv\Scripts\python.exe -m pytest -q
# 423 passed, 1 skipped, 8 subtests passed

# Frontend
cd frontend
node --test tests\contract.test.mjs tests\vite-config.test.mjs tests\proxy-live.test.mjs
# 18 passed
node_modules\.bin\tsc --noEmit
# pass
node_modules\.bin\vite build
# pass (pre-existing chunk-size warning)
```

Breakdown:

| Suite | Result |
|---|---|
| `tests/test_db_config.py` | 16 passed |
| `tests/test_db_postgres.py` | 5 passed |
| `tests/test_app_db_lifecycle.py` | 4 passed |
| Full backend | 423 passed, 1 skipped, 8 subtests |
| Frontend unit | 18 passed |
| Frontend type-check/build | pass |

**Live application check**
- Started Granian with `PROTEUS_DATABASE_URL` pointing at the app role.
- `pg_stat_activity` showed `proteus_cp1_app` connected to the test database (`idle`).
- An offline scan returned **262 findings** (`CRITICAL: 2, HIGH: 66, WATCH: 174, LOW: 20`), proving the scanner still works with the DB configured.
- No API route or response model changed.

---

## 10. Security considerations

- Credentials are environment-only; `.env` is gitignored; no credentials in code, migrations, compose, or tests.
- Logs use the masked URL; connection failures log only the exception type.
- Application and migration roles are distinct; the app role cannot create tables or own schema objects.
- RLS foundation uses transaction-local context, `FORCE ROW LEVEL SECURITY`, and a non-owner app role.
- No `metadata.create_all()` and no automatic DDL at startup.
- No DB connection at import; no synchronous DB calls in async paths.
- Database unavailability does not crash the scanner; later DB-dependent routes will return 503 until connectivity is restored.
- Malformed configuration fails startup instead of silently running without the intended DB.
- `.env` remains ignored; the example file contains placeholders only.

---

## 11. Known limitations

1. **No business tables or models** (`users`, organizations, scans, findings, URL inspections, AI usage) — deferred by design.
2. **No production RLS policies** yet; only the helper function and a test-only scratch probe. CP3 must apply `ENABLE`/`FORCE` policies to every tenant-owned table.
3. **No application route uses the database**; `get_db_session` is reserved for later checkpoints.
4. The app starts **degraded** when PostgreSQL is unreachable; later DB-dependent routes must return 503 (dependency prepared).
5. **In-memory scans are not migrated**; scan persistence is CP4.
6. Dev/test database creation is **manual**; there is no CI workflow in the repository, so PostgreSQL tests skip unless the two URLs are configured.
7. The migration owner is non-superuser in the dev/test setup, but production role provisioning and privilege verification remain deployment tasks.
8. No connection retry/backoff beyond startup ping; later checkpoints may add retries at the request boundary.

---

## 12. Explicitly deferred

| Checkpoint | Deferred work |
|---|---|
| CP2 | Users, credentials, Argon2id, sessions, reset tokens, invite-only bootstrap. |
| CP3 | Organizations, memberships, invitations, roles, personal workspaces, tenant context dependency, production RLS policies. |
| CP4 | Scans, findings, clusters, URL inspections, screenshot evidence, reaper/durability. |
| CP5 | AI usage events, quotas, shared rate limiting, audit/security events. |
| CP6 | Frontend auth, workspace switching, history, preferences, URL-state completion. |

No CP2 work was started.

---

## Acceptance criteria — pass/fail

| Criterion | Result | Evidence |
|---|---|---|
| PostgreSQL connection configuration works | **PASS** | Config tests; live app connection as app role; `pg_stat_activity` |
| SQLAlchemy asynchronous infrastructure works | **PASS** | Async engine/session tests; live app |
| Alembic migrations execute against PostgreSQL | **PASS** | Upgrade/downgrade/up tests; current head `0002` |
| Application and migration roles separated | **PASS** | Role tests; app cannot CREATE; owner owns schema |
| Database lifecycle correctly managed | **PASS** | Startup/availability/shutdown tests; live app |
| PostgreSQL-specific tests pass | **PASS** | 25 passed |
| Existing backend and frontend tests remain passing | **PASS** | 423 backend; 18 frontend; build |
| Existing scanner behavior and API contracts unchanged | **PASS** | 262-finding live scan; no route changes |
| No secrets introduced | **PASS** | Env-only; `.env` ignored; placeholders; masked logs |
| Documentation accurately describes implementation and limitations | **PASS** | This report + updated architecture docs |

---

## Final decision

**CP1 — PASS.**

The foundation is implemented and verified against a real PostgreSQL 16 instance. No business data, identity, or tenancy features were introduced. Public deployment is still not authorized; CP2–CP5 and deployment security gates remain required.
