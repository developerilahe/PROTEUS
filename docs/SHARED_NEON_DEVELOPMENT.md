# Shared Neon Development Guide

PROTEUS uses one shared Neon development database for all teammates. You do **not** need Docker Desktop, a local PostgreSQL server, or database initialization scripts.

The shared database is a development resource. Treat it as shared data: never reset it, run destructive tests against it, or use privileged roles for normal application requests.

## 1. Clone the repository

```bash
git clone https://github.com/developerilahe/PROTEUS.git
cd PROTEUS
```

## 2. Install backend dependencies

**Windows (PowerShell):**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium   # Linux: playwright install --with-deps chromium
```

## 3. Configure `.env`

Ask the project owner for the **development** connection URL. Never ask for or store the migration-owner URL.

```bash
cp .env.example .env
```

Edit `.env` and set only:

```dotenv
DATABASE_URL=<development Neon application URL supplied by the owner>
PROTEUS_DB_SSLMODE=verify-full
PROTEUS_MAILER=unconfigured
PROTEUS_RATE_LIMIT_SECRET=<shared development value from the owner>
```

`DATABASE_URL` must be a Neon `postgresql+asyncpg://` URL with TLS. There is no localhost fallback and no SQLite fallback. Do not commit `.env`; it is ignored by Git.

**Existing shared `.env`:** the owner's current environment uses the legacy name `PROTEUS_DATABASE_URL` instead of `DATABASE_URL`. That remains fully supported — keep it as-is. If you add `DATABASE_URL`, copy the identical URL; the application rejects conflicting values. New clones should prefer `DATABASE_URL`.

## 4. Verify connectivity (read-only)

```bash
python scripts/check_neon.py
```

Expected output includes `neon`, `tls=verify-full`, `role=proteus_app`, `superuser=False`, `bypassrls=False`, `alembic_revision=0009_cp54_idempotency`, and the public table count. The script never writes to the database.

Do **not** run `alembic upgrade` against the shared development database without explicit owner approval; the revision is already current.

## 5. Start FastAPI

```powershell
uvicorn app:app --reload --port 8000          # Windows
```

```bash
uvicorn app:app --reload --port 8000          # macOS / Linux
```

Check:

```bash
curl -i http://127.0.0.1:8000/api/auth/me     # 401 JSON when signed out
```

## 6. Start the frontend

In a second terminal:

```bash
npm ci
npm run dev                                   # http://127.0.0.1:3000
```

Vite proxies `/api/*` to FastAPI on port 8000. Open <http://127.0.0.1:3000/> and sign in with an account provisioned by the owner.

## 7. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `DATABASE_URL configuration error` | Missing or malformed URL | Set the canonical `DATABASE_URL`; use `postgresql+asyncpg://` |
| `Neon connections require TLS` | No `sslmode` / `PROTEUS_DB_SSLMODE` | Set `PROTEUS_DB_SSLMODE=verify-full` |
| `does not target Neon` | Localhost or non-Neon host | Use the owner-supplied development URL |
| `both set with different values` | `DATABASE_URL` and `PROTEUS_DATABASE_URL` disagree | Keep only one, or copy the identical URL into both |
| Connection timeout | Network/VPN or Neon compute suspended | Retry; check network access to Neon |
| `role is privileged` | Wrong URL/role | Request the restricted `proteus_app` development URL |
| Database routes return 503 | App started without configuration | Re-run `python scripts/check_neon.py`, then restart FastAPI |

Never paste connection URLs, passwords, or API keys into chat, issues, logs, or frontend files.

## 8. Working safely with shared data

- Use normal authenticated APIs for scans, organizations and AI usage; those writes are expected and tenant-scoped by RLS.
- Never truncate, drop, reset, re-seed or migrate the shared database.
- Never run the full pytest database suite with `PROTEUS_TEST_DATABASE_URL` pointing at the shared development database. The test guard fails closed when a Neon test URL is present without `PROTEUS_REQUIRE_NEON_TEST_DB=1` and a verified isolated branch.
- Developers do not receive `MIGRATION_DATABASE_URL`; schema changes are owner-controlled.
- Multiple developers and multiple backend processes may connect concurrently; tenant context is transaction-scoped (`set_config(..., true)`), so it cannot leak between requests or connections.

## 9. Tests

Safe local checks:

```bash
python -m pytest -p no:cacheprovider -q tests/test_db_config_neon.py
npm test
npm run lint
npm run build
```

Database integration tests require an explicitly isolated environment and are not part of standard onboarding. GitHub Actions currently uses its own disposable PostgreSQL service until Neon CI branch isolation is provisioned.

Legacy local Docker artifacts (`docker-compose.dev.yml`, `deploy/dev/`) are retained for historical diagnostics only and are not part of the supported workflow.
