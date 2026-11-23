# Local PostgreSQL (CP1)

This directory supports a disposable local PostgreSQL 16 instance for
development and a separate migration/application role.

1. `cp deploy/dev/.env.example .env` (PowerShell: `Copy-Item deploy/dev/.env.example .env`)
2. Replace the three password placeholders in `.env`.
3. `docker compose -f docker-compose.dev.yml up -d`
4. Export the two URLs from `.env` in the shell that starts FastAPI:

```powershell
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:...@127.0.0.1:55432/proteus'
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:...@127.0.0.1:55432/proteus'
```

5. Apply migrations:

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

The application role `proteus_app` has no `CREATE` privilege and does not own
tables. The migration owner `proteus_owner` owns the schema and applies
migrations. RLS policies for future tenant tables must be created with
`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` so the owner cannot
bypass them accidentally.

Initialization runs only on an empty volume. Removing the volume destroys
local data; do it only when you intend to reset.
