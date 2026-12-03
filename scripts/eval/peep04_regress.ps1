param(
    [Parameter(Mandatory=$true)][string]$Python,
    [string[]]$Tests = @('tests')
)
$ErrorActionPreference = 'Stop'
# Test-only credentials for the separately provisioned loopback disposable container.
$env:PROTEUS_DATABASE_URL = 'postgresql+asyncpg://proteus_app:peep04-local-app@127.0.0.1:55440/proteus'
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:peep04-local-owner@127.0.0.1:55440/proteus'
$env:PROTEUS_TEST_DATABASE_URL = $env:PROTEUS_DATABASE_URL
$env:PROTEUS_TEST_MIGRATION_DATABASE_URL = $env:PROTEUS_MIGRATION_DATABASE_URL
$env:PROTEUS_TEST_MAINT_DATABASE_URL = 'postgresql+asyncpg://proteus_maint:peep04-local-maint@127.0.0.1:55440/proteus'
$env:PROTEUS_TEST_OPERATOR_DATABASE_URL = 'postgresql+asyncpg://proteus_operator:peep04-local-operator@127.0.0.1:55440/proteus'
$env:PROTEUS_TEST_SUPERUSER_DATABASE_URL = 'postgresql+asyncpg://postgres:peep04-local-super@127.0.0.1:55440/proteus'
$env:PROTEUS_TEST_PROVIDER_ACCOUNTING_DATABASE_URL = 'postgresql+psycopg://proteus_app:peep04-local-app@127.0.0.1:55440/proteus'
$env:PROTEUS_TEST_DB_AUTHORIZATION = 'disposable-postgresql-authorized'
$env:PROTEUS_TEST_DB_MARKER = 'peep04-local-20261203'
$env:PROTEUS_DB_SSLMODE = 'disable'
$env:PROTEUS_TEST_DB_SSLMODE = 'disable'
$env:PROTEUS_MAILER = 'unconfigured'
$env:GEMINI_API_KEY = 'test-key'
& $Python db_safety.py
if ($LASTEXITCODE -ne 0) { throw 'Disposable database boundary check failed' }
& $Python -m pytest -p no:cacheprovider -q @Tests
exit $LASTEXITCODE
