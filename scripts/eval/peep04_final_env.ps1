# Explicit disposable-only acceptance environment. Never source real credentials.
$base = 'C:\Users\hm\AppData\Local\Temp\opencode'
$research = "$base\peep04-final-research"
$noncePath = "$research\acceptance-nonce.txt"
if (-not (Test-Path $noncePath)) {
    [IO.File]::WriteAllText($noncePath, [Guid]::NewGuid().ToString('N'))
}
$env:PROTEUS_ACCEPTANCE_NONCE = [IO.File]::ReadAllText($noncePath).Trim()
$env:PROTEUS_ACCEPTANCE_RECEIPT = "$research\acceptance-receipt.json"
$env:PROTEUS_ACCEPTANCE_MODE = 'disposable-local'
$env:PROTEUS_ACCEPTANCE_ORIGIN = 'http://127.0.0.1:3000'
$env:PROTEUS_API_TARGET = 'http://127.0.0.1:8000'
$env:PROTEUS_ENV = 'development'
$env:PYTHON_DOTENV_DISABLED = '1'
$env:PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY = '1'
$env:PROTEUS_ENABLE_EXPERIMENTAL_DETECTION = '1'
$env:PROTEUS_ENABLE_EXPERIMENTAL_INSPECTION = '1'
$env:PROTEUS_EXPERIMENTAL_INSPECTION_ROOT = $research
$env:PROTEUS_EXPERIMENTAL_MODEL_DIR = "$base\peep04-research\internal-v2"
$env:PROTEUS_EXPERIMENTAL_MODEL_SHA256 = '70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da'
$env:PROTEUS_EXPERIMENTAL_VISION_MODEL = "$base\peep04-research\visual-model\vision_model_quantized.onnx"
$env:PROTEUS_HCD3_DATA = "$base\hcd4-research"
$env:PROTEUS_ALLOWED_ORIGINS = 'http://127.0.0.1:3000'
$env:PROTEUS_RATE_LIMIT_SECRET = 'peep04-final-disposable-fixture-only'
$env:PROTEUS_MAILER = 'unconfigured'
$env:PROTEUS_DB_SSLMODE = 'disable'
$env:PROTEUS_TEST_DB_SSLMODE = 'disable'
$env:PROTEUS_TEST_DB_AUTHORIZATION = 'disposable-postgresql-authorized'
$env:PROTEUS_TEST_DB_MARKER = 'peep04-local-20261203'
foreach ($pair in @(
    @('DATABASE','proteus_app','app'), @('MIGRATION_DATABASE','proteus_owner','owner'),
    @('TEST_DATABASE','proteus_app','app'), @('TEST_MIGRATION_DATABASE','proteus_owner','owner'),
    @('TEST_MAINT_DATABASE','proteus_maint','maint'), @('TEST_OPERATOR_DATABASE','proteus_operator','operator'),
    @('TEST_SUPERUSER_DATABASE','postgres','super')
)) {
    [Environment]::SetEnvironmentVariable("PROTEUS_$($pair[0])_URL",
        "postgresql+asyncpg://$($pair[1]):peep04-local-$($pair[2])@127.0.0.1:55440/proteus", 'Process')
}
# Any inherited proxy, NEON_ or other database variable is deliberately NOT
# cleared: the preflight rejects it so an unsafe shell is visible.
