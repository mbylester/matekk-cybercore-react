$ErrorActionPreference = 'Stop'

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Get-Command python -ErrorAction Stop
$portListener = Get-NetTCPConnection -LocalPort 8001 -State Listen -ErrorAction SilentlyContinue
if ($portListener) {
    throw 'Port 8001 is already in use. Stop the Docker API with "docker compose stop api", then run this script again.'
}

$overrides = @{
    COLLECTOR_PROFILE = 'windows'
    COLLECTOR_CONFIG_PATH = Join-Path $repositoryRoot 'collector\fluent-bit.yaml'
    COLLECTOR_MANAGED_INPUTS_PATH = Join-Path $repositoryRoot 'collector\fluent-bit-managed-windows.yaml'
    COLLECTOR_INPUTS_STATE_PATH = Join-Path $repositoryRoot 'collector\collector-inputs-windows.json'
    COLLECTOR_METRICS_URL = 'http://127.0.0.1:2020/api/v1/metrics'
    COLLECTOR_RELOAD_URL = 'http://127.0.0.1:2020/api/v2/reload'
    DATABASE_URL = 'postgresql+psycopg://matekk:matekk@127.0.0.1:5433/cybercore'
    REDIS_URL = 'redis://127.0.0.1:6380/0'
    REDIS_EVENT_QUEUE_ENABLED = 'true'
    OIDC_ISSUER_URL = 'http://localhost:8081/realms/cybercore'
    OIDC_JWKS_URL = 'http://127.0.0.1:8081/realms/cybercore/protocol/openid-connect/certs'
    KEYCLOAK_DIRECTORY_ADMIN_BASE_URL = 'http://127.0.0.1:8081'
    EVIDENCE_S3_ENDPOINT_URL = 'http://127.0.0.1:8333'
    MATEKK_TELEMETRY_PROFILE = 'windows'
    TELEMETRY_PROFILE_ROOT = Join-Path $repositoryRoot 'collector'
}

$previousValues = @{}
foreach ($name in $overrides.Keys) {
    $previousValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, [string]$overrides[$name], 'Process')
}

Push-Location $repositoryRoot
try {
    Write-Host 'Starting the API on http://127.0.0.1:8001 with Windows-host Fluent Bit integration.' -ForegroundColor Cyan
    Write-Host 'Fluent Bit remains bound to 127.0.0.1; no collector API port is exposed.' -ForegroundColor Cyan
    & $python.Source -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001
    if ($LASTEXITCODE -ne 0) {
        throw "The API exited with code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
    foreach ($name in $overrides.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousValues[$name], 'Process')
    }
}
