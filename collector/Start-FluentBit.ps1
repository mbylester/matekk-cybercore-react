$ErrorActionPreference = "Stop"

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $repositoryRoot

$env:MATEKK_ROOT = $repositoryRoot
$env:HOSTNAME = $env:COMPUTERNAME
$defaultRoute = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
    Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address } |
    Select-Object -First 1
$env:HOST_IP = if ($defaultRoute) {
    [string]$defaultRoute.IPv4Address[0].IPAddress
} else {
    $address = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike '127.*' -and
            $_.IPAddress -notlike '169.254.*' -and
            -not $_.SkipAsSource
        } |
        Select-Object -First 1
    if ($address) { [string]$address.IPAddress } else { "" }
}
$env:SIEM_HOST = if ([string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { "127.0.0.1" } else { $env:SIEM_HOST }
$env:SIEM_PORT = if ([string]::IsNullOrWhiteSpace($env:SIEM_PORT)) { "8000" } else { $env:SIEM_PORT }
if ($env:SIEM_PORT -notmatch '^[0-9]{1,5}$' -or [int]$env:SIEM_PORT -lt 1 -or [int]$env:SIEM_PORT -gt 65535) {
    throw "SIEM_PORT must be a valid TCP port between 1 and 65535."
}

if ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
    $backendEnv = Join-Path $repositoryRoot "backend\.env"
    if (Test-Path -LiteralPath $backendEnv) {
        $keyLine = Get-Content -LiteralPath $backendEnv | Where-Object {
            $_ -match '^\s*SIEM_KEY\s*='
        } | Select-Object -Last 1
        if ($keyLine -match '^\s*SIEM_KEY\s*=\s*(.*?)\s*$') {
            $env:SIEM_KEY = $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
}

while ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
    $secureKey = Read-Host "Enter the same SIEM_KEY as the backend" -AsSecureString
    $env:SIEM_KEY = [System.Net.NetworkCredential]::new("", $secureKey).Password
    if ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
        Write-Warning "The SIEM key cannot be blank. Please try again."
    }
}

$fimFiles = @(Get-ChildItem -LiteralPath (Join-Path $repositoryRoot "collector\data") `
    -Filter "fim-*.jsonl" -File -ErrorAction SilentlyContinue)
Write-Host "Repository root: $repositoryRoot"
Write-Host "Host IPv4 address: $(if ($env:HOST_IP) { $env:HOST_IP } else { 'not detected' })"
Write-Host "FIM JSONL files found: $($fimFiles.Count)"
Write-Host "Backend host: $env:SIEM_HOST"
Write-Host "Backend port: $env:SIEM_PORT"
$configPath = if ([string]::IsNullOrWhiteSpace($env:FLUENT_BIT_CONFIG)) {
    Join-Path $repositoryRoot "collector\fluent-bit.yaml"
} else {
    $env:FLUENT_BIT_CONFIG
}
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Fluent Bit config was not found at $configPath."
}
Write-Host "Fluent Bit config: $configPath"

$fluentBit = if ([string]::IsNullOrWhiteSpace($env:FLUENT_BIT_PATH)) {
    "C:\Program Files\fluent-bit\bin\fluent-bit.exe"
} else {
    $env:FLUENT_BIT_PATH
}
if (-not (Test-Path -LiteralPath $fluentBit)) {
    $portableInstall = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "Matekk\fluent-bit-*\*\bin\fluent-bit.exe") `
        -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($portableInstall) {
        $fluentBit = $portableInstall.FullName
    }
}
if (-not (Test-Path -LiteralPath $fluentBit)) {
    throw "Fluent Bit was not found at $fluentBit. Install Fluent Bit or set FLUENT_BIT_PATH to fluent-bit.exe."
}

& $fluentBit -c $configPath
if ($LASTEXITCODE -ne 0) {
    throw "Fluent Bit exited with code $LASTEXITCODE. Review the startup messages above."
}
