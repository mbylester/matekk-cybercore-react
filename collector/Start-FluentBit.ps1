$ErrorActionPreference = "Stop"

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $repositoryRoot

$env:MATEKK_ROOT = $repositoryRoot
$env:HOSTNAME = $env:COMPUTERNAME
$env:SIEM_HOST = if ([string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { "127.0.0.1" } else { $env:SIEM_HOST }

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
Write-Host "FIM JSONL files found: $($fimFiles.Count)"
Write-Host "Backend host: $env:SIEM_HOST"

$fluentBit = "C:\Program Files\fluent-bit\bin\fluent-bit.exe"
if (-not (Test-Path -LiteralPath $fluentBit)) {
    throw "Fluent Bit was not found at $fluentBit. Update this path for your installation."
}

& $fluentBit -c (Join-Path $repositoryRoot "collector\fluent-bit.yaml") -vv
if ($LASTEXITCODE -ne 0) {
    throw "Fluent Bit exited with code $LASTEXITCODE. Review the startup messages above."
}
