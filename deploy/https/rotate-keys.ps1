<#
.SYNOPSIS
    Rotates SIEM_KEY and EVENT_READ_KEY in backend/.env and enables TRUST_PROXY_HEADERS=true.
#>
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$envPath = Join-Path $repoRoot "backend\.env"

function New-HexKey {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return ([BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

$newSiemKey = New-HexKey
$newReadKey = New-HexKey

$lines = if (Test-Path $envPath) { Get-Content $envPath } else { @() }
$updated = @()
$seen = @{ SIEM_KEY = $false; EVENT_READ_KEY = $false; TRUST_PROXY_HEADERS = $false }

foreach ($line in $lines) {
    if ($line -match "^SIEM_KEY=") {
        $updated += "SIEM_KEY=$newSiemKey"
        $seen.SIEM_KEY = $true
    } elseif ($line -match "^EVENT_READ_KEY=") {
        $updated += "EVENT_READ_KEY=$newReadKey"
        $seen.EVENT_READ_KEY = $true
    } elseif ($line -match "^TRUST_PROXY_HEADERS=") {
        $updated += "TRUST_PROXY_HEADERS=true"
        $seen.TRUST_PROXY_HEADERS = $true
    } else {
        $updated += $line
    }
}
if (-not $seen.SIEM_KEY) { $updated += "SIEM_KEY=$newSiemKey" }
if (-not $seen.EVENT_READ_KEY) { $updated += "EVENT_READ_KEY=$newReadKey" }
if (-not $seen.TRUST_PROXY_HEADERS) { $updated += "TRUST_PROXY_HEADERS=true" }

Set-Content -Path $envPath -Value $updated -Encoding ascii
Write-Host "Updated $envPath with rotated SIEM_KEY, EVENT_READ_KEY, and TRUST_PROXY_HEADERS=true." -ForegroundColor Green
Write-Host "`nUpdate /etc/cybercore/collectors.env on Ubuntu with:" -ForegroundColor Cyan
Write-Host "CYBERCORE_INGEST_URL=https://YOUR_CYBERCORE_DOMAIN/api/events/fluent-bit"
Write-Host "SIEM_KEY=$newSiemKey"
