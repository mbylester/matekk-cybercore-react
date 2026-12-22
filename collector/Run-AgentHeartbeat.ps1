param([Parameter(Mandatory = $true)][string]$EnvironmentPath)
$ErrorActionPreference = 'SilentlyContinue'
$envPath = $EnvironmentPath
if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) { exit 2 }
foreach ($line in Get-Content -LiteralPath $envPath) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}
if ([string]::IsNullOrWhiteSpace($env:AGENT_KEY) -or [string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { exit 2 }
$protocol = if ($env:SIEM_SCHEME) { $env:SIEM_SCHEME } elseif ($env:SIEM_PORT -eq '443') { 'https' } else { 'http' }
$url = "${protocol}://$($env:SIEM_HOST):$($env:SIEM_PORT)/api/agents/heartbeat"
$version = 'unknown'
try { $version = (Get-Item $env:FLUENT_BIT_PATH).VersionInfo.FileVersion } catch { }
$collectorHost = if (-not [string]::IsNullOrWhiteSpace($env:COLLECTOR_HOST)) { $env:COLLECTOR_HOST } elseif (-not [string]::IsNullOrWhiteSpace($env:SIEM_PORT)) { "$($env:SIEM_HOST):$($env:SIEM_PORT)" } else { $env:SIEM_HOST }
while ($true) {
    try {
        $body = @{ os = "Windows $([Environment]::OSVersion.Version)"; version = $version; collector_host = $collectorHost } | ConvertTo-Json -Compress
        Invoke-RestMethod -Method Post -Uri $url -Headers @{ 'X-Agent-Key' = $env:AGENT_KEY } `
            -ContentType 'application/json' -Body $body -TimeoutSec 10 | Out-Null
    } catch { }
    Start-Sleep -Seconds 30
}
