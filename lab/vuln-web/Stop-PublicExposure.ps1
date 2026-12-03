# Stop the web lab and restore the VM-only firewall scope.
# Run from an elevated PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\lab\vuln-web\Stop-PublicExposure.ps1"
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $repoRoot

Write-Host '== Stopping web lab container =='
try {
    docker compose -f lab/vuln-web/docker-compose.yml down
} catch {
    Write-Warning "docker compose down failed: $($_.Exception.Message)"
    docker stop matekk-vuln-web 2>$null | Out-Null
    docker rm matekk-vuln-web 2>$null | Out-Null
}

Write-Host '== Stopping public tunnel =='
$tunnels = Get-CimInstance Win32_Process -Filter "Name = 'cloudflared.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match '127\.0\.0\.1:8088' }
foreach ($tunnel in $tunnels) {
    Write-Host "Stopping cloudflared PID $($tunnel.ProcessId)"
    Stop-Process -Id $tunnel.ProcessId -Force -ErrorAction SilentlyContinue
}

$ruleName = 'Lab Web 8088 (Kali VM)'
$rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop
if (-not $rule) {
    throw "Firewall rule '$ruleName' was not found."
}

Set-NetFirewallRule -DisplayName $ruleName `
    -Enabled True `
    -Profile Any `
    -Action Allow `
    -Description 'Restricts the web lab to the VMware lab networks.'

$rule | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -RemoteAddress @(
    '192.168.4.0/24',
    '192.168.62.0/24'
)

$applied = Get-NetFirewallRule -DisplayName $ruleName
$addresses = ($applied | Get-NetFirewallAddressFilter).RemoteAddress
Write-Host "Firewall rule '$ruleName' restored to: $($addresses -join ', ')"
Write-Host 'Web lab stopped and firewall restored to VM-only scope.'
