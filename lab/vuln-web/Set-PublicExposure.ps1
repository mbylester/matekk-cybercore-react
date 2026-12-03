# Widen the web-lab firewall rule for public exposure.
# PUBLIC EXPOSURE - explicit risk acceptance recorded in chat.
# Run from an elevated PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\lab\vuln-web\Set-PublicExposure.ps1"
# Stop immediately with Stop-PublicExposure.ps1.
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'

$ruleName = 'Lab Web 8088 (Kali VM)'
$rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop
if (-not $rule) {
    throw "Firewall rule '$ruleName' was not found."
}

Set-NetFirewallRule -DisplayName $ruleName `
    -Enabled True `
    -Profile Any `
    -Action Allow `
    -Description 'PUBLIC EXPOSURE accepted by user. Stop with lab/vuln-web/Stop-PublicExposure.ps1.'

$rule | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -RemoteAddress Any

$applied = Get-NetFirewallRule -DisplayName $ruleName
$addresses = ($applied | Get-NetFirewallAddressFilter).RemoteAddress
Write-Host "Firewall rule '$ruleName' allows remote addresses: $($addresses -join ', ')"
Write-Host 'WARNING: the deliberately vulnerable web lab is now exposed to any network that can reach this host.'
