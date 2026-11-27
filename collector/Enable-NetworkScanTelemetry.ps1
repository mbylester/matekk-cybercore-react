# Enables host telemetry useful for detecting inbound network scans when
# Windows Defender Firewall is off or firewall logs are unavailable.
#
# Run as Administrator. This script does NOT turn the firewall on/off and does
# NOT start Fluent Bit. It only enables audit/log sources the collector can use.
#
# Notes:
# - 5156 (Filtering Platform Connection) can be extremely high volume. Enable it
#   only on isolated lab/diagnostic hosts or with downstream filtering.
# - 5157 (Filtering Platform Connection blocked) is lower volume and useful for
#   scans against blocked ports/services.
# - pfirewall.log requires Windows Defender Firewall logging to be enabled per
#   profile. Logging can be enabled even when a profile is off, but validate the
#   resulting pfirewall.log behavior on your host.

[CmdletBinding()]
param(
    [switch]$EnableWfpConnectionSuccess,
    [switch]$EnableWfpConnectionFailure = $true,
    [switch]$EnableFirewallLogging = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell session.'
    }
}

function Invoke-AuditPol {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $output = & auditpol.exe @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol failed: $($output | Out-String)"
    }
    $output | ForEach-Object { Write-Host $_ }
}

Assert-Administrator

Write-Host '== Windows Filtering Platform auditing =='
if ($EnableWfpConnectionSuccess -or $EnableWfpConnectionFailure) {
    $success = if ($EnableWfpConnectionSuccess) { 'enable' } else { 'disable' }
    $failure = if ($EnableWfpConnectionFailure) { 'enable' } else { 'disable' }
    Write-Host "Setting Filtering Platform Connection success=$success failure=$failure"
    Invoke-AuditPol -Arguments @('/set', '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}', "/success:$success", "/failure:$failure")
} else {
    Write-Host 'Skipping Filtering Platform Connection (5156/5157).'
}

# Packet Drop can add context for blocked inbound probes.
Write-Host 'Setting Filtering Platform Packet Drop failure=enable'
Invoke-AuditPol -Arguments @('/set', '/subcategory:{0CCE9225-69AE-11D9-BED3-505054503030}', '/success:disable', '/failure:enable')

if ($EnableFirewallLogging) {
    Write-Host '== Windows Defender Firewall logging =='
    $logPath = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
    foreach ($profile in @('Domain', 'Private', 'Public')) {
        Write-Host "Enabling dropped/allowed packet logging for $profile profile ($logPath)"
        $profileName = "${profile}profile".ToLowerInvariant()
        $commands = @(
            @('advfirewall', 'set', $profileName, 'logging', 'filename', $logPath),
            @('advfirewall', 'set', $profileName, 'logging', 'droppedconnections', 'enable'),
            @('advfirewall', 'set', $profileName, 'logging', 'allowedconnections', 'enable'),
            @('advfirewall', 'set', $profileName, 'logging', 'maxfilesize', '16384')
        )
        foreach ($args in $commands) {
            $output = & netsh @args 2>&1
            $output | ForEach-Object { Write-Host $_ }
            if ($LASTEXITCODE -ne 0) {
                throw "netsh failed configuring $profile profile logging: $($output | Out-String)"
            }
        }
    }
}

Write-Host ''
Write-Host 'Done. Next steps:'
Write-Host '1. Ensure Fluent Bit security allowlist includes 5156/5157 if you enabled WFP connection auditing.'
Write-Host '2. Restart Fluent Bit: powershell -NoProfile -ExecutionPolicy Bypass -File .\collector\Restart-FluentBit.ps1'
Write-Host '3. Validate noisy volume before leaving 5156 enabled on non-lab hosts.'