# Configures an existing Suricata Windows install to emit EVE JSON for CyberCore.
# Run as Administrator (writes Program Files config by default).
#
# What it does:
# - Backs up suricata.yaml
# - Sets eve-log output to <repo>\collector\data\suricata-eve.json
# - Enables alert, dns, http, tls, flow, stats EVE types
# - Optionally sets capture interface in af-packet/pcap sections
#
# After running: restart Suricata service or run Suricata manually.

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Suricata',
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$Interface = '',
    [string]$EvePath = ''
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

Assert-Administrator

$configPath = Join-Path $InstallDir 'suricata.yaml'
if (-not (Test-Path -LiteralPath $configPath)) {
    throw "Suricata config not found: $configPath"
}

if (-not $EvePath) {
    $EvePath = Join-Path $RepoRoot 'collector\data\suricata-eve.json'
}
$EvePath = [System.IO.Path]::GetFullPath($EvePath)
$eveDir = Split-Path -Parent $EvePath
New-Item -ItemType Directory -Force -Path $eveDir | Out-Null

$backup = "$configPath.bak.$((Get-Date).ToString('yyyyMMddHHmmss'))"
Copy-Item -LiteralPath $configPath -Destination $backup -Force
Write-Host "Backed up config to $backup"

$content = Get-Content -LiteralPath $configPath -Raw

# Replace the first eve-log filename. Suricata config formats vary; this is a best-effort patch.
$eveFilenamePattern = '(?m)^(\s*-\s*eve-log:\s*\r?\n(?:.*\r?\n)*?\s*filename:\s*).*$'
if ($content -match $eveFilenamePattern) {
    $content = [regex]::Replace($content, $eveFilenamePattern, "`${1}$EvePath", 1)
    Write-Host "Set eve-log filename to $EvePath"
} else {
    Write-Warning 'Could not locate eve-log filename in suricata.yaml. Add it manually.'
}

# Ensure eve-log is enabled
$content = [regex]::Replace($content, '(?m)^(\s*-\s*eve-log:\s*\r?\n(?:.*\r?\n)*?\s*enabled:\s*)no\b', "`${1}yes", 1)

# Best-effort: enable common EVE types if present but disabled.
foreach ($type in @('alert', 'dns', 'http', 'tls', 'flow', 'stats')) {
    $pattern = "(?m)^(\s*-\s*${type}:\s*)(no|false)\b"
    if ($content -match $pattern) {
        $content = [regex]::Replace($content, $pattern, "`${1}yes")
    }
}

if ($Interface) {
    # Patch first af-packet interface and pcap interface if present.
    $content = [regex]::Replace($content, '(?m)^(\s*-\s*interface:\s*)(?:default|eth0|\S+)\s*$', "`${1}$Interface", 1)
    Write-Host "Set first interface entry to $Interface (verify af-packet/pcap sections manually)."
}

Set-Content -LiteralPath $configPath -Value $content -Encoding UTF8
Write-Host "Updated $configPath"
Write-Host ''
Write-Host 'Manual checks recommended:'
Write-Host "1. Confirm eve-log enabled and filename is $EvePath"
Write-Host '2. Confirm alert/dns/flow/http/tls types are enabled under eve-log.'
Write-Host '3. Set the correct capture interface (af-packet or pcap section).'
Write-Host '4. Update rules: suricata-update (if installed) or configure rule files.'
Write-Host '5. Restart Suricata service: Restart-Service Suricata -ErrorAction SilentlyContinue'
Write-Host '6. Restart Fluent Bit: .\collector\Restart-FluentBit.ps1'
