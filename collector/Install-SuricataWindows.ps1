# Installs Suricata on Windows for CyberCore lab/network scan detection.
# Run as Administrator.
#
# Prerequisites:
# - Npcap installed (free edition is fine). Download from https://npcap.com/
#   During install, "WinPcap API-compatible mode" is recommended for Suricata.
# - Internet access to download Suricata MSI (or provide -MsiPath).
#
# After install, run Configure-SuricataWindows.ps1 to point EVE output at
# collector/data/suricata-eve.json and enable alert/dns/flow outputs.

[CmdletBinding()]
param(
    [string]$Version = '8.0.8',
    [string]$MsiUrl = '',
    [string]$MsiPath = '',
    [string]$InstallDir = 'C:\Program Files\Suricata',
    [switch]$SkipDownload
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

function Test-NpcapInstalled {
    $service = Get-Service -Name npcap -ErrorAction SilentlyContinue
    $dll = Join-Path $env:SystemRoot 'System32\Npcap\Packet.dll'
    $dllLegacy = Join-Path $env:SystemRoot 'System32\wpcap.dll'
    return ($null -ne $service) -or (Test-Path -LiteralPath $dll) -or (Test-Path -LiteralPath $dllLegacy)
}

Assert-Administrator

if (-not (Test-NpcapInstalled)) {
    Write-Warning 'Npcap does not appear to be installed. Suricata needs Npcap for live capture.'
    Write-Warning 'Install Npcap from https://npcap.com/ (select WinPcap API-compatible mode), then rerun.'
    throw 'Npcap is required.'
}

if (-not $MsiPath) {
    if (-not $MsiUrl) {
        $MsiUrl = "https://openinfosecfoundation.org/download/windows/Suricata-$Version-1-64bit.msi"
    }
    $downloadDir = Join-Path $env:TEMP 'suricata-install'
    New-Item -ItemType Directory -Force -Path $downloadDir | Out-Null
    $MsiPath = Join-Path $downloadDir ("Suricata-$Version.msi")
    if (-not $SkipDownload -or -not (Test-Path -LiteralPath $MsiPath)) {
        Write-Host "Downloading Suricata MSI from $MsiUrl"
        Invoke-WebRequest -Uri $MsiUrl -OutFile $MsiPath
    }
}

if (-not (Test-Path -LiteralPath $MsiPath)) {
    throw "MSI not found: $MsiPath"
}

Write-Host "Installing Suricata from $MsiPath"
$args = @('/i', $MsiPath, '/qn', '/norestart', "INSTALLDIR=$InstallDir")
$proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $args -Wait -PassThru
if ($proc.ExitCode -notin @(0, 3010)) {
    throw "msiexec failed with exit code $($proc.ExitCode)"
}

Write-Host "Suricata installed (exit $($proc.ExitCode))."
Write-Host 'Next: run collector\Configure-SuricataWindows.ps1 as Administrator to configure EVE output for CyberCore.'
