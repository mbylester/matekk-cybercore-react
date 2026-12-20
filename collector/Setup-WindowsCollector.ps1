# Windows collector setup for MATEKK CyberCore.
# Run from an elevated PowerShell terminal:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\collector\Setup-WindowsCollector.ps1"
#
# The script installs/updates Sysmon, enables the audit settings used by the
# bundled detections, then starts Fluent Bit in the foreground. Keep that
# terminal open while collecting. Press Ctrl+C to stop the collector.
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')

$repositoryRoot = Get-MatekkRepositoryRoot
Set-Location -LiteralPath $repositoryRoot

$sysmonExe = Join-Path $repositoryRoot 'Sysmon\Sysmon64.exe'
$sysmonConfig = Join-Path $repositoryRoot 'Sysmon\sysmonconfig-export.xml'
if (-not (Test-Path -LiteralPath $sysmonExe -PathType Leaf)) { throw "Sysmon executable not found: $sysmonExe" }
if (-not (Test-Path -LiteralPath $sysmonConfig -PathType Leaf)) { throw "Sysmon configuration not found: $sysmonConfig" }

Write-Host '== Sysmon =='
$sysmonService = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($sysmonService) {
    Write-Host "Sysmon service $($sysmonService.Name) exists; applying the bundled configuration."
    Invoke-NativeCommand -FilePath $sysmonExe `
        -CommandArguments @('-c', $sysmonConfig) `
        -FailureMessage 'Sysmon configuration failed'
} else {
    Write-Host 'Installing Sysmon with the bundled configuration.'
    Invoke-NativeCommand -FilePath $sysmonExe `
        -CommandArguments @('-accepteula', '-i', $sysmonConfig) `
        -FailureMessage 'Sysmon installation failed'
}

$sysmonService = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $sysmonService) { throw 'Sysmon service was not found after setup.' }
if ($sysmonService.Status -ne 'Running') { Start-Service -Name $sysmonService.Name }
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue |
    Select-Object LogName, IsEnabled, RecordCount | Format-Table -AutoSize

Write-Host '== Windows audit settings =='
# These subcategories back the Atomic Red Team cases in
# backend/lab/test_case_catalog.json as well as the Nmap process-creation
# detection. See also collector/Prepare-AtomicLab.ps1 for an already-running host.
$auditSubcategories = @(
    'Process Creation',            # 4688 -> rules 4301, 4302
    'Other Object Access Events',  # 4698 -> rule 4305
    'User Account Management',     # 4720 -> rule 4201
    'Security Group Management',   # 4732 -> rule 4202
    'Logon',                       # 4624/4625 -> rules 1001, 1002, 1201
    'File Share',                  # 5140 -> SMB share access
    'Detailed File Share'         # 5145 -> SMB share and named-pipe access
)
foreach ($subcategory in $auditSubcategories) {
    Invoke-NativeCommand -FilePath 'auditpol' `
        -CommandArguments @('/set', "/subcategory:$subcategory", '/success:enable', '/failure:enable') `
        -FailureMessage "Could not enable audit policy for $subcategory" | Out-Null
    Invoke-NativeCommand -FilePath 'auditpol' `
        -CommandArguments @('/get', "/subcategory:$subcategory") `
        -FailureMessage "Could not read audit policy for $subcategory" |
        Where-Object { $_ -match [regex]::Escape($subcategory) }
}

# Rules 4301/4302 match on CommandLine, which Windows omits from 4688 by default.
$processAuditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $processAuditKey -Force | Out-Null
Set-ItemProperty -Path $processAuditKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

# Rule 4102 matches script text from PowerShell Operational 4104 events.
$scriptBlockKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $scriptBlockKey -Force | Out-Null
Set-ItemProperty -Path $scriptBlockKey -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord

# Target-host firewall logs supply inbound scan correlation rules 5209/5210.
# This only enables logging; it does not change allow/block rules or open ports.
try {
    $profiles = Get-NetConnectionProfile -ErrorAction Stop |
        Select-Object -ExpandProperty NetworkCategory -Unique
    if ($profiles) {
        Set-NetFirewallProfile -Profile $profiles -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384
        Get-NetFirewallProfile -Profile $profiles |
            Select-Object Name, LogAllowed, LogBlocked, LogFileName | Format-Table -AutoSize
    }
} catch {
    Write-Warning "Could not update firewall logging: $($_.Exception.Message)"
}

Write-Host '== Fluent Bit =='
$rootEnv = Join-Path $repositoryRoot '.env'
$apiPort = '8001'
if (Test-Path -LiteralPath $rootEnv -PathType Leaf) {
    $portLine = Get-Content -LiteralPath $rootEnv | Where-Object { $_ -match '^\s*API_PORT\s*=' } | Select-Object -Last 1
    if ($portLine -match '^\s*API_PORT\s*=\s*(\d+)\s*$') { $apiPort = $Matches[1] }
}
Import-CollectorEnvironment -RepositoryRoot $repositoryRoot
if ([string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { $env:SIEM_HOST = '127.0.0.1' }
if ([string]::IsNullOrWhiteSpace($env:SIEM_PORT)) { $env:SIEM_PORT = $apiPort }
Write-Host "Backend: http://$($env:SIEM_HOST):$($env:SIEM_PORT)"
Write-Host 'For a managed agent service, use Install-Agent-Windows.ps1 with this VM enrollment response.'

$launcher = Join-Path $repositoryRoot 'collector\Start-FluentBit.ps1'
& $launcher
if ($LASTEXITCODE -ne 0) { throw "Fluent Bit exited with code $LASTEXITCODE." }
