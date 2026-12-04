# One-time preparation for Atomic Red Team validation on a host where Sysmon
# and Fluent Bit are ALREADY running.
#
# Run from an elevated PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\collector\Prepare-AtomicLab.ps1"
#
# Reloads the Sysmon configuration and enables the Windows audit settings
# required by backend/lab/test_case_catalog.json. Does NOT start, stop, or
# restart Fluent Bit, and does not change any firewall rules.
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $repositoryRoot

$sysmonExe = Join-Path $repositoryRoot 'Sysmon\Sysmon64.exe'
$sysmonConfig = Join-Path $repositoryRoot 'Sysmon\sysmonconfig-export.xml'
foreach ($requiredPath in @($sysmonExe, $sysmonConfig)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required file not found: $requiredPath"
    }
}

Write-Host '== Collector state (left running) ==' -ForegroundColor Cyan
Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue |
    Select-Object Name, Status | Format-Table -AutoSize
$fluentBit = Get-Process -Name 'fluent-bit' -ErrorAction SilentlyContinue
$fluentBit | Select-Object Id, ProcessName, StartTime | Format-Table -AutoSize
if (-not $fluentBit) {
    Write-Warning 'Fluent Bit is not running. Start it before running Atomic tests.'
}

Write-Host '== Reload Sysmon configuration (Event ID 10 for LSASS access) ==' -ForegroundColor Cyan
& $sysmonExe -c $sysmonConfig
if ($LASTEXITCODE -ne 0) {
    throw "Sysmon configuration reload failed with exit code $LASTEXITCODE."
}
Write-Host 'Sysmon configuration reloaded.'

Write-Host '== Enable required Windows audit subcategories ==' -ForegroundColor Cyan
$auditSubcategories = @(
    'Process Creation',            # 4688 -> rules 4301, 4302
    'Other Object Access Events',  # 4698 -> rule 4305
    'User Account Management',     # 4720 -> rule 4201
    'Security Group Management',   # 4732 -> rule 4202
    'Logon'                        # 4624/4625 -> rules 1001, 1002, 1201
)
foreach ($subcategory in $auditSubcategories) {
    auditpol /set /subcategory:$subcategory /success:enable /failure:enable | Out-Null
    auditpol /get /subcategory:$subcategory | Where-Object { $_ -match [regex]::Escape($subcategory) }
}

Write-Host '== Enable command-line and script-block capture ==' -ForegroundColor Cyan
$processAuditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $processAuditKey -Force | Out-Null
Set-ItemProperty -Path $processAuditKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

$scriptBlockKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $scriptBlockKey -Force | Out-Null
Set-ItemProperty -Path $scriptBlockKey -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord

Write-Host '== Verify ==' -ForegroundColor Cyan
$cmdLine = (Get-ItemProperty -Path $processAuditKey -Name 'ProcessCreationIncludeCmdLine_Enabled').ProcessCreationIncludeCmdLine_Enabled
$scriptLog = (Get-ItemProperty -Path $scriptBlockKey -Name 'EnableScriptBlockLogging').EnableScriptBlockLogging
Write-Host "4688 command line included: $cmdLine"
Write-Host "PowerShell script block logging: $scriptLog"

$configValue = $null
foreach ($serviceKey in @(
    'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64\Config',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon\Config'
)) {
    $configValue = (Get-ItemProperty -Path $serviceKey -Name 'Config' -ErrorAction SilentlyContinue).Config
    if ($configValue) { break }
}
if ($configValue) {
    $activeConfig = [Text.Encoding]::Unicode.GetString($configValue)
    if ($activeConfig -notmatch 'lsass') {
        $activeConfig = [Text.Encoding]::UTF8.GetString($configValue)
    }
    if ($activeConfig -match 'lsass\.exe') {
        Write-Host 'Active Sysmon config contains the LSASS ProcessAccess rule: YES' -ForegroundColor Green
    } else {
        Write-Warning 'Active Sysmon config does not contain the LSASS ProcessAccess rule.'
    }
} else {
    Write-Warning 'Could not read the active Sysmon config from the registry to verify.'
}

Write-Host ''
Write-Host 'Preparation complete. Preview a test before running it:' -ForegroundColor Green
Write-Host '  Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1 -Force'
Write-Host '  Invoke-AtomicTest T1053.005 -ShowDetailsBrief'
