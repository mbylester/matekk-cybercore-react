# Install Invoke-AtomicRedTeam WITHOUT the AMSI-blocked IEX installer.
#
# Run from an elevated PowerShell on the isolated lab host:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\collector\Install-AtomicRedTeam.ps1"
#
# Downloads only the official Red Canary archives and the powershell-yaml
# module. It does NOT execute any atomic test and does NOT change Defender
# settings. Add the C:\AtomicRedTeam exclusion first (see the repo docs).
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$installRoot = 'C:\AtomicRedTeam'
$work = Join-Path $env:LOCALAPPDATA 'Temp\opencode\art-install'
$modulesRoot = Join-Path $env:USERPROFILE 'Documents\WindowsPowerShell\Modules'

New-Item -ItemType Directory -Path $work -Force | Out-Null
New-Item -ItemType Directory -Path $installRoot -Force | Out-Null

function Get-Archive {
    param([string]$Url, [string]$Path)
    Write-Host "Downloading $Url"
    & curl.exe -sS -L --fail --max-time 600 -o $Path $Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Download missing: $Path" }
}

$frameworkZip = Join-Path $work 'invoke-atomicredteam.zip'
$atomicsZip = Join-Path $work 'atomic-red-team.zip'
$yamlPkg = Join-Path $work 'powershell-yaml.nupkg'
$yamlZip = Join-Path $work 'powershell-yaml.zip'

Write-Host '== Download official archives ==' -ForegroundColor Cyan
Get-Archive 'https://github.com/redcanaryco/invoke-atomicredteam/archive/refs/heads/master.zip' $frameworkZip
Get-Archive 'https://github.com/redcanaryco/atomic-red-team/archive/refs/heads/master.zip' $atomicsZip
Get-Archive 'https://www.powershellgallery.com/api/v2/package/powershell-yaml/0.4.9' $yamlPkg
Copy-Item -LiteralPath $yamlPkg -Destination $yamlZip -Force  # Expand-Archive in PS 5.1 requires .zip

$extract = Join-Path $work 'extract'
if (Test-Path -LiteralPath $extract) { Remove-Item -LiteralPath $extract -Recurse -Force }
Write-Host '== Extract ==' -ForegroundColor Cyan
Expand-Archive -LiteralPath $frameworkZip -DestinationPath $extract -Force
Expand-Archive -LiteralPath $atomicsZip -DestinationPath $extract -Force

$frameworkDst = Join-Path $installRoot 'invoke-atomicredteam'
$atomicsDst = Join-Path $installRoot 'atomics'
if (Test-Path -LiteralPath $frameworkDst) { Remove-Item -LiteralPath $frameworkDst -Recurse -Force }
if (Test-Path -LiteralPath $atomicsDst) { Remove-Item -LiteralPath $atomicsDst -Recurse -Force }
Move-Item -LiteralPath (Join-Path $extract 'invoke-atomicredteam-master') -Destination $frameworkDst
Move-Item -LiteralPath (Join-Path $extract 'atomic-red-team-master\atomics') -Destination $atomicsDst

$yamlDst = Join-Path $modulesRoot 'powershell-yaml\0.4.9'
if (Test-Path -LiteralPath $yamlDst) { Remove-Item -LiteralPath $yamlDst -Recurse -Force }
New-Item -ItemType Directory -Path $yamlDst -Force | Out-Null
Expand-Archive -LiteralPath $yamlZip -DestinationPath $yamlDst -Force

Write-Host '== Verify ==' -ForegroundColor Cyan
Get-ChildItem -LiteralPath $installRoot | Select-Object Name | Format-Table -AutoSize
Import-Module (Join-Path $frameworkDst 'Invoke-AtomicRedTeam.psd1') -Force
Import-Module powershell-yaml -Force
Write-Host "Invoke-AtomicTest version: $((Get-Command Invoke-AtomicTest).Version)"
Write-Host "Technique folders: $((Get-ChildItem -LiteralPath $atomicsDst -Directory | Measure-Object).Count)"
Write-Host 'Preview of T1053.005 tests:'
Invoke-AtomicTest T1053.005 -ShowDetailsBrief | Select-Object -First 5 | Format-Table -AutoSize

Write-Host ''
Write-Host 'Install complete. No atomic tests were executed.' -ForegroundColor Green
