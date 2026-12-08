# Restart the Windows Fluent Bit collector with the current config and env.
# Run from an elevated PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File ".\collector\Restart-FluentBit.ps1"
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')

$repoRoot = Get-MatekkRepositoryRoot
Set-MatekkCollectorEnvironment -RepositoryRoot $repoRoot
$config = Resolve-FluentBitConfigPath -RepositoryRoot $repoRoot
$fluentBit = Resolve-FluentBitPath

Write-Host '== Stopping Fluent Bit ==' -ForegroundColor Cyan
$existing = Get-Process -Name 'fluent-bit' -ErrorAction SilentlyContinue
if ($existing) {
    foreach ($instance in $existing) {
        Stop-Process -Id $instance.Id -Force
        Wait-Process -Id $instance.Id -Timeout 20 -ErrorAction SilentlyContinue
    }
}

Write-Host '== Starting Fluent Bit ==' -ForegroundColor Cyan
$process = Start-Process -FilePath $fluentBit `
    -ArgumentList @('-c', "`"$config`"") `
    -WorkingDirectory $repoRoot `
    -WindowStyle Hidden `
    -PassThru

Start-Sleep -Seconds 4
if ($process.HasExited) {
    throw "Fluent Bit exited during startup with code $($process.ExitCode). Check the config and event logs."
}
$running = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
if (-not $running) {
    throw 'Fluent Bit did not stay running. Check the config and event logs.'
}

Write-Host "Fluent Bit started (PID $($running.Id))." -ForegroundColor Green
try {
    $metrics = Invoke-RestMethod -Uri 'http://127.0.0.1:2020/api/v1/metrics' -TimeoutSec 5
    $security = $metrics.input.'winlog.1'.records
    $grepDrops = 0
    foreach ($name in $metrics.filter.PSObject.Properties.Name) {
        if ($name -like 'grep.*') {
            $grepDrops += [int]$metrics.filter.$name.drop_records
        }
    }
    Write-Host "Security input records: $security; total grep drops: $grepDrops"
} catch {
    Write-Warning "Metrics endpoint not reachable yet: $($_.Exception.Message)"
}
