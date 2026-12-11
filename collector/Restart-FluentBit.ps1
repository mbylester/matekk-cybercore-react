# Restart the Fluent Bit process that uses the managed executable and config.
# Run from an elevated PowerShell: & ".\collector\Restart-FluentBit.ps1"
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')

$repoRoot = Get-MatekkRepositoryRoot
Set-MatekkCollectorEnvironment -RepositoryRoot $repoRoot
$config = Resolve-FluentBitConfigPath -RepositoryRoot $repoRoot
$fluentBit = Resolve-FluentBitPath
$expectedExecutable = [IO.Path]::GetFullPath($fluentBit)
$expectedConfig = [IO.Path]::GetFullPath($config)

$managedProcesses = @(
    Get-CimInstance Win32_Process -Filter "Name = 'fluent-bit.exe'" |
        Where-Object {
            $_.ExecutablePath -and
            $_.CommandLine -and
            [string]::Equals(
                [IO.Path]::GetFullPath($_.ExecutablePath),
                $expectedExecutable,
                [StringComparison]::OrdinalIgnoreCase
            ) -and
            $_.CommandLine -match '(?:^|\s)-c(?:\s|$)' -and
            $_.CommandLine.IndexOf(
                $expectedConfig,
                [StringComparison]::OrdinalIgnoreCase
            ) -ge 0
        }
)

if ($managedProcesses.Count -ne 1) {
    throw "Expected exactly one managed Fluent Bit process using '$expectedConfig'; found $($managedProcesses.Count). No process was stopped."
}

$managedProcessId = [int]$managedProcesses[0].ProcessId
Write-Host "Stopping managed Fluent Bit PID $managedProcessId." -ForegroundColor Cyan
Stop-Process -Id $managedProcessId -Force
Wait-Process -Id $managedProcessId -Timeout 20 -ErrorAction SilentlyContinue
if (Get-Process -Id $managedProcessId -ErrorAction SilentlyContinue) {
    throw "Managed Fluent Bit PID $managedProcessId did not stop within 20 seconds."
}

Write-Host 'Starting managed Fluent Bit.' -ForegroundColor Cyan
$process = Start-Process -FilePath $fluentBit `
    -ArgumentList @('-c', ('"{0}"' -f $expectedConfig)) `
    -WorkingDirectory $repoRoot `
    -WindowStyle Hidden `
    -PassThru

Start-Sleep -Seconds 4
if ($process.HasExited) {
    throw "Fluent Bit exited during startup with code $($process.ExitCode). Check the config and event logs."
}
if (-not (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)) {
    throw "Managed Fluent Bit PID $($process.Id) did not stay running."
}

Write-Host "Managed Fluent Bit started (PID $($process.Id))." -ForegroundColor Green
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
