$ErrorActionPreference = "Stop"

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$collectorScript = Join-Path $repositoryRoot "collector\Collect-NetworkNeighbors.ps1"
if (-not (Test-Path -LiteralPath $collectorScript -PathType Leaf)) {
    throw "Network inventory collector was not found at $collectorScript."
}

$powerShell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$collectorScript`""
$action = New-ScheduledTaskAction -Execute $powerShell -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask `
    -TaskName "MatekkNetworkInventory" `
    -Description "Periodically records the local Windows neighbor cache for CyberCore asset inventory." `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Force | Out-Null

Start-ScheduledTask -TaskName "MatekkNetworkInventory"
Get-ScheduledTask -TaskName "MatekkNetworkInventory" | Select-Object TaskName, State
