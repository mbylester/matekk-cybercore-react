# Control the enrolled Fluent Bit agent service.
param(
    [ValidateSet('Start', 'Stop', 'Restart', 'Status')][string]$Action = 'Start'
)
$ErrorActionPreference = 'Stop'
$serviceName = 'MatekkFluentBit'
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $service) { throw "Agent service '$serviceName' is not installed. Run Install-Agent-Windows.ps1 first." }
switch ($Action) {
    'Start' { if ($service.Status -ne 'Running') { Start-Service -Name $serviceName } }
    'Stop' { if ($service.Status -ne 'Stopped') { Stop-Service -Name $serviceName } }
    'Restart' { Restart-Service -Name $serviceName }
    'Status' { }
}
Get-Service -Name $serviceName | Select-Object Name, Status, StartType
