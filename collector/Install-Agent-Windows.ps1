# Install the enrolled Windows collector as an auto-starting Fluent Bit service.
# Run elevated: .\collector\Install-Agent-Windows.ps1 -EnrollmentResponsePath .\enrollment.json -SiemHost 10.0.0.10
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)][string]$EnrollmentResponsePath,
    [Parameter(Mandatory = $true)][string]$SiemHost,
    [ValidateRange(1, 65535)][int]$SiemPort = 8001,
    [string]$SiemCaCert = '',
    [string]$SiemClientCert = '',
    [string]$SiemClientKey = ''
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')
$enrollmentPath = (Resolve-Path -LiteralPath $EnrollmentResponsePath).Path
$enrollment = Get-Content -LiteralPath $enrollmentPath -Raw | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace([string]$enrollment.agent_id) -or
    [string]::IsNullOrWhiteSpace([string]$enrollment.enrollment_key) -or
    [string]::IsNullOrWhiteSpace([string]$enrollment.hostname)) {
    throw 'Enrollment response must contain agent_id, hostname, and enrollment_key.'
}
$agentId = [string]$enrollment.agent_id
if ($agentId -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw 'Enrollment response contains an invalid agent_id.' }
if ([bool]$SiemClientCert -ne [bool]$SiemClientKey) { throw 'Provide both SiemClientCert and SiemClientKey for mTLS.' }
foreach ($certificatePath in @($SiemCaCert, $SiemClientCert, $SiemClientKey) | Where-Object { $_ }) {
    if (-not (Test-Path -LiteralPath $certificatePath -PathType Leaf)) { throw "Certificate file was not found: $certificatePath" }
}
$agentRoot = Join-Path (Join-Path $env:ProgramData 'Matekk\Agent') $agentId
$storageRoot = Join-Path $agentRoot 'state'
New-Item -ItemType Directory -Path $storageRoot -Force | Out-Null
$fluentBit = Resolve-FluentBitPath
$repositoryRoot = Get-MatekkRepositoryRoot
$scheme = if ($SiemPort -eq 443) { 'https' } else { 'http' }
$tls = if ($SiemPort -eq 443) { 'on' } else { 'off' }
$defaultServerCert = Join-Path $repositoryRoot 'deploy\pki\siem-server.crt'
if ($tls -eq 'on' -and [string]::IsNullOrWhiteSpace($SiemCaCert)) {
    if (-not (Test-Path -LiteralPath $defaultServerCert -PathType Leaf)) {
        throw "HTTPS requires SIEM CA/server certificate, but $defaultServerCert was not found."
    }
    $SiemCaCert = $defaultServerCert
}
$installedPkiRoot = Join-Path $agentRoot 'pki'
New-Item -ItemType Directory -Path $installedPkiRoot -Force | Out-Null
if ($SiemCaCert) {
    $installedServerCa = Join-Path $installedPkiRoot 'siem-server.crt'
    Copy-Item -LiteralPath $SiemCaCert -Destination $installedServerCa -Force
    $SiemCaCert = $installedServerCa
}
$configPath = Join-Path $repositoryRoot 'collector\fluent-bit.yaml'
$envPath = Join-Path $agentRoot 'agent.env'
$envLines = @(
    "SIEM_HOST=$SiemHost"
    "SIEM_PORT=$SiemPort"
    "SIEM_SCHEME=$scheme"
    "SIEM_TLS=$tls"
    'SIEM_TLS_VERIFY=on'
    "SIEM_CA_CERT=$SiemCaCert"
    "SIEM_CLIENT_CERT=$SiemClientCert"
    "SIEM_CLIENT_KEY=$SiemClientKey"
    "AGENT_ID=$agentId"
    "AGENT_KEY=$($enrollment.enrollment_key)"
    "AGENT_HOSTNAME=$($enrollment.hostname)"
    "AGENT_STORAGE_DIR=$($storageRoot.Replace('\','/'))"
    "MATEKK_ROOT=$($repositoryRoot.Replace('\','/'))"
    "FLUENT_BIT_PATH=$fluentBit"
)
[System.IO.File]::WriteAllLines($envPath, $envLines, [System.Text.UTF8Encoding]::new($false))
& icacls.exe $agentRoot /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict permissions on the agent credential directory.' }

$serviceName = 'MatekkFluentBit'
$binaryPath = '"{0}" -c "{1}"' -f $fluentBit, $configPath
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    Set-Service -Name $serviceName -StartupType Automatic
    & sc.exe config $serviceName "binPath= $binaryPath" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not update the Fluent Bit service command.' }
} else {
    New-Service -Name $serviceName -DisplayName 'MATEKK CyberCore Agent' `
        -Description 'Collects local telemetry and securely delivers it to the central MATEKK server.' `
        -BinaryPathName $binaryPath -StartupType Automatic | Out-Null
}
$serviceRegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
$serviceEnvironment = @(
    "SIEM_HOST=$SiemHost", "SIEM_PORT=$SiemPort", "SIEM_SCHEME=$scheme", "SIEM_TLS=$tls", "SIEM_TLS_VERIFY=on",
    "SIEM_CA_CERT=$SiemCaCert", "SIEM_CLIENT_CERT=$SiemClientCert", "SIEM_CLIENT_KEY=$SiemClientKey",
    "AGENT_ID=$agentId", "AGENT_KEY=$($enrollment.enrollment_key)",
    "AGENT_HOSTNAME=$($enrollment.hostname)", "HOSTNAME=$($enrollment.hostname)",
    "AGENT_STORAGE_DIR=$($storageRoot.Replace('\','/'))", "MATEKK_ROOT=$($repositoryRoot.Replace('\','/'))",
    "FLUENT_BIT_PATH=$fluentBit"
)
New-ItemProperty -LiteralPath $serviceRegistryPath -Name Environment -PropertyType MultiString `
    -Value $serviceEnvironment -Force | Out-Null

$heartbeatScript = Join-Path $agentRoot 'Run-AgentHeartbeat.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Run-AgentHeartbeat.ps1') -Destination $heartbeatScript -Force
$taskAction = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$heartbeatScript`" -EnvironmentPath `"$envPath`""
$taskTrigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'MatekkAgentHeartbeat' -Action $taskAction -Trigger $taskTrigger `
    -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-Service -Name $serviceName
Start-ScheduledTask -TaskName 'MatekkAgentHeartbeat'
Write-Host "Installed and started $serviceName for agent $agentId. Credential file: $envPath"
