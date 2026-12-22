function Get-MatekkRepositoryRoot {
    return (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
}

function Resolve-FluentBitConfigPath {
    param(
        [Parameter(Mandatory = $true)][string]$RepositoryRoot,
        [string]$ConfigPath = $env:FLUENT_BIT_CONFIG
    )
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        $ConfigPath = Join-Path $RepositoryRoot 'collector\fluent-bit.yaml'
    }
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Fluent Bit config was not found at $ConfigPath."
    }
    return (Resolve-Path -LiteralPath $ConfigPath).Path
}

function Resolve-FluentBitPath {
    if (-not [string]::IsNullOrWhiteSpace($env:FLUENT_BIT_PATH)) {
        $configured = $env:FLUENT_BIT_PATH
        if (-not (Test-Path -LiteralPath $configured -PathType Leaf)) {
            throw "Fluent Bit was not found at $configured."
        }
        return (Resolve-Path -LiteralPath $configured).Path
    }

    $installed = 'C:\Program Files\fluent-bit\bin\fluent-bit.exe'
    if (Test-Path -LiteralPath $installed -PathType Leaf) {
        return $installed
    }
    $portableInstall = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Matekk\fluent-bit-*\*\bin\fluent-bit.exe') `
        -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($portableInstall) {
        return $portableInstall.FullName
    }
    throw 'Fluent Bit was not found. Install Fluent Bit or set FLUENT_BIT_PATH to fluent-bit.exe.'
}

function Import-CollectorEnvironment {
    param([Parameter(Mandatory = $true)][string]$RepositoryRoot)
    foreach ($relativePath in @('collector\agent.env', 'collector\.env', 'backend\.env')) {
        $envFile = Join-Path $RepositoryRoot $relativePath
        if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
            continue
        }
        foreach ($line in Get-Content -LiteralPath $envFile) {
            if ($line -notmatch '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
                continue
            }
            $name = $Matches[1]
            $value = $Matches[2].Trim()
            if ($value.Length -ge 2 -and
                (($value.StartsWith('"') -and $value.EndsWith('"')) -or
                 ($value.StartsWith("'") -and $value.EndsWith("'")))) {
                $value = $value.Substring(1, $value.Length - 2)
            }
            if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name, 'Process'))) {
                Set-Item -Path "env:$name" -Value $value
            }
        }
    }
}

function Set-MatekkCollectorEnvironment {
    param([Parameter(Mandatory = $true)][string]$RepositoryRoot)
    Import-CollectorEnvironment -RepositoryRoot $RepositoryRoot
    $env:MATEKK_ROOT = $RepositoryRoot
    if ([string]::IsNullOrWhiteSpace($env:AGENT_HOSTNAME)) {
        $env:AGENT_HOSTNAME = if ([string]::IsNullOrWhiteSpace($env:HOSTNAME)) { $env:COMPUTERNAME } else { $env:HOSTNAME }
    }
    $env:HOSTNAME = $env:AGENT_HOSTNAME
    if ([string]::IsNullOrWhiteSpace($env:AGENT_ID)) { $env:AGENT_ID = $env:AGENT_HOSTNAME }
    if ([string]::IsNullOrWhiteSpace($env:AGENT_STORAGE_DIR)) {
        $env:AGENT_STORAGE_DIR = Join-Path (Join-Path $env:ProgramData 'Matekk\Agent') "$($env:AGENT_ID)\state"
    }
    $env:SIEM_HOST = if ([string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { '127.0.0.1' } else { $env:SIEM_HOST }
    $defaultPort = if ([string]::IsNullOrWhiteSpace($env:API_PORT)) { '8000' } else { $env:API_PORT }
    $env:SIEM_PORT = if ([string]::IsNullOrWhiteSpace($env:SIEM_PORT)) { $defaultPort } else { $env:SIEM_PORT }
    if ($env:SIEM_PORT -notmatch '^[0-9]{1,5}$' -or [int]$env:SIEM_PORT -lt 1 -or [int]$env:SIEM_PORT -gt 65535) {
        throw 'SIEM_PORT must be a valid TCP port between 1 and 65535.'
    }
    $https = [int]$env:SIEM_PORT -eq 443
    $env:SIEM_SCHEME = if ([string]::IsNullOrWhiteSpace($env:SIEM_SCHEME)) { if ($https) { 'https' } else { 'http' } } else { $env:SIEM_SCHEME }
    $env:SIEM_TLS = if ([string]::IsNullOrWhiteSpace($env:SIEM_TLS)) { if ($https) { 'on' } else { 'off' } } else { $env:SIEM_TLS }
    $env:SIEM_TLS_VERIFY = if ([string]::IsNullOrWhiteSpace($env:SIEM_TLS_VERIFY)) { if ($https) { 'on' } else { 'off' } } else { $env:SIEM_TLS_VERIFY }
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$CommandArguments,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    & $FilePath @CommandArguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage (exit code $LASTEXITCODE)."
    }
}
