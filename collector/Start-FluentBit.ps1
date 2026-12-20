$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')

$repositoryRoot = Get-MatekkRepositoryRoot
Set-Location -LiteralPath $repositoryRoot

# Windows Security and several Operational channels require an elevated token.
# Reopen this launcher visibly as Administrator instead of letting Fluent Bit
# fail later with an opaque "cannot open Security" input initialization error.
if ($IsWindows -or $env:OS -eq "Windows_NT") {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $arguments = @(
            "-NoProfile"
            "-ExecutionPolicy"
            "Bypass"
            "-File"
            ('"{0}"' -f $PSCommandPath)
        )
        Write-Host "Administrator access is required for Windows Security event collection. Requesting elevation..."
        try {
            Start-Process -FilePath $powershell -ArgumentList $arguments `
                -WorkingDirectory $repositoryRoot -Verb RunAs | Out-Null
        } catch {
            throw "Fluent Bit was not started. Approve the Windows administrator prompt and run this script again. $($_.Exception.Message)"
        }
        return
    }
}

Set-MatekkCollectorEnvironment -RepositoryRoot $repositoryRoot

if ([string]::IsNullOrWhiteSpace($env:AGENT_KEY)) {
    while ([string]::IsNullOrWhiteSpace($env:AGENT_KEY)) {
        $secureKey = Read-Host "Enter this agent's enrollment key" -AsSecureString
        $env:AGENT_KEY = [System.Net.NetworkCredential]::new("", $secureKey).Password
        if ([string]::IsNullOrWhiteSpace($env:AGENT_KEY)) {
            Write-Warning "The agent enrollment key cannot be blank. Please try again."
        }
    }
}

$fimFiles = @(Get-ChildItem -LiteralPath (Join-Path $repositoryRoot "collector\data") `
    -Filter "fim-*.jsonl" -File -ErrorAction SilentlyContinue)
$configPath = Resolve-FluentBitConfigPath -RepositoryRoot $repositoryRoot
$fluentBit = Resolve-FluentBitPath

Write-Host "Repository root: $repositoryRoot"
Write-Host "FIM JSONL files found: $($fimFiles.Count)"
Write-Host "Backend host: $env:SIEM_HOST"
Write-Host "Backend port: $env:SIEM_PORT"
Write-Host "Fluent Bit config: $configPath"

Invoke-NativeCommand -FilePath $fluentBit `
    -CommandArguments @('-c', $configPath) `
    -FailureMessage 'Fluent Bit exited unsuccessfully; review the startup messages above'
