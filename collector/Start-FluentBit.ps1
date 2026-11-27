$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'FluentBit.Common.ps1')

$repositoryRoot = Get-MatekkRepositoryRoot
Set-Location -LiteralPath $repositoryRoot
Set-MatekkCollectorEnvironment -RepositoryRoot $repositoryRoot

if ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
    while ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
        $secureKey = Read-Host "Enter the same SIEM_KEY as the backend" -AsSecureString
        $env:SIEM_KEY = [System.Net.NetworkCredential]::new("", $secureKey).Password
        if ([string]::IsNullOrWhiteSpace($env:SIEM_KEY)) {
            Write-Warning "The SIEM key cannot be blank. Please try again."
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
