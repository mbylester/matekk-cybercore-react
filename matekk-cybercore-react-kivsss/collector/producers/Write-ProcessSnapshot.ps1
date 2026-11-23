param(
    [int]$IntervalSeconds = 30,
    [string]$OutputPath = "collector\data\process-local.jsonl"
)

$ErrorActionPreference = "Stop"
if ($IntervalSeconds -lt 5) { throw "IntervalSeconds must be at least 5." }
$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) { New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null }

Write-Host "Writing process snapshots every $IntervalSeconds seconds to $OutputPath. Press Ctrl+C to stop."
while ($true) {
    $capturedAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    Get-CimInstance Win32_Process | ForEach-Object {
        $event = @{
            ts = $capturedAt
            platform = "windows"
            process_name = $_.Name
            command_line = $_.CommandLine
            pid = [int]$_.ProcessId
            action = "snapshot"
            level = "info"
        }
        ($event | ConvertTo-Json -Compress) | Add-Content -LiteralPath $OutputPath -Encoding utf8
    }
    Start-Sleep -Seconds $IntervalSeconds
}
