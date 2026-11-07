param(
    [ValidateRange(1, 600)]
    [int]$Batches = 12,
    [ValidateRange(1, 500)]
    [int]$BatchSize = 500,
    [ValidateRange(0, 60000)]
    [int]$DelayMilliseconds = 1000,
    [string]$ApiUrl = "http://127.0.0.1:8000/api/events/fluent-bit"
)

$ErrorActionPreference = "Stop"
$apiKey = $env:SIEM_KEY
if ([string]::IsNullOrWhiteSpace($apiKey)) {
    $secureKey = Read-Host "Enter SIEM_KEY" -AsSecureString
    $apiKey = [System.Net.NetworkCredential]::new("", $secureKey).Password
}
$headers = @{
    "X-API-Key" = $apiKey
    "agent-id" = "load-test-$env:COMPUTERNAME"
    "hostname" = $env:COMPUTERNAME
}
$runId = [guid]::NewGuid().ToString("N")
$received = 0
$watch = [System.Diagnostics.Stopwatch]::StartNew()

for ($batchNumber = 0; $batchNumber -lt $Batches; $batchNumber++) {
    $events = @(
        for ($index = 0; $index -lt $BatchSize; $index++) {
            @{
                source = "log"
                synthetic = $true
                timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                message = "ingestion load probe $runId batch=$batchNumber record=$index"
                level = "info"
            }
        }
    )
    $body = ConvertTo-Json -InputObject $events -Depth 4 -Compress
    $result = Invoke-RestMethod -Uri $ApiUrl -Method Post -Headers $headers `
        -ContentType "application/json" -Body $body
    if ($result.received -ne $BatchSize) {
        throw "Batch $batchNumber accepted $($result.received) of $BatchSize records."
    }
    $received += $result.received
    Write-Host "Accepted $received / $($Batches * $BatchSize) records"
    if ($DelayMilliseconds -gt 0 -and $batchNumber -lt ($Batches - 1)) {
        Start-Sleep -Milliseconds $DelayMilliseconds
    }
}

$watch.Stop()
[pscustomobject]@{
    Batches = $Batches
    BatchSize = $BatchSize
    RecordsAccepted = $received
    ElapsedSeconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)
    RecordsPerSecond = [Math]::Round($received / $watch.Elapsed.TotalSeconds, 1)
    RunId = $runId
} | Format-List
