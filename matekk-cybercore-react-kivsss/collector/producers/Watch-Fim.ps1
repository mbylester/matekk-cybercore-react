    param(
    [Parameter(Mandatory = $true)]
    [string]$WatchPath,
    [string]$OutputPath = "collector\data\fim-local.jsonl"
)

$ErrorActionPreference = "Stop"
$WatchPath = (Resolve-Path -LiteralPath $WatchPath).Path
$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) { New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null }

function Write-FimEvent([string]$ChangeType, [string]$Path) {
    $event = @{
        ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        platform = "windows"
        file_path = $Path
        change_type = $ChangeType
        level = "info"
    }
    ($event | ConvertTo-Json -Compress) | Add-Content -LiteralPath $OutputPath -Encoding utf8
    Write-Host "$ChangeType $Path"
}

$watcher = [System.IO.FileSystemWatcher]::new($WatchPath)
$watcher.IncludeSubdirectories = $true
$watcher.NotifyFilter = [System.IO.NotifyFilters]::FileName -bor [System.IO.NotifyFilters]::DirectoryName -bor [System.IO.NotifyFilters]::LastWrite -bor [System.IO.NotifyFilters]::Size

$action = {
    $change = $Event.SourceEventArgs.ChangeType.ToString().ToLowerInvariant()
    if ($Event.SourceEventArgs -is [System.IO.RenamedEventArgs]) { $change = "renamed" }
    $record = @{
        ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        platform = "windows"
        file_path = $Event.SourceEventArgs.FullPath
        change_type = $change
        level = "info"
    }
    ($record | ConvertTo-Json -Compress) | Add-Content -LiteralPath $Event.MessageData -Encoding utf8
}
$handlers = @(
    Register-ObjectEvent $watcher Created -MessageData $OutputPath -Action $action,
    Register-ObjectEvent $watcher Changed -MessageData $OutputPath -Action $action,
    Register-ObjectEvent $watcher Deleted -MessageData $OutputPath -Action $action,
    Register-ObjectEvent $watcher Renamed -MessageData $OutputPath -Action $action
)

$watcher.EnableRaisingEvents = $true
Write-Host "Watching $WatchPath; appending JSONL to $OutputPath. Press Ctrl+C to stop."
try { while ($true) { Wait-Event -Timeout 1 | Out-Null } }
finally {
    $watcher.EnableRaisingEvents = $false
    $watcher.Dispose()
    $handlers | ForEach-Object { Unregister-Event -SubscriptionId $_.Id -ErrorAction SilentlyContinue }
}
