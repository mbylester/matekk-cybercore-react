$ErrorActionPreference = "Stop"

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$outputPath = Join-Path $repositoryRoot "collector\data\network-neighbors.jsonl"
$outputDirectory = Split-Path -Parent $outputPath
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null

function Get-DeviceTypeGuess {
    param([string]$Hostname)

    if ([string]::IsNullOrWhiteSpace($Hostname)) { return "Unknown" }
    if ($Hostname -match '(?i)iphone|ipad|android|pixel|galaxy') { return "Mobile" }
    if ($Hostname -match '(?i)printer|print|laserjet|officejet|epson|brother') { return "Printer" }
    if ($Hostname -match '(?i)router|gateway|switch|access.?point|\bap\d+') { return "Network device" }
    if ($Hostname -match '(?i)camera|webcam|nvr|doorbell|thermostat|tv-|smart.?tv') { return "IoT / media" }
    if ($Hostname -match '(?i)desktop|workstation|laptop|notebook|pc-') { return "Computer" }
    return "Unknown"
}

while ($true) {
    try {
        $neighbors = @(
            Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object {
                    $_.State -in @("Reachable", "Stale", "Delay", "Probe") -and
                    $_.LinkLayerAddress -and
                    $_.LinkLayerAddress -notmatch '^00[-:]00[-:]00[-:]00[-:]00[-:]00$'
                } |
                ForEach-Object {
                    $hostname = $null
                    try {
                        $hostname = [System.Net.Dns]::GetHostEntry($_.IPAddress).HostName.TrimEnd('.')
                    } catch {
                        $hostname = $null
                    }
                    [ordered]@{
                        ip = [string]$_.IPAddress
                        mac = [string]$_.LinkLayerAddress
                        state = [string]$_.State
                        interface = [string]$_.InterfaceAlias
                        hostname = $hostname
                        type_guess = Get-DeviceTypeGuess -Hostname $hostname
                        type_confidence = if ($hostname) { "low" } else { "none" }
                    }
                }
        )

        $snapshot = [ordered]@{
            source = "log"
            source_type = "network_inventory"
            platform = "generic"
            timestamp = [DateTime]::UtcNow.ToString("o")
            hostname = $env:COMPUTERNAME
            EventData = [ordered]@{ neighbors = $neighbors }
            Message = "Passive Windows neighbor-table snapshot"
        }
        $json = ConvertTo-Json -InputObject $snapshot -Depth 6 -Compress
        $writer = [System.IO.StreamWriter]::new(
            $outputPath,
            $true,
            [System.Text.UTF8Encoding]::new($false)
        )
        try {
            $writer.WriteLine($json)
        } finally {
            $writer.Dispose()
        }
    } catch {
        [Console]::Error.WriteLine("Network neighbor snapshot failed: {0}", $_.Exception.Message)
    }

    Start-Sleep -Seconds 300
}
