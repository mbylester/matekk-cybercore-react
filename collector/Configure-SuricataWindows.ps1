# Configures an existing Suricata Windows install for CyberCore.
# Run as Administrator (writes Program Files config by default).
#
# What it does:
# - Backs up suricata.yaml
# - Builds a compatible rules directory when libmagic or rule files are missing
# - Disables only active signatures that require the unavailable file.magic keyword
# - Sets EVE JSON output, event types, Community ID, and the writable log directory
# - Optionally sets the pcap capture interface
# - Validates the candidate configuration with suricata -T before installing it

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Suricata',
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$Interface = '',
    [string]$EvePath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell session.'
    }
}

function Get-IndentLength {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Line)
    if ($Line -match '^( *)') {
        return $Matches[1].Length
    }
    return 0
}

function Set-EveLogConfiguration {
    param(
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $newline = if ($Content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($line in ($Content -split '\r?\n')) {
        $lines.Add($line)
    }

    $eveIndex = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*-\s*eve-log:\s*(?:#.*)?$') {
            $eveIndex = $i
            break
        }
    }
    if ($eveIndex -lt 0) {
        throw 'Could not locate the eve-log output in suricata.yaml.'
    }

    $eveIndent = Get-IndentLength -Line $lines[$eveIndex]
    $eveEnd = $lines.Count
    for ($i = $eveIndex + 1; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line.Trim() -and -not $line.TrimStart().StartsWith('#') -and
            (Get-IndentLength -Line $line) -le $eveIndent) {
            $eveEnd = $i
            break
        }
    }

    $filenameIndex = -1
    for ($i = $eveIndex + 1; $i -lt $eveEnd; $i++) {
        if ($lines[$i] -match '^\s+filename:\s*') {
            $filenameIndex = $i
            break
        }
    }
    if ($filenameIndex -lt 0) {
        throw 'The eve-log output is missing filename configuration.'
    }

    $propertyIndentLength = Get-IndentLength -Line $lines[$filenameIndex]
    $enabledIndex = -1
    $communityIndex = -1
    $typesIndex = -1
    for ($i = $eveIndex + 1; $i -lt $eveEnd; $i++) {
        if ((Get-IndentLength -Line $lines[$i]) -ne $propertyIndentLength) {
            continue
        }
        if ($lines[$i] -match '^\s+enabled:\s*') {
            $enabledIndex = $i
        } elseif ($lines[$i] -match '^\s+community-id:\s*') {
            $communityIndex = $i
        } elseif ($lines[$i] -match '^\s+types:\s*(?:#.*)?$' -and $typesIndex -lt 0) {
            $typesIndex = $i
        }
    }

    if ($enabledIndex -lt 0 -or $typesIndex -lt 0) {
        throw 'The eve-log output is missing enabled or types configuration.'
    }

    $filenameIndent = ' ' * $propertyIndentLength
    $enabledIndent = ' ' * (Get-IndentLength -Line $lines[$enabledIndex])
    $lines[$filenameIndex] = "${filenameIndent}filename: $Path"
    $lines[$enabledIndex] = "${enabledIndent}enabled: yes"

    if ($communityIndex -ge 0) {
        $communityIndent = ' ' * (Get-IndentLength -Line $lines[$communityIndex])
        $lines[$communityIndex] = "${communityIndent}community-id: true"
    } else {
        $lines.Insert($filenameIndex + 1, "${filenameIndent}community-id: true")
    }

    if ($communityIndex -lt 0) {
        $typesIndex++
        $eveEnd++
    }

    $typesIndentLength = Get-IndentLength -Line $lines[$typesIndex]
    $typesIndent = ' ' * $typesIndentLength
    $childIndent = ' ' * ($typesIndentLength + 2)
    $grandchildIndent = ' ' * ($typesIndentLength + 4)
    $typesEnd = $eveEnd
    for ($i = $typesIndex + 1; $i -lt $eveEnd; $i++) {
        $line = $lines[$i]
        if ($line.Trim() -and -not $line.TrimStart().StartsWith('#') -and
            (Get-IndentLength -Line $line) -le $typesIndentLength) {
            $typesEnd = $i
            break
        }
    }

    $typesLines = [System.Collections.Generic.List[string]]::new()
    $typesLines.Add("${typesIndent}types:")
    $typesLines.Add("${childIndent}- alert:")
    $typesLines.Add("${grandchildIndent}tagged-packets: no")
    $typesLines.Add("${childIndent}- dns:")
    $typesLines.Add("${grandchildIndent}enabled: yes")
    $typesLines.Add("${childIndent}- http:")
    $typesLines.Add("${grandchildIndent}extended: yes")
    $typesLines.Add("${childIndent}- tls:")
    $typesLines.Add("${grandchildIndent}extended: yes")
    $typesLines.Add("${childIndent}- flow")
    $typesLines.Add("${childIndent}- stats:")
    $typesLines.Add("${grandchildIndent}totals: yes")
    $typesLines.Add("${grandchildIndent}threads: no")
    $typesLines.Add("${grandchildIndent}deltas: no")

    $lines.RemoveRange($typesIndex, $typesEnd - $typesIndex)
    $lines.InsertRange($typesIndex, $typesLines)
    return $lines -join $newline
}

function Set-PcapInterface {
    param(
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $newline = if ($Content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $pattern = '(?ms)^pcap:\s*\r?\n(?<body>.*?)(?=^[^\s#]|\Z)'
    $match = [regex]::Match($Content, $pattern)
    if (-not $match.Success) {
        throw 'Could not locate the pcap capture section in suricata.yaml.'
    }

    $body = $match.Groups['body'].Value
    $interfacePattern = '(?m)^(\s*-\s*interface:\s*).*$'
    if ($body -notmatch $interfacePattern) {
        throw 'Could not locate a pcap interface entry in suricata.yaml.'
    }
    $body = [regex]::Replace($body, $interfacePattern, ('${1}' + $Path), 1)
    return $Content.Substring(0, $match.Index) + "pcap:$newline" + $body +
        $Content.Substring($match.Index + $match.Length)
}

function Set-TopLevelPath {
    param(
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $pattern = "(?m)^${Key}:\s*.*$"
    if ($Content -match $pattern) {
        return [regex]::Replace($Content, $pattern, "${Key}: $Path", 1)
    }
    return [regex]::Replace($Content, '(?m)^rule-files:', "${Key}: $Path$([Environment]::NewLine)rule-files:", 1)
}

function New-CompatibleRuleDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDirectory,
        [Parameter(Mandatory = $true)][string]$DestinationDirectory,
        [Parameter(Mandatory = $true)][string[]]$ReferencedRules,
        [Parameter(Mandatory = $true)][bool]$HasLibmagic
    )

    New-Item -ItemType Directory -Force -Path $DestinationDirectory | Out-Null
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $disabledCount = 0

    foreach ($sourcePath in (Get-ChildItem -LiteralPath $SourceDirectory -Filter '*.rules' -File)) {
        $destinationPath = Join-Path $DestinationDirectory $sourcePath.Name
        $reader = [System.IO.StreamReader]::new($sourcePath.FullName)
        $writer = [System.IO.StreamWriter]::new($destinationPath, $false, $utf8NoBom)
        try {
            while (($line = $reader.ReadLine()) -ne $null) {
                if (-not $HasLibmagic -and $line -notmatch '^\s*(#|$)' -and
                    $line -match '\bfile\.magic\b') {
                    $writer.WriteLine('# CyberCore disabled: file.magic is unavailable in this Suricata build.')
                    $disabledCount++
                } else {
                    $writer.WriteLine($line)
                }
            }
        } finally {
            $writer.Dispose()
            $reader.Dispose()
        }
    }

    $missingCount = 0
    foreach ($ruleName in $ReferencedRules) {
        if (-not (Test-Path -LiteralPath (Join-Path $SourceDirectory $ruleName) -PathType Leaf)) {
            $placeholder = Join-Path $DestinationDirectory $ruleName
            [System.IO.File]::WriteAllText(
                $placeholder,
                "# CyberCore placeholder: $ruleName was not present in the installed ruleset.$([Environment]::NewLine)",
                $utf8NoBom
            )
            $missingCount++
        }
    }

    return [pscustomobject]@{
        DisabledCount = $disabledCount
        MissingCount = $missingCount
    }
}

Assert-Administrator

$configPath = Join-Path $InstallDir 'suricata.yaml'
$suricataExe = Join-Path $InstallDir 'suricata.exe'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Suricata config not found: $configPath"
}
if (-not (Test-Path -LiteralPath $suricataExe -PathType Leaf)) {
    throw "Suricata executable not found: $suricataExe"
}

if (-not $EvePath) {
    $EvePath = Join-Path $RepoRoot 'collector\data\suricata-eve.json'
}
$EvePath = [System.IO.Path]::GetFullPath($EvePath)
$eveDir = Split-Path -Parent $EvePath
New-Item -ItemType Directory -Force -Path $eveDir | Out-Null

$content = Get-Content -LiteralPath $configPath -Raw
$buildInfo = (& $suricataExe --build-info | Out-String)
if ($LASTEXITCODE -ne 0) {
    throw 'Could not read Suricata build capabilities.'
}
$hasLibmagic = $buildInfo -match 'Libmagic support:\s+yes'

$defaultRulesPath = Join-Path $InstallDir 'rules'
$defaultRuleMatch = [regex]::Match($content, '(?m)^\s*default-rule-path:\s*([^#\r\n]+)')
if ($defaultRuleMatch.Success) {
    $configuredRulesPath = $defaultRuleMatch.Groups[1].Value.Trim().Trim('"', "'")
    if (-not [System.IO.Path]::IsPathRooted($configuredRulesPath)) {
        $configuredRulesPath = Join-Path $InstallDir $configuredRulesPath
    }
    $defaultRulesPath = [System.IO.Path]::GetFullPath($configuredRulesPath)
}
if (-not (Test-Path -LiteralPath $defaultRulesPath -PathType Container)) {
    throw "Suricata rules directory not found: $defaultRulesPath"
}

$ruleFilesMatch = [regex]::Match($content, '(?ms)^rule-files:\s*\r?\n(?<body>.*?)(?=^[^\s#]|\Z)')
if (-not $ruleFilesMatch.Success) {
    throw 'Could not locate the rule-files list in suricata.yaml.'
}
$referencedRules = @([regex]::Matches(
    $ruleFilesMatch.Groups['body'].Value,
    '(?m)^\s*-\s*([^#\s]+\.rules)\s*(?:#.*)?$'
) | ForEach-Object { $_.Groups[1].Value })
if ($referencedRules.Count -eq 0) {
    throw 'No rule files are configured in suricata.yaml.'
}

$missingRules = @($referencedRules | Where-Object {
    -not (Test-Path -LiteralPath (Join-Path $defaultRulesPath $_) -PathType Leaf)
})
if (-not $hasLibmagic -or $missingRules.Count -gt 0) {
    $compatibleRulesPath = Join-Path $InstallDir 'rules-compatible'
    $result = New-CompatibleRuleDirectory -SourceDirectory $defaultRulesPath `
        -DestinationDirectory $compatibleRulesPath -ReferencedRules $referencedRules `
        -HasLibmagic $hasLibmagic
    Write-Host "Compatible rules: $compatibleRulesPath"
    Write-Host "Disabled file.magic signatures: $($result.DisabledCount)"
    Write-Host "Missing rule files replaced with placeholders: $($result.MissingCount)"
    $content = Set-TopLevelPath -Content $content -Key 'default-rule-path' `
        -Path ($compatibleRulesPath.TrimEnd('\') + '\')
} else {
    Write-Host 'Installed rules are compatible; using the existing rule directory.'
}

$content = Set-EveLogConfiguration -Content $content -Path $EvePath
$content = Set-TopLevelPath -Content $content -Key 'default-log-dir' -Path $eveDir
if ($Interface) {
    $content = Set-PcapInterface -Content $content -Path $Interface
}

$timestamp = (Get-Date).ToString('yyyyMMddHHmmss')
$candidatePath = Join-Path $InstallDir "suricata.cybercore-candidate.$timestamp.yaml"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($candidatePath, $content, $utf8NoBom)

$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $validationOutput = @(& $suricataExe -T -c $candidatePath -l $eveDir 2>&1)
    $validationExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorAction
}
$validationText = ($validationOutput | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
if ($validationExitCode -ne 0) {
    Remove-Item -LiteralPath $candidatePath -Force
    throw "Suricata configuration validation failed (exit $validationExitCode):$([Environment]::NewLine)$validationText"
}

$backup = "$configPath.bak.$timestamp"
Copy-Item -LiteralPath $configPath -Destination $backup -Force
Move-Item -LiteralPath $candidatePath -Destination $configPath -Force
Write-Host "Backed up config to $backup"
Write-Host "Updated $configPath"
Write-Host "EVE output: $EvePath"
if ($Interface) {
    Write-Host "Pcap interface: $Interface"
}
Write-Host 'Suricata configuration validation passed.'
