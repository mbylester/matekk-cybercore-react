<#
.SYNOPSIS
    Enables Windows audit policies required for CyberCore collection detections:
    - EventID 4663 (Audit File System) for T1005 / T1025 / T1074
    - EventID 5140 (Audit File Share) and 5145 (Audit Detailed File Share) for SMB activity
    - EventID 6416 (Audit PNP Activity) for T1025
#>
param(
    [string[]]$AuditPaths = @("$env:SystemDrive\Users"),
    [switch]$EnableWindowsFilteringPlatform
)

$ErrorActionPreference = "Stop"

Write-Host "Enabling Windows audit subcategories for Collection telemetry..."
auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"File Share" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Detailed File Share" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"PNP Activity" /success:enable | Out-Null
if ($EnableWindowsFilteringPlatform) {
    auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable | Out-Null
    Write-Host "Windows Filtering Platform auditing enabled (EventIDs 5152, 5157)."
}

foreach ($targetPath in $AuditPaths) {
    if (-not (Test-Path -LiteralPath $targetPath)) {
        Write-Warning "Skipping missing path: $targetPath"
        continue
    }
    $acl = Get-Acl -LiteralPath $targetPath -Audit
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
        "Everyone",
        [System.Security.AccessControl.FileSystemRights]"ReadData,CreateFiles,WriteData",
        [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit",
        [System.Security.AccessControl.PropagationFlags]"None",
        [System.Security.AccessControl.AuditFlags]"Success"
    )
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $targetPath -AclObject $acl
    Write-Host "Applied File System read/write SACL on $targetPath"
}

Write-Host "Collection auditing enabled (EventIDs 4663, 5140, 5145, 6416)."
