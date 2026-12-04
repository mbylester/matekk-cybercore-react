$ErrorActionPreference = 'Stop'

# Allow the lab SMTP receiver only from the VMware VM networks.
# Explicitly block the Wi-Fi lab subnet so phone/Wi-Fi access stays disabled.
$allowName = 'Lab SMTP 2525 (VM only)'
$blockName = 'Lab SMTP 2525 (Block Wi-Fi)'

Get-NetFirewallRule -DisplayName $allowName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName $blockName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

$null = New-NetFirewallRule `
    -DisplayName $allowName `
    -Description 'Allow lab SMTP gateway inbound only from VMware VM networks.' `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 2525 `
    -RemoteAddress @('192.168.62.0/24', '192.168.4.0/24') `
    -Profile Any `
    -Enabled True

$null = New-NetFirewallRule `
    -DisplayName $blockName `
    -Description 'Block lab SMTP gateway inbound from the Wi-Fi/phone network.' `
    -Direction Inbound `
    -Action Block `
    -Protocol TCP `
    -LocalPort 2525 `
    -RemoteAddress @('192.168.254.0/24') `
    -Profile Any `
    -Enabled True

Get-NetFirewallRule -DisplayName $allowName, $blockName |
    Select-Object DisplayName, Enabled, Direction, Action |
    Format-Table -AutoSize

foreach ($name in @($allowName, $blockName)) {
    $rule = Get-NetFirewallRule -DisplayName $name
    $addresses = $rule | Get-NetFirewallAddressFilter
    "$name RemoteAddress: $($addresses.RemoteAddress -join ', ')"
}
