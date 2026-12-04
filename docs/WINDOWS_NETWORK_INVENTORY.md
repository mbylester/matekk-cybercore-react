# Windows Network Inventory

CyberCore's Assets page can display a passive snapshot of the local Windows IPv4 neighbor cache. It does not scan the subnet or probe devices. It only reports neighbors already present in `Get-NetNeighbor`, plus optional reverse-DNS hostnames. The API resolves MAC manufacturers from its bundled offline Wireshark OUI table; no MAC addresses are sent to a third party. Manufacturer is not exact device type. The displayed type remains a low-confidence hostname-pattern guess, not verified hardware identity or OS fingerprinting.

## Install the collector

Open PowerShell as Administrator and run:

```powershell
Set-Location 'C:\path\to\matekk-cybercore-react'
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\collector\Install-NetworkNeighborCollector.ps1
```

This registers and starts the `MatekkNetworkInventory` scheduled task as `SYSTEM`. It writes one JSONL snapshot under `collector\data\network-neighbors.jsonl` every five minutes. It does not initiate network connections to neighboring devices; reverse lookups use the configured DNS resolver.

## Reload Fluent Bit

The checked-in `collector\fluent-bit.yaml` tails `network-neighbors.jsonl`.
Restart Fluent Bit from an elevated PowerShell window with
`powershell -NoProfile -ExecutionPolicy Bypass -File .\collector\Restart-FluentBit.ps1`.
For foreground operation, use `Start-FluentBit.ps1` instead. Do not launch a
second collector on port 2020. Confirm its health endpoint returns `ok`, then
check for ingested records:

```sql
SELECT COUNT(*) AS snapshots, MAX(received_at) AS latest
FROM ingested_events
WHERE source_type = 'network_inventory';
```

Once the first snapshot arrives, open **Assets & Endpoints** and use **Reload snapshot** in **Local network devices**.

## Limits

- The neighbor cache is not a full inventory and only includes hosts Windows has recently resolved at Layer 2.
- MAC addresses identify an interface, not a person; private/randomized MACs and stale ARP entries are normal.
- Reverse DNS can be missing or stale.
- Type guesses use hostname patterns only. `Unknown` is expected and is not an error.
- No active port scan, service fingerprint, or vendor lookup is performed.
