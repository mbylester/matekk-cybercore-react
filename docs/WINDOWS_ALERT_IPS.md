# Real Source and Endpoint IPs in Alerts

Alerts show source and destination addresses only when their source event contains those addresses. The Windows Fluent Bit launcher now selects the IPv4 address on the default-route interface and attaches it as `host_ip`; local file and process alerts use this endpoint address as their target when no network destination exists. The alert detail calls this value **Endpoint host IP** so it is distinct from a remote destination.

Windows Sysmon Event ID 3 and the Windows Firewall W3C log provide network source/destination fields. Windows Security Event IDs 5152 and 5157 provide addresses for blocked packets and connections. Fluent Bit filters now retain 5152 and 5157, and the normalizer maps their `SourceAddress`, `DestAddress`, `DestPort`, and `Direction` fields into the firewall scan rules.

To enable blocked-traffic events, run this in an elevated PowerShell window:

```powershell
.\collector\Enable-CollectionAuditing.ps1 -EnableWindowsFilteringPlatform
```

Then restart the existing Fluent Bit collector with `collector\Start-FluentBit.ps1` so it reads the updated filters and attaches the current endpoint IP. For Linux endpoints, `collector/Start-FluentBit-Linux.sh` selects the routed non-loopback IPv4 address and the Linux collector adds it to events.

An alert based on a local file or process event has no remote source IP unless that event includes one. An alert from blocked network telemetry can have both the remote source and local endpoint addresses. The system leaves either address absent when the event and endpoint metadata do not provide a valid IP; it does not infer one from a hostname or the API connection.
