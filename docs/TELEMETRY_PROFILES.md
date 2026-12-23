# Collector telemetry profiles

`collector/telemetry-to-technique.yml` is the registry for selectable collector
profiles and the technique-to-event alternatives used by coverage. Coverage
reads only the selected profile, controlled by `MATEKK_TELEMETRY_PROFILE`
(`windows` by default). The API container mounts the registry and collector
configuration files read-only.

| Profile | Collector / entry point | Telemetry contract |
| --- | --- | --- |
| `windows` | `fluent-bit.yaml` | Windows event logs, unfiltered primary Sysmon, WFP/firewall, JSONL producers, and Suricata EVE JSON |
| `windows_lab` | `fluent-bit-windows-lab.yaml` | Isolated Windows lab inputs with a Sysmon event-ID allowlist and CodeIntegrity |
| `linux` | `fluent-bit-linux.yaml` | Raw Linux auth, auditd, journal, cron, and syslog records with durable input offsets |
| `ndr` | `fluent-bit-ndr.yaml` | Native Zeek and Suricata JSON without relabeling either producer as firewall |
| `cloud` | `poll_aws_cloudtrail.py`, `poll_m365_audit.py` | AWS CloudTrail and Microsoft 365 audit records with durable delivery checkpoints |
| `yara` | `watch_yara.py` | File-scan matches with rule name, path, SHA-256, and persistent deduplication |
| `windows_etw` | `fluent-bit-windows-etw.yaml` | SilkETW JSON from the configured agent output |
| `threat_intel` | Local indicator runtime | Normalized events evaluated against local intelligence; no single collector producer |

To select a profile for the API coverage view, set `MATEKK_TELEMETRY_PROFILE` in
the environment used by Docker Compose and recreate the API service. Selecting a
profile changes coverage accounting; it does not start the collector.

## Shared Fluent Bit configuration

Windows profiles include `fluent-bit-windows-filters.yaml` for common event
normalization/filtering and `fluent-bit-delivery.yaml` for HTTP delivery and
bounded filesystem buffering. Linux and NDR profiles share the delivery file as
well. Input SQLite databases persist read offsets, and the filesystem queue is
capped at 1 GiB. At capacity Fluent Bit discards the oldest queued chunks; this
is outage protection, not an unlimited or exactly-once queue.

The Windows Lua deduplication cache is bounded and in memory. It reduces repeated
channel/record-number delivery while the process is running, but it does not
survive restarts and cannot provide durable exactly-once semantics. The cloud and
YARA producers instead use atomic state files written through a temporary file,
flush/fsync, and `os.replace`; corrupt state stops the producer rather than
silently resetting progress.

## Windows inputs

The primary Windows profile collects:

| Channel | Collected event IDs | Main use / mapped examples |
| --- | --- | --- |
| Setup, Application, Windows PowerShell | Available channel records | Host/application context |
| Security | 4624, 4625, 4648, 4657, 4662, 4663, 4672, 4688, 4697, 4698, 4702, 4719, 4720, 4722, 4728, 4732, 4733, 4756, 4768, 4769, 4771, 4776, 5140, 5145, 5156, 5157, 6416, 1102 | Authentication, process creation, account/group changes, scheduled tasks, audit/log clearing, WFP connections and blocks |
| Microsoft-Windows-PowerShell/Operational | 4104 | PowerShell script-block logging |
| System | 7045 | Service installation |
| Microsoft-Windows-Sysmon/Operational | Events available in the channel; unfiltered in the primary profile | Process, network, image-load, process-access, file, registry and DNS events |
| Microsoft-Windows-WMI-Activity/Operational | 5857-5861 | WMI activity |
| Microsoft-Windows-TaskScheduler/Operational | 106, 140, 141, 200, 201 | Task registration, update and execution |
| Microsoft-Windows-Windows Defender/Operational | 1116-1119, 5001, 5007 | Defender detections, actions, protection/configuration changes |
| Windows Firewall `pfirewall.log` | Parsed W3C rows | Firewall action, addresses, ports, protocol, direction and rule |

The Windows lab profile applies a Sysmon allowlist of event IDs
`1, 3, 6, 7, 8, 10, 11, 12, 13, 14, 22, 25` and additionally collects
`Microsoft-Windows-CodeIntegrity/Operational` events `3076` and `3077`. The
primary profile does not apply that Sysmon allowlist.

These are collection filters, not proof that local audit policy, Sysmon, WFP
auditing, or Defender is enabled. Security 4657/4663 require corresponding audit
policy/object SACLs, and process command lines in event 4688 require the Windows
process-creation command-line policy. Security 4662 requires Directory Service
Access auditing and suitable directory-object SACLs on domain controllers.
Security 5156 can be high volume; enable WFP auditing only where that volume is
acceptable. The backend retains firewall/WFP telemetry but marks routine
allowed/benign endpoint traffic `alert_eligible=false`; blocked or unknown
activity can remain eligible for scan/action review.

## Linux inputs and limitations

The Linux profile tails `/var/log/auth.log` and `/var/log/secure`, auditd's
`/var/log/audit/audit.log`, cron/syslog files, and systemd journal records.
Paths absent on a distribution simply produce no records from that input. Run
the collector with permission to read system logs and create
`/var/lib/fluent-bit`:

```sh
sudo env SIEM_KEY='your-api-key' SIEM_HOST='api-host' SIEM_PORT=8000 bash ./collector/Start-FluentBit-Linux.sh
```

The collector does not install or enable auditd or firewall logging rules.
Auditd must already emit the required records. Fluent Bit forwards audit records
as raw text; the application normalizes `EXECVE` records into process events
with command-line and argument fields while retaining the original record.
Auditd-scoped Sigma rules can evaluate these events, and other audit records
remain raw log events. SSH authentication messages are parsed for username and
source IP; unrelated auth messages remain raw text. Process/FIM JSONL,
firewall-log, and Suricata EVE inputs are not configured in this Linux endpoint
profile; network sensor collection uses the separate NDR profile.

Shell-history collection is intentionally omitted because it is often incomplete
and can contain credentials or other sensitive data. No macOS profile is
registered because a supported and tested Unified Log collector path is not
available in this setup.

## NDR profile

The NDR profile reads Zeek JSON and Suricata EVE JSON with a JSON parser and the
shared Suricata Lua normalization. Suricata alert, flow, and DNS records retain
native signature, endpoint, protocol, query, and flow fields; Zeek records retain
connection, DNS, HTTP, TLS/JA3, certificate, and byte-count context. The backend
maps these sources to OCSF Network Activity (`4001`) and keeps their real
`source_type` instead of calling them firewall traffic.

The Windows collector tails `collector/data/*eve.json`. The Linux Docker
collector mounts `./collector/data:/collector/data:ro` and tails the same glob;
the optional Docker Suricata service writes `collector/data/eve.json`. Generated
EVE JSON is ignored runtime data. Sensors only see their capture interface, so
network-wide visibility requires mirrored/SPAN traffic, a TAP, or firewall/flow
logs from the relevant devices.

Suricata DNS requests and responses remain searchable. Responses are marked not
alert-eligible so resolver replies are not counted as client queries, and the
broad rule-5203 query-burst alert is disabled by default without dropping DNS
telemetry.

## Cloud and YARA producers

These standalone producers send normalized records to
`POST /api/events/fluent-bit` using an enrolled per-agent `X-Agent-Key`.
Set `SIEM_HOST`, `SIEM_PORT`, and TLS/mTLS certificate values from the agent's
protected enrollment config. See [agent network security](AGENT_NETWORK_SECURITY.md).
The shared `SIEM_KEY` is a temporary migration/bootstrap credential; disable
legacy agent-key fallback after all producers are enrolled.

- `poll_aws_cloudtrail.py` requires `boto3` for live S3 polling. Configure
  `AWS_REGION` (default `us-east-1`) and `AWS_CLOUDTRAIL_BUCKET`; use
  `AWS_CLOUDTRAIL_STATE_FILE` or `--state-file` for the checkpoint. `--sample`,
  `--prefix`, and `--max-objects` support bounded runs. The `last_key` advances
  only after a successful POST.
- `poll_m365_audit.py` requires `M365_TENANT_ID`, `M365_CLIENT_ID`, and
  `M365_CLIENT_SECRET`; use `M365_STATE_FILE` or `--state-file`. `--sample`,
  `--minutes`, and `--state-file` support bounded runs. `window_end` and the
  bounded seen-content-URI set advance only after successful delivery.
- `watch_yara.py` uses `YARA_STATE_FILE` or `--state-file` for path-to-SHA256
  deduplication. `--sample`, `--watch`, `--max-mb`, `--interval`, and
  `--state-file` control execution. It uses `yara64`/`yara` when available and
  otherwise a limited Python fallback.

## Custom senders and required fields

The API checks that events from senders outside this repository have the fields
the detection rules read. An incomplete event is still saved and analysed. It is
stored with `missing_fields`, counted in `matekk_incomplete_events_total`, and
reported in the ingest response, for example
`"incomplete": 2, "missing_fields": {"dns": ["DNSQuery"]}`. Both keys are left
out when nothing is missing.

| `source_type` | Required fields |
| --- | --- |
| `web_server` | `SourceIp`, `URL`, `HTTPStatus` |
| `dns` | `SourceIp`, `DNSQuery` (send it inside `fields`) |
| `firewall` | `SourceIp`, `DestinationIp`, `Direction`, `FirewallActionClass` (set from `action` by `/api/events/fluent-bit`) |
| `firewall` with a marker | The detail the rules for that marker look for, in the message text: `NDR_FLOOD` needs `flood_type=` |

Markers and their details come from the rules, so a new rule is checked without a
code change. `email` events have no field that every rule needs and are not
checked.

## Coverage interpretation

Coverage's configured telemetry check is based on the selected collector,
mapped event IDs, rule source/platform compatibility, and the field contract in
the registry. It does not claim events were observed on a host. Technique
entries can declare `telemetry_status` and `telemetry_gaps`; partial entries
remain visible as gaps rather than being counted as fully covered. Generic
sources such as DNS use configured source types rather than Windows Event Log
IDs. All catalog cases remain `attack_validated=false` until independent attack
execution evidence is recorded.
