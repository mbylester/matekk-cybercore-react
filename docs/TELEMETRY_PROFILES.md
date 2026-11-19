# Collector telemetry profiles

`collector/telemetry-to-technique.yml` is the registry for the selectable
collector profiles and the technique-to-event alternatives used by coverage.
Coverage reads only the selected profile, controlled by
`MATEKK_TELEMETRY_PROFILE` (`windows` by default; `linux` and `windows_lab`
are also available). The API container mounts the registry and collector
configuration files read-only.

To select Linux for the API coverage view, set `MATEKK_TELEMETRY_PROFILE=linux`
in the environment used by Docker Compose and recreate the API service. Linux
Fluent Bit itself must run on a Linux host:

```sh
sudo env SIEM_KEY='your-api-key' SIEM_HOST='api-host' SIEM_PORT=8000 bash ./collector/Start-FluentBit-Linux.sh
```

The Windows launcher remains `collector/Start-FluentBit.ps1`; it runs the
Windows profile by default. Windows Event Log access requires an elevated
PowerShell session.

## Windows inputs

The active Windows profile collects:

| Channel | Collected event IDs | Main use / mapped examples |
|---|---|---|
| Security | 4624, 4625, 4648, 4657, 4662, 4663, 4672, 4688, 4697, 4698, 4702, 4719, 4720, 4722, 4728, 4732, 4733, 4756, 4768, 4769, 4771, 4776, 5140, 5145, 1102 | Authentication, directory-service access, process creation, account/group changes, scheduled tasks, audit policy and log clearing. Exact technique/event pairs are listed in the YAML registry. |
| Microsoft-Windows-PowerShell/Operational | 4104 | PowerShell script block logging |
| System | 7045 | Service installation |
| Microsoft-Windows-Sysmon/Operational | Events available in the channel (unfiltered in the primary profile) | Process, network, image-load, process-access, file, registry and DNS events |
| Microsoft-Windows-WMI-Activity/Operational | 5857-5861 | WMI activity |
| Microsoft-Windows-TaskScheduler/Operational | 106, 140, 141, 200, 201 | Task registration, update and execution |
| Microsoft-Windows-Windows Defender/Operational | 1116-1119, 5001, 5007 | Defender detections, actions, protection/configuration changes |

These are collection filters, not proof that local audit policy, Sysmon, or
Defender is enabled. In particular, Security 4657/4663 require corresponding
audit policy/object SACLs, and process command lines in event 4688 require the
Windows process-creation command-line policy. Security 4662 is used by the
DCSync rule and requires Directory Service Access auditing plus suitable
directory-object SACLs on domain controllers; collecting the event alone does
not make it appear. Enable those policies separately where needed. The primary
Windows config does not filter Sysmon event IDs; the Windows lab config applies
a narrower filter.

The credential-access rule batch maps Sysmon process creation (event 1),
network connections (event 3), file creation (event 11), and registry value
changes (event 13), plus Security 4625 failures and 4662 directory-service
access. Linux auditd remains raw text and is used only for the procfs memory
access heuristic when audit policy emits those records. The per-technique event
and field contracts live in `collector/telemetry-to-technique.yml`.

## Linux inputs and limitations

The Linux profile tails `/var/log/auth.log` and `/var/log/secure`, auditd's
`/var/log/audit/audit.log`, cron logs, and common syslog files; it also reads
systemd journal records. Paths absent on a particular distribution simply
produce no records from that input. Run the collector with permission to read
the system logs and create `/var/lib/fluent-bit`.

The collector does not install or enable auditd rules. Auditd must already be
configured to emit the events needed by the host's policy. Fluent Bit forwards
audit records as raw log text; the application does not currently turn audit
`EXECVE` records into normalized process events. The profile therefore does not count auditd
as process-creation telemetry. SSH authentication messages from auth logs are
parsed for their username and source IP; unrelated auth messages remain raw
text.

Shell history collection is intentionally omitted: it is often disabled or
incomplete and can contain credentials and other sensitive user data. No
macOS profile is registered because a supported and tested Unified Log
collector path is not available in this setup.

Coverage's configured telemetry check is based on the selected Fluent Bit
config, mapped event IDs, rule source/platform compatibility, and the field
contract in the registry. It does not claim that events were observed on a
host; the existing warning banner remains applicable. Technique entries may
also declare `telemetry_status` and `telemetry_gaps` when the configured event
is only a partial signal or when required telemetry is absent. Partial entries
remain visible as gaps rather than being counted as fully covered. Generic
sources such as DNS use the collector's configured source types rather than
Windows Event Log event IDs.

## Manual ATT&CK coverage overrides

An admin may mark a technique fully covered from a non-synthetic alert whose
detection rule maps to that technique. An existing false-positive alert is
rejected. For an unreviewed alert, the admin must explicitly confirm it is a
true positive; that feedback and the override reason are persisted and
audited together. This changes the live coverage API/dashboard status but does
not add a test, repair telemetry configuration, or set `attack_validated`;
that field still requires an independently reviewed evaluation run. If the
alert is later reclassified as a false positive, the override no longer counts
as active.
Repository-generated coverage artifacts remain configuration-based; the live
dashboard's CSV and Navigator exports reflect active manual overrides.
