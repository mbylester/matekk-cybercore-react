# Windows Sysmon and Fluent Bit Setup

This guide explains how the Windows event collector works, what changed in
this project, how to run it on this computer, and how to add another Windows
computer. It assumes you are new to SIEM collection and PowerShell.

## What this setup does

Sysmon records selected activity in the Windows Event Log. Fluent Bit reads
those records and sends them to the MATEKK backend. The backend normalizes supported Sysmon events, applies the prototype's
detections, and saves matching alerts to PostgreSQL. Collected events do not
all become alerts, and an alert is a reviewable indicator rather than proof
that an attack occurred.

```mermaid
flowchart LR
    A[Sysmon service] -->|Sysmon Operational event log| B[Fluent Bit winevtlog input]
    C[Windows Application, Setup, PowerShell logs] -->|Windows event channels| D[Fluent Bit winlog input]
    E[Optional FIM and process JSONL files] -->|tail inputs| F[Fluent Bit]
    B --> F
    D --> F
    F -->|HTTP POST with SIEM key| G[FastAPI backend]
    G --> H[Normalize event and run rules]
    H --> I[(PostgreSQL alerts, agents, and cases)]
```

The collector and backend run as separate programs. On one computer, both use
`127.0.0.1`. On a network, the backend must be reachable from each collector
computer, and the collector must be configured with the backend's host name or
IP address.

## Why each part matters

| Part | Why it is important |
| --- | --- |
| Sysmon | Windows does not record every useful security detail in its standard logs. Sysmon adds selected process, file, and other activity to a dedicated event channel. The Sysmon rules determine what evidence exists to collect, so missing rules cannot be fixed later by Fluent Bit. |
| Fluent Bit | The collector reads the selected Windows channels and optional JSONL files, then forwards events to the backend. Its saved offsets help it resume from the prior read position after a restart; its filesystem buffer and retries help ride through temporary backend outages within the configured queue limit. |
| SIEM key | The shared key lets the backend reject ingestion requests that do not have the configured collector credential. Keep it private and identical on the collector and backend. This is machine-to-machine access, not analyst sign-in or role-based authorization. |
| Backend validation and normalization | The backend checks incoming data, maps supported Sysmon events into the application's event types, and runs detection rules. A consistent event shape lets rules and the dashboard interpret different inputs reliably while retaining useful event details. |
| PostgreSQL alert storage | Matching alerts are saved so they remain available to the detection API and can be reviewed after the request finishes or the backend restarts. An accepted event does not necessarily create an alert: only rule-matching events do. |
| Verification metrics and probe | Output counters and input queue state show whether Fluent Bit is sending data and whether it has caught up. A benign file-create probe checks collection and transport; it should not create a security alert. |

Together, these parts turn selected host activity into reviewable detection
evidence. Each has a distinct job: recording, transporting, validating,
detecting, or retaining. A healthy snapshot proves the observed local path was
working at that time; it does not prove every event type is enabled or provide
production-grade identity controls and availability.

## What the current detections mean

The default Fluent Bit config collects `Setup`, `Windows PowerShell`,
`Application`, selected events from the Windows `Security` channel, `System`,
PowerShell Operational, WMI, TaskScheduler, Defender, and the entire Sysmon
`Operational` channel. Security, System, PowerShell Operational, WMI,
TaskScheduler, and Defender inputs are filtered to configured event IDs. The
isolated lab profile uses a narrower Sysmon allowlist (1, 3, 6, 7, 8, 10, 11, 12,
13, 14, 22, 25), the same shared Security allowlist as the primary profile,
PowerShell 4104, System 7045, and CodeIntegrity 3076/3077. Check Windows audit
policies, PowerShell logging policy, collector permissions, and installed
Sysmon configuration; collection cannot recover events the endpoint did not
record.

The normalizer maps supported process, file, logon, PowerShell, account, and
group event IDs to typed event properties. Every normalized record also has a
queryable `fields` dictionary containing flattened field names, canonical
Windows field names where available, and the original structured EventData
payload. `EventID`, `Channel`, hashes, and other fields remain available even
when no detection currently uses them. Source event time is represented as
UTC Unix seconds (`ts`) and UTC ISO-8601 (`event_time`); `ingest_time` records
when the backend normalized the record. Records without source timestamps use
normalization time for the event-time fallback.

| Detection | Required data and logic | Benign explanations and tuning | Severity and evidence |
| --- | --- | --- | --- |
| Office application launches a script-capable child (rule 4101) | Sysmon Event ID 1 with `Image` and `ParentImage`; fires when Word, Excel, PowerPoint, Outlook, OneNote, or Access directly starts `cmd.exe`, `cscript.exe`, `mshta.exe`, PowerShell, or `wscript.exe`. | Office add-ins, approved macros, document conversion, and enterprise automation can do this. Validate publisher/signature, approved parent paths, user, command line, and expected software workflows before tuning. The current rule has no organization-specific allowlist. | Medium heuristic (level 6), not a confirmed attack. The alert evidence includes parent and child images, command lines, user, PIDs, and process GUIDs when available. |
| Nmap execution (rule 5141) | Windows Security process-creation events (4688) or Sysmon Process Create events (1) with `Image` ending in `nmap.exe`; matches every Nmap scan mode without depending on command-line flags. | Approved inventory, vulnerability management, and troubleshooting scans are expected false positives. Review user, parent process, host, target, and change window. Renamed binaries and other scanners are not covered. | Low heuristic (level 3); Nmap execution alone does not establish that a scan was unauthorized. |
| Inbound firewall/WFP scan correlation (rules 5209, 5210, 5211) | Alert-eligible inbound firewall/WFP events with `Direction=RECEIVE`, source IP, destination IP, and destination port. Rule 5209 requires nine distinct destination IPs per source in five minutes; 5210 requires four distinct destination ports in five minutes; 5211 requires five distinct blocked WFP ports in two minutes. | Approved inventory, monitoring, and troubleshooting can match. A threshold match is a scan-like signal, not proof of an attack. Rules depend on target-side/network visibility and successfully forwarded logs. Routine allowed traffic is excluded. | Medium heuristic; source and matched-field/correlation context are shown when available. |
| Suricata network scan signature (rule 5212) | Suricata EVE alert records with a scan signature/category observed on the sensor interface. | Approved scans and sensor tuning can match. Visibility is limited to the capture interface; encrypted or unmonitored paths are not covered. | Medium heuristic; signature and endpoint context are review evidence, not a confirmed attack label. |
| Firewall drop (rule 5023) | Historically matched every firewall `DROP` event. | Individual dropped packets include routine local-network and background noise and do not establish an attack. | Disabled in dev, test, and prod. Firewall/WFP events continue to be ingested and retained for Search (SIEM); existing alerts are not deleted. |
| SAM or NTDS access (rule 5009) | Security Event ID 4688 with `reg.exe` saving the `HKLM\SAM`/`HKEY_LOCAL_MACHINE\SAM` hive, or an explicit `ntds.dit` command-line reference. | Authorized registry export, backup, or forensic work may be expected; validate the executable and approved change context. Generic process arguments containing “sam” are not sufficient. | High-severity heuristic; process creation is an indicator, not proof that credential data was successfully extracted. |
| Linux SSH, sudo, critical-file, and command-line patterns (rules 1001-1003, 2001-2002, 3002, 4001-4004) | Explicit `platform: linux` plus the corresponding log/FIM/process message. | A text pattern alone can be misleading; validate source and event context. Windows collector records are labeled `windows` and do not match these rules. | Existing rule levels; alert evidence is the original event message and any extracted source IP. |

Routine Sysmon file activity no longer creates an alert. The previous
catch-all rule treated every observed file change as a medium-severity alert;
that behavior was noisy and made a benign probe look like a security incident.
The collector's optional process snapshot is sampled every 30 seconds and has
no parent process, so it is inventory data, not a reliable process-start
stream, and cannot satisfy rule 4101.

The backend persists alerts in PostgreSQL. The Alerts page shows rule-matched
detections, not every collected event. Its source tabs distinguish records
with a source IP from those without one; “unknown source” means only that the
event lacked a source IP, not that an attacker has been identified. Alert
details prioritize structured matched fields and correlation context, with
raw event evidence available in a collapsed section. Raw collected events
remain searchable in **Search (SIEM)**. The page loads
`GET /api/alerts`, which formats those persisted detection alerts for the UI;
`GET /api/detection/alerts` returns the backend detection representation.
Dashboard mock/fallback data may appear when the API is unavailable. Neither
the alert description nor its severity is a ground-truth attack label.

## Detection validation

Use an authorized, representative dataset labeled by an analyst or other
trusted review process. Include ordinary administration, software deployment,
known benign Office automation, and relevant security incidents from the
Windows versions and applications in scope. Split evaluation by time, host, or
incident so near-duplicate events do not leak between tuning and evaluation.
Synthetic fixtures validate code behavior only; they do not establish
real-world precision or recall.

Report counts and denominators with each metric:

- **Precision** = confirmed true-positive alerts / all reviewed alerts.
- **Recall** = detected known attack cases / all known attack cases in the
  labeled evaluation set.
- **False-positive rate** = benign events incorrectly alerted / all labeled
  benign events.

Review alert-level outcomes as well as event-level outcomes, because many
duplicate alerts from one incident can make event counts misleading. Preserve
the rule ID, event timestamp, host, source event ID, and evidence needed to
reproduce each label. Do not describe an alert as a confirmed attack unless
investigation establishes that conclusion.

## Beginner glossary

| Term | Meaning here |
| --- | --- |
| Event log/channel | A Windows log, such as `Application` or Sysmon's `Operational` channel. |
| Sysmon | A Windows service that records selected process, network, and file activity. Its XML configuration decides which events are written. |
| Fluent Bit | The collector program. It reads event logs and files, buffers records, and sends them to the backend. |
| Input | A Fluent Bit source. This configuration has inputs for Windows event logs and JSONL files. |
| Output | Where Fluent Bit sends records. Here the output is the backend HTTP endpoint. |
| SIEM key | A shared secret in the HTTP request header. The backend rejects ingestion requests that do not use the configured key. |
| Event vs alert | An event is collected data. An alert is created only when an event matches a backend detection rule. A successful HTTP response may report zero alerts. |
| Offset database | A local SQLite file that remembers how far a Fluent Bit input has read. It is not the event database. Keep it with its collector between restarts. |
| Alert-triggered automation | Disabled by default. Set `ALERT_CREATED_WORKFLOWS_ENABLED=true` only when alert-triggered workflows are explicitly approved; otherwise alerts are stored and surfaced without automatically starting those workflows. |

## Changes in this project and why

| Change | Purpose |
| --- | --- |
| All Windows event inputs use Fluent Bit's `winevtlog` input. | This uses the modern Windows Event Log API. Every input sets `read_existing_events: false`, so a missing offset database starts from new records instead of replaying the whole event log (the legacy `winlog` input re-read history). |
| Sysmon has its own `sysmon.sqlite` offset file. | Its read position is kept separate from the other Windows channels. |
| Windows filter and delivery policy is shared. | `fluent-bit-windows-filters.yaml` owns common normalization/filtering and `fluent-bit-delivery.yaml` owns HTTP delivery, retries, and bounded storage. |
| The primary Sysmon input is unfiltered; the lab input is allowlisted. | The primary profile retains all Sysmon channel records. The lab profile keeps IDs 1, 3, 6, 7, 8, 10, 11, 12, 13, 14, 22, and 25 and adds CodeIntegrity 3076/3077. |
| The temporary `stdout` debug output was removed. | Raw event records no longer flood the collector terminal. Fluent Bit still prints errors and HTTP delivery status. |
| `Start-FluentBit.ps1` sets the repository root and hostname. | File paths and agent identity work consistently when the script is launched from a different folder. |
| The launcher imports `collector\.env`, then `backend\.env`, without replacing existing process variables. | Local configuration has one precedence rule. If no key is configured, the launcher asks for it securely without echoing it. |
| `Setup-WindowsCollector.ps1` and `Restart-FluentBit.ps1` use shared helpers. | Setup applies Sysmon/audit/firewall settings and starts the collector; restart stops an existing process and starts the current configuration hidden. Both require elevation. |
| `SIEM_HOST` and `SIEM_PORT` select the backend address. | They default to `127.0.0.1:8000` and can be set for a different API port or remote backend. |
| JSONL tail inputs use an absolute repository path and a two-second refresh. | New JSONL files in the project data folder are found reliably on Windows. |
| Filesystem buffering and retry settings are enabled. | Fluent Bit can keep and retry records during a temporary backend outage, within the configured 1 GiB queue limit. This is not a guarantee against every kind of data loss or duplication. |
| Runtime SQLite files, generated JSON/JSONL, EVE logs, and collector logs are ignored by Git. | Machine-specific offsets, queue data, sensor output, and probe data are runtime state, not application source. |
| Setup and troubleshooting instructions were expanded. | A new Windows machine needs the right software, matching key, Sysmon rules, collector configuration, and network access. |

The main configuration is [`collector/fluent-bit.yaml`](../collector/fluent-bit.yaml).
Shared policy is in
[`collector/fluent-bit-windows-filters.yaml`](../collector/fluent-bit-windows-filters.yaml)
and [`collector/fluent-bit-delivery.yaml`](../collector/fluent-bit-delivery.yaml).
The launcher is [`collector/Start-FluentBit.ps1`](../collector/Start-FluentBit.ps1);
setup and restart use
[`collector/Setup-WindowsCollector.ps1`](../collector/Setup-WindowsCollector.ps1)
and [`collector/Restart-FluentBit.ps1`](../collector/Restart-FluentBit.ps1).
The Sysmon example configuration is
[`Sysmon/sysmonconfig-export.xml`](../Sysmon/sysmonconfig-export.xml).

## Historical verification before routine file-alert removal

A development probe previously created alert ID `17`, rule `3001`
(`Monitored file changed`), for a benign Downloads file. This confirmed that
one Sysmon Event ID 11 reached the former catch-all rule, but the alert was a
false positive for attack detection. Rule 3001 has since been removed; the
same benign event should now be collected without creating a security alert.

During a later collector snapshot, output metrics showed `errors: 0`,
`retries_failed: 0`, and `dropped_records: 0`. Retry counters are cumulative;
their presence alone does not mean a retry is currently failing. These checks
verify the observed test path, not every Sysmon rule, all Windows versions, or
long-term production reliability.

Latest local check on 2026-10-23 showed 6,208 output records processed,
`errors: 0`, `retries_failed: 0`, and `dropped_records: 0`. The Sysmon input
reported one chunk `up`, zero `down`, and `busy: 0`, indicating that the
pending Sysmon queue was drained at that snapshot. The cumulative counters
showed 19 retries and 8,595 retried records; those values include earlier
retry activity and do not mean records were still failing. This snapshot is
local development evidence, not a production reliability guarantee.

## Requirements

On each Windows endpoint that will collect events:

- Windows PowerShell 5.1 or PowerShell 7.
- Git, to obtain this project and its configuration.
- Sysmon installed and running, with a configuration that enables the events
  you want. Event ID 11 is generated only when the Sysmon `FileCreate` rules
  include the file path.
- Fluent Bit for Windows with the `winevtlog` input plugin. The launcher
  detects the standard installer path and the per-user portable install
  directory, or accepts an explicit `FLUENT_BIT_PATH`.
- Network access to the backend on TCP port 8000 (only required when the
  backend is on another computer).

The backend computer additionally needs Python 3.10 or newer, the packages in
`backend/requirements.txt`, a reachable PostgreSQL database, and a private
`backend/.env` file. See the [Backend Guide](../backend-guide.md) for database
and migration details.

Download Fluent Bit from its
[official Windows installation page](https://docs.fluentbit.io/manual/installation/downloads/windows).
The `winevtlog` input uses the modern Windows Event Log API; see the
[Fluent Bit winevtlog documentation](https://docs.fluentbit.io/manual/4.2/data-pipeline/inputs/windows-event-log-winevtlog).
Download Sysmon only from
[Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

## One-computer setup

These steps use the project folder as the working directory. Replace the path
if you cloned the repository somewhere else.

### 1. Prepare the backend

Open PowerShell in the project root:

```powershell
Set-Location 'C:\path\to\matekk-cybercore-react'
```

Start PostgreSQL and Redis from Docker Compose. Both database ports are bound
to loopback; Redis has append-only persistence:

```powershell
docker compose up -d postgres redis
docker compose ps postgres redis
docker compose exec redis redis-cli ping
docker compose exec postgres pg_isready -U matekk -d cybercore
```

Redis should return `PONG`, and PostgreSQL should report that it accepts
connections. If Docker reports that its engine is unavailable, start Docker
Desktop first; starting its Windows service may require an elevated session.

Create and install the backend environment:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Create `backend\.env` with your PostgreSQL connection and a long private key.
Use the same key for Fluent Bit later:

```dotenv
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:PORT/postgres
SIEM_KEY=put-a-long-random-secret-here
REDIS_EVENT_QUEUE_ENABLED=true
REDIS_URL=redis://127.0.0.1:6379/0
```

Keep this file private and do not commit it. Point `DATABASE_URL` at the local
PostgreSQL service (`postgresql+psycopg://matekk:matekk@127.0.0.1:5433/cybercore`).
Redis queueing requires the Redis
service above and starts the backend's background event worker. To run without
Redis, set `REDIS_EVENT_QUEUE_ENABLED=false`. Apply database migrations:

```powershell
.\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade heads
```

Start the backend in its own PowerShell terminal:

```powershell
Set-Location 'C:\path\to\matekk-cybercore-react'; .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

Keep that window open. In another terminal, check:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8000/health'
```

`/health` confirms that FastAPI is responding and reports dependency status. For
the ingestion pipeline to be ready, check:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8000/ready'
```

This returns HTTP 503 until PostgreSQL and, when Redis queueing is enabled, the
Redis connection and worker are ready. A successful Fluent Bit HTTP response
means the backend accepted the batch; with queueing enabled, confirm persistence
through the normalized-events read endpoint as well.

### 2. Prepare Sysmon

The repository includes the Sysmon executable and an example XML configuration.
Open **Administrator PowerShell** in the project root. If Sysmon is not
installed, install it with the example configuration:

```powershell
& '.\Sysmon\Sysmon64.exe' -accepteula -i '.\Sysmon\sysmonconfig-export.xml'
```

If Sysmon is already installed, update its configuration instead:

```powershell
& '.\Sysmon\Sysmon64.exe' -c '.\Sysmon\sysmonconfig-export.xml'
```

Applying the configuration requires an elevated PowerShell session, even when
the Sysmon service is already running.

Review the XML before applying it on another computer. It selects event types
and paths; it is not a universal policy. The included Event ID 11 rule watches
selected paths, including files whose path contains `\Downloads\`. Sysmon's
configuration determines which file creations are recorded. Microsoft
documents installation and configuration at
[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and
[Sysmon configuration files](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files).

Verify the service and channel:

```powershell
Get-Service Sysmon64
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select-Object LogName, IsEnabled, RecordCount
```

If the service is named `Sysmon` instead of `Sysmon64`, check `Get-Service
Sysmon*`. Windows Event Viewer should also show the channel under **Applications
and Services Logs > Microsoft > Windows > Sysmon > Operational**.

### Enable target-host firewall and WFP logs for outside scans

Run the checked-in script in **Administrator PowerShell** on the Windows host
being scanned:

```powershell
powershell -ExecutionPolicy Bypass -File .\collector\Enable-NetworkScanTelemetry.ps1
powershell -ExecutionPolicy Bypass -File .\collector\Restart-FluentBit.ps1
```

It enables Filtering Platform Connection failure auditing (Security 5157),
Filtering Platform Packet Drop auditing, and Defender Firewall allowed/blocked
logging. It does not open ports or change firewall allow/block rules. Security
5156 connection-success auditing is optional because it can be extremely high
volume; add `-EnableWfpConnectionSuccess` only on an isolated lab/diagnostic host
or with downstream filtering:

```powershell
powershell -ExecutionPolicy Bypass -File .\collector\Enable-NetworkScanTelemetry.ps1 -EnableWfpConnectionSuccess
```

The collector parses `pfirewall.log` and Security 5156/5157. Rules 5209 and 5210
need nine distinct destination IPs or four distinct destination ports from one
source within five minutes; rule 5211 needs five distinct blocked WFP ports
within two minutes. Routine allowed/benign endpoint traffic remains searchable
but is not alert-eligible and does not feed scan correlations.

This only sees traffic that reaches the Windows host. If an internet router or
upstream firewall blocks a scan before forwarding it, collect logs from that
network device or mirror traffic to Suricata/Zeek. A scan threshold is a signal
to investigate, not proof of malicious activity.

### 3. Install and start Fluent Bit

Install Fluent Bit from the official Windows downloads page. The ZIP package
can be extracted without machine-wide installation; the launcher searches
under `%LOCALAPPDATA%\Matekk\fluent-bit-*`. For another location, set
`FLUENT_BIT_PATH` to the full path of `fluent-bit.exe`.

```text
C:\Users\<you>\AppData\Local\Matekk\fluent-bit-<version>\<package>\bin\fluent-bit.exe
```

In a third **Administrator PowerShell** terminal, start the collector. Event
log channel permissions can prevent a regular user process from reading
Sysmon's Operational or the Security channel. For this workstation, the API is
published on port `8001`; the launcher defaults to `8000` on other setups. The
collector stays in the foreground:

```powershell
Set-Location 'C:\path\to\matekk-cybercore-react'
$env:SIEM_PORT = '8001'
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\collector\Start-FluentBit.ps1
```

When run from the backend checkout, the launcher imports `collector\.env` and
then `backend\.env`; existing process variables win. On a collector-only
computer without a configured key, it asks through a secure prompt. Leave the
Fluent Bit terminal open. If the script is blocked, `-ExecutionPolicy Bypass`
applies only to that launched PowerShell process; it does not change the
computer's policy.

For automated endpoint preparation, run
`.\collector\Setup-WindowsCollector.ps1` from an elevated PowerShell terminal. It
applies the bundled Sysmon configuration, enables the required audit settings
and command-line capture, configures firewall logging, and starts Fluent Bit in
the foreground. To replace an already running collector after a configuration
change, run `.\collector\Restart-FluentBit.ps1` from an elevated terminal; it
starts the current configuration as a hidden background process and checks
loopback health.

### Verify Nmap process collection and detection

Rule 5141 detects the launch of `nmap.exe` on the monitored Windows endpoint;
it does not inspect scan packets. Running Nmap only on a phone will not produce
this endpoint process event on Windows. The rule does not require firewall
logging. For target-side scan visibility, use firewall/WFP telemetry and rules
5209/5210/5211, or Suricata scan signatures for rule 5212; a scan threshold is
not proof of malicious intent. Rule 5023's per-drop alerts are disabled. Raw
firewall/WFP records remain searchable, while routine allowed traffic is marked
not alert-eligible and excluded from scan correlations.

Either Windows Security Event ID 4688 or Sysmon Event ID 1 can supply the
process-start event. To enable Security process-creation auditing, run this
once in **Administrator
PowerShell**; it does not enable command-line capture:

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /get /subcategory:"Process Creation"
```

Confirm the API is ready, then start Fluent Bit using the command above and
leave it running:

```powershell
Invoke-RestMethod 'http://localhost:8001/ready'
```

In another PowerShell window, run this lightweight scan against this computer
only:

```powershell
& 'C:\Program Files (x86)\Nmap\nmap.exe' -n -F -T2 127.0.0.1
```

Verify Windows recorded the Nmap process launch in Security:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
    StartTime = (Get-Date).AddMinutes(-5)
} -MaxEvents 50 | Where-Object Message -Match 'nmap\.exe' |
    Select-Object TimeCreated, Id, Message
```

Or, if using Sysmon, check its process-create event:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddMinutes(-5)
} -MaxEvents 50 | Where-Object Message -Match 'nmap\.exe' |
    Select-Object TimeCreated, Id, Message
```

Both `Get-WinEvent` checks may require **Administrator PowerShell**. If neither
returns an event, check that process auditing is enabled or that Sysmon is
running and configured to record process creation. In the Fluent Bit window,
look for successful HTTP delivery; its loopback health and metrics endpoints
can also be checked locally:

```powershell
Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/health'
(Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/metrics').output.'http.0' |
    Format-List
```

The event must be recorded, read by Fluent Bit, and accepted by the API before
rule 5141 can alert. A successful scan by itself does not prove event delivery.
The low-severity alert may take a few seconds to appear in the application.
No inbound firewall rule is needed for this localhost-only test.

### 4. Verify a benign file-create event

Create a new test file in Downloads while Fluent Bit is running:

```powershell
$probe = Join-Path $env:USERPROFILE ("Downloads\fluentbit-sysmon-probe-" + [guid]::NewGuid().ToString('N') + '.txt')
Set-Content -LiteralPath $probe -Value 'benign Fluent Bit Sysmon test'
$probe
```

The file path must be covered by the active Sysmon `FileCreate` rules. Confirm
that Windows recorded Event ID 11:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 11; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 10 | Select-Object TimeCreated, Id, Message
```

The benign file creation is not expected to create an alert. Instead, confirm
that the Sysmon input and Fluent Bit HTTP output show successful collection
and delivery. The backend reports alerts, not a durable count of all accepted
events, so absence of an alert does not by itself prove delivery.

```powershell
(Invoke-RestMethod 'http://127.0.0.1:8000/api/detection/alerts?limit=100').value | Where-Object { $_.log -like "*$([IO.Path]::GetFileName($probe))*" }
```

An empty result is expected for ordinary file creation. An HTTP `200` from
Fluent Bit confirms that the ingestion endpoint accepted the batch, not that
the event was suspicious or should have raised an alert.

## Set up additional Windows computers

There are two roles: the **backend server** receives events, and each
**collector endpoint** reads its own Windows logs. The backend can run on one
trusted server while several endpoints run Fluent Bit.

### Backend server

1. Clone the project and complete the backend setup above.
2. Configure `backend\.env` with the database URL and a long random
   `SIEM_KEY`.
3. Start Uvicorn so it listens on the server's network interfaces:

   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000
   ```

4. Allow inbound TCP port 8000 in Windows Firewall only from the trusted
   collector computers or private subnet. Confirm the backend health endpoint
   works locally and from an allowed endpoint.

The `0.0.0.0` option makes the development server listen on all network
interfaces. Restrict access with the firewall. This prototype uses plain HTTP;
do not send the SIEM key over the public Internet or an untrusted network. For
deployment beyond a trusted lab, put the API behind HTTPS and complete
production Keycloak/RBAC and audit hardening. Analyst/detection read endpoints
already require Keycloak analyst/admin tokens; ingestion remains machine-key
protected.

### Each collector endpoint

1. Install Git, Sysmon, and Fluent Bit on the endpoint.
2. Clone or copy the project so the endpoint has `collector/` and
   `Sysmon/sysmonconfig-export.xml`. Do not copy another computer's active
   Fluent Bit SQLite databases or storage queue.
3. Open **Administrator PowerShell** in the new clone and set the backend host
   before setup. Use a DNS name or private IP, without `http://` and without
   the port:

   ```powershell
   $env:SIEM_HOST = 'siem-server.example.lan'
   $env:SIEM_PORT = '8000'
   powershell -ExecutionPolicy Bypass -File '.\collector\Setup-WindowsCollector.ps1'
   ```

   Setup applies Sysmon and Windows audit policies, including File Share and
   Detailed File Share auditing (Security events 5140 and 5145), then starts
   Fluent Bit. These audit events can increase Security log volume. When the
   backend is on the same computer, leave `SIEM_HOST` unset; it defaults to
   `127.0.0.1`. Set `SIEM_PORT` to the port published by the backend.
4. Enter the backend's `SIEM_KEY` at the secure prompt. Do not place the key in
   the YAML file, source control, a screenshot, or a command copied into chat.
5. Keep the collector terminal open and confirm its output reports successful
   delivery to the configured backend. Repeat the benign probe test. The event
   should be collected without an alert; use Fluent Bit input/output metrics
   and backend request logs to confirm delivery. Alerts are reserved for
   configured detection matches.

Each collector needs its own local offset databases and `collector\storage`
directory. Keep them between restarts on the same endpoint. Do not share these
files between endpoints. The Windows event deduplication cache is bounded and
in memory, so it reduces duplicate channel/record-number delivery only while the
process is running; it is not durable or exactly-once. If the repository already
contains historical SQLite files, remove those files from a **new endpoint clone
before its first collector start only**; never delete active offset databases or
storage on a machine that is already collecting, because it can cause rereads,
duplicates, or loss of queued records.

## Read health and delivery counters

The Fluent Bit HTTP server listens only on the collector computer's loopback
interface at port 2020. Run these commands on that computer:

```powershell
Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/health'
(Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/metrics').input | ConvertTo-Json -Depth 5
(Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/metrics').output.'http.0' | Format-List
(Invoke-RestMethod 'http://127.0.0.1:2020/api/v1/storage').storage_layer.chunks | Format-List
```

Counters such as `proc_records`, `retries`, and `retried_records` are
cumulative since startup. `errors`, `retries_failed`, and `dropped_records`
should stay at zero during a healthy run. A nonzero `retries` value records
past retry activity; it does not, by itself, mean records are still failing.
`fs_chunks_up` counts chunks in memory that are also on disk; a nonzero value
can be normal and is not a pending-record count. `fs_chunks_down` counts chunks
that are only on disk. Use each input's `busy` chunk count, the HTTP output
failures/drops, and backend responses together. Use the backend alert query
above to verify a particular event. See the official
[Fluent Bit storage metrics definitions](https://docs.fluentbit.io/manual/4.2/administration/monitoring).

## Common problems

| What you see | What it usually means | What to check |
| --- | --- | --- |
| `winevtlog` is an unknown input | The Fluent Bit build may not include the plugin, or the configuration was not saved. | Install the official Windows build and check startup output for configuration errors. |
| No Sysmon Event ID 11 appears | The file path may not match the active Sysmon rule, or Sysmon may not be installed/running. | Check `Get-Service Sysmon64`, the Operational channel, and the active `FileCreate` rules. |
| `http_do=-1` or connection refused | Fluent Bit cannot connect to the backend. | Check API liveness at `/health`, dependency readiness at `/ready`, `SIEM_HOST`, `SIEM_PORT`, routing, and firewall rules. |
| HTTP `422 Unprocessable Content` | The request body failed API validation; oversized Fluent Bit chunks previously exceeded the API's 500-record batch limit. | The API now accepts up to 5,000 records per request and processes them in slices of 500. If 422 continues, inspect the response detail for the invalid record field. |
| HTTP `401` | The collector key does not match the backend key. | Restart the backend after changing `backend\.env`; enter the matching key in Fluent Bit. |
| HTTP `200`, `alerts: 0` | The batch was accepted, but none of its records matched a rule. | This is normal for benign or generic events. Check the specific alert list for the probe. |
| JSONL records do not appear | The producer path, file pattern, or tail offset may be wrong. | Check `MATEKK_ROOT`, `collector\data`, the input metrics, and the tail database. |
| PowerShell says scripts are disabled | Execution policy blocked the launcher. | Use the documented `powershell -ExecutionPolicy Bypass -File ...` command. It is process-scoped. |

For backend, API, database, buffering, and recovery details, see the
[Backend Guide](../backend-guide.md). Fluent Bit's local SQLite files and
filesystem queue are part of recovery state, not disposable temporary files.
