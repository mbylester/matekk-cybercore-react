# Lab Progress - 2026-11-24

> **Correction (2026-11-27):** This is a historical lab snapshot. Current
> Windows and Linux collection uses shared
> `collector/fluent-bit-windows-filters.yaml` and
> `collector/fluent-bit-delivery.yaml`; Linux has its own
> `collector/fluent-bit-linux.yaml` profile. Scan rules `5211` and `5212` now
> live under `backend/app/rules/sigma/discovery/`. Collector environment
> precedence is `collector/.env`, then `backend/.env`, with existing process
> variables winning. Suricata EVE JSON under `collector/data/` is ignored
> runtime data, not a tracked fixture. Windows and the optional Linux Docker
> sensor tail `*eve.json`, including the Docker sensor's
> `collector/data/eve.json`. Use the current
> [Windows setup guide](WINDOWS_SYSMON_FLUENT_BIT_SETUP.md),
> [telemetry profiles](TELEMETRY_PROFILES.md), and
> [network inventory](WINDOWS_NETWORK_INVENTORY.md) for operation.

## Purpose

Capture today's CyberCore lab work so we can resume Atomic Red Team validation tomorrow. This covers local stack validation, WFP/Suricata network-scan telemetry, detection/rule updates, and the remaining Atomic Red Team catalog cases.

## Safety / Validation Rules

- Run Atomic Red Team only in an authorized, isolated lab. Review the exact test definition before execution (`-ShowDetails` / `-CheckPrereqs`).
- Do not run destructive tests, tests that contact external systems, or tests that affect non-lab hosts.
- A single positive detection is recorded as `live_single_run_detected`, `attack_validated=false` per `backend/lab/README.md`. No case becomes attack-validated until the positive case fires the expected rule, benign controls stay quiet, and sufficient repeated labeled data meets the stated threshold.
- Elevated work (Sysmon, Fluent Bit, Defender exclusions, audit policy, Suricata install/service) must be run by the user in an elevated PowerShell session.

## Environment Snapshot

| Component | State / Notes |
|---|---|
| Frontend | `http://localhost:5173` |
| API | `http://localhost:8001/health`, `/ready` |
| Keycloak | `http://localhost:8081` |
| OpenSearch | `http://localhost:9200` |
| PostgreSQL | `127.0.0.1:5433` |
| Redis | healthy |
| SeaweedFS | `http://localhost:8333` |
| Fluent Bit metrics | `127.0.0.1:2020` |
| Suricata (Windows) | 8.0.8 running manually in a user terminal; **not installed as a Windows service**. Closing the terminal stops capture. |
| Suricata interface | `\Device\NPF_{8DE176E9-38C4-45E7-B4B5-67D28594E304}` (MERCUSYS Wireless USB Adapter / Wi-Fi) |
| Suricata EVE output | `collector\data\suricata-eve.json` (tailed by Fluent Bit) |
| Suricata rules | ET Open rules manually copied/downloaded; `suricata-update` on Windows hit temp permission errors, manual extraction/copy was used as fallback. |
| WFP auditing | Filtering Platform Connection failure=enabled, success=disabled; Packet Drop failure=enabled. 5156 success intentionally disabled due to volume. |

## Changes Made Today

### 1. Network scan telemetry (Windows WFP)

- Added `collector/Enable-NetworkScanTelemetry.ps1` (elevated) to enable:
  - Filtering Platform Connection auditing (5157 failure by default; 5156 success optional/off by default due volume).
  - Filtering Platform Packet Drop failure auditing.
  - Windows Defender Firewall logging (`pfirewall.log`) for Domain/Private/Public profiles.
- Script fixes during validation: `%SystemRoot%`/path handling and profile logging args.
- Fluent Bit allowlist updated to forward Security `5156,5157` in `collector/fluent-bit.yaml` and `collector/fluent-bit-windows-lab.yaml`.
- Normalization aliases added in `backend/app/ingestion/normalization.py` for Windows address/port field variants (`Source Address`, `Destination Address`, `Source Port`, `Destination Port`, `Application Name`, etc.) so WFP events map to canonical `SourceIp`/`DestinationIp`/`SourcePort`/`DestinationPort`.

### 2. WFP blocked-port scan detection (Rule 5211)

- Added Sigma rule `backend/app/rules/sigma/reconnaissance/5211_wfp_blocked_port_scan.yml`.
  - Rule ID: `5211`
  - MITRE: `T1046 Network Service Discovery`
  - Selection: Security `EventID=5157`, `SourceIp`, `DestinationPort`
  - Correlation: distinct `DestinationPort` by `SourceIp`, count `5`, timeframe `2m`
  - Confidence: medium (blocked-port spread is a strong signal; intent/authorization unknown)
- Validation: 5211 alerts observed after WFP auditing/Fluent Bit forwarding (examples previously observed: alerts 442, 444, source `192.168.254.254` depending on scan source/profile behavior).

### 3. Suricata-on-Windows scan detection path

- Added `collector/suricata-eve.yaml` as an EVE output snippet/reference:
  - `eve-log` enabled, regular file, `filename: collector/data/suricata-eve.json`, `community-id: true`
  - Types: `alert`, `dns` (query/answer), `http` (extended), `tls` (extended), `flow`, `stats`.
- Added `collector/Install-SuricataWindows.ps1` (elevated): checks Npcap, downloads Suricata MSI (default 8.0.8), installs via `msiexec`.
- Added `collector/Configure-SuricataWindows.ps1` (elevated): backs up `suricata.yaml`, best-effort patches `eve-log` filename/enabled/types and optional interface. Manual checks still recommended.
- Updated `collector/parsers/suricata_dns.lua`:
  - Normalizes Suricata `dns` events as before (`source_type=dns`, `EventData.QueryName`).
  - Normalizes Suricata `alert` events into `EventData` (`SourceIp`, `DestinationIp`, ports, proto, `AlertSignature`, `AlertCategory`, `AlertSeverity`, `AlertAction`, `AlertSignatureId`) with `source_type=suricata_alert`.
  - Normalizes Suricata `flow` events with `source_type=suricata_flow`.
- Updated `collector/fluent-bit.yaml`:
  - Suricata tail input now forwards `event_type` regex `^(dns|alert)$` (flow can be added later; high volume).
  - Suricata tail db renamed to `suricata-eve.sqlite`.
  - Removed hardcoded `source_type dns` record modifier; Lua sets source type.
- Updated `backend/app/ingestion/normalization.py` to preserve `suricata_alert` and `suricata_flow` as generic source types (not coerced to `log`).
- Added Sigma rule `backend/app/rules/sigma/reconnaissance/5212_suricata_network_scan_alert.yml`.
  - Rule ID: `5212`
  - MITRE: `T1046 Network Service Discovery`
  - Logsource: `product: generic, service: firewall, category: network_connection`
  - Detection: `AlertSignature` contains scan/Nmap/masscan/ZMap/Reconnaissance, or `AlertCategory` contains Scan/Reconnaissance/Attempted Information Leak.
  - Confidence: medium; exclude approved scanner IPs.
- Docker optional profile: `docker-compose.yml` adds `suricata` service under `network-sensor` profile (Linux/host-network oriented; Windows Docker Desktop capture is limited).

### 4. Fluent Bit / Windows collector reliability fixes

- Added `collector/lua/dedupe_windows_events.lua`: drops repeated Windows records by `Channel:RecordNumber` (or `EventRecordID`/`RecordId`), bounded in-memory cache (`max_entries=100000`).
- `collector/fluent-bit.yaml` and `collector/fluent-bit-windows-lab.yaml`:
  - `type_converter` converts `EventID` int to string before grep filters.
  - Lua dedupe filter on `windows.*`.
  - Security allowlist includes 5156/5157.
- Added `collector/Restart-FluentBit.ps1` (elevated, `#Requires -RunAsAdministrator`): loads `collector/.env`, sets `MATEKK_ROOT`, restarts Fluent Bit, checks metrics endpoint.

### 5. Sysmon / Validation UI / lab prep

- `Sysmon/sysmonconfig-export.xml`: added `ProcessAccess` include for `TargetImage end with lsass.exe` (T1003.001 LSASS access; rule 4303 filters on `GrantedAccess`). Config was validated/reloaded by user via `Prepare-AtomicLab.ps1`.
- `frontend/src/pages/ValidationCenter.jsx`: added missing MUI `Tooltip` import; frontend rebuilt.
- New lab helper scripts present: `collector/Install-AtomicRedTeam.ps1`, `collector/Prepare-AtomicLab.ps1`, `collector/Setup-WindowsCollector.ps1`.
- Atomic Red Team installed via `collector/Install-AtomicRedTeam.ps1` (`Invoke-AtomicTest 2.1.0`, 354 technique folders). No Atomic tests executed by installer.

### 6. Runtime data / git hygiene note

- `collector/data/suricata-eve.json` is modified and can become large/noisy runtime data. Avoid committing raw EVE captures unless intentionally used as a small fixture; consider adding/confirming ignore rules before pushing.

## Validation Evidence (Today)

| Area | Evidence | Status |
|---|---|---|
| Stack health | Frontend/API/Keycloak/OpenSearch/Postgres/Redis/SeaweedFS running; API health/ready OK | OK |
| AbuseIPDB | `ABUSEIPDB_API_KEY present=True, len=80` after API recreate | OK |
| ValidationCenter UI | Missing MUI `Tooltip` import fixed; frontend rebuilt | OK |
| Sysmon prep | Sysmon v15.22 config validated/reloaded by user; audit settings OK | OK |
| Fluent Bit | Restarted after config/lua changes; metrics endpoint reachable after restart | OK |
| WFP rule 5211 | Alerts observed (e.g. 442, 444) for WFP 5157 blocked-port sweep | Live signal observed |
| Suricata EVE | `collector\data\suricata-eve.json` received `event_type":"alert"` (e.g. ET INFO Microsoft Connection Test, then scan alerts after noisy Nmap) | OK |
| Suricata rule 5212 | User confirmed scan alerts worked after Fluent Bit restart and noisy Nmap scan | Live signal observed |

## Rebuild / Restart Commands

Run from repo root unless noted.

```powershell
# API env change only (no image rebuild)
docker compose --profile identity up -d --no-deps --force-recreate api

# Backend code/rule change requiring image rebuild
docker compose --profile identity up -d --build --no-deps api

# Frontend rebuild
docker compose --profile identity up -d --build --no-deps frontend

# Fluent Bit restart (elevated PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File .\collector\Restart-FluentBit.ps1
```

Suricata (manual, current lab state; not a service):

```powershell
# Stop running Suricata: Ctrl+C in its terminal
# Start Suricata (quote interface because of braces)
& "C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i '\Device\NPF_{8DE176E9-38C4-45E7-B4B5-67D28594E304}' -l "C:\Program Files\Suricata\log"
```

After scan:

```powershell
Get-Content .\collector\data\suricata-eve.json -Tail 20 | Select-String '"event_type":"alert"'
docker compose exec -T postgres psql -U matekk -d cybercore -c "SELECT id,ts,rule_id,hostname,source_ip,description FROM alerts WHERE rule_id IN (5211,5212) ORDER BY id DESC LIMIT 10;"
```

## Remaining Atomic Red Team Tests

Source: `backend/lab/test_case_catalog.json` (schema v1, `status=partial_live_evidence_not_attack_validated`, `attack_validated=false` for all cases).

| Technique | Title | Status | Expected Sources | Expected Event IDs | Expected Rule IDs | Atomic Ref / GUID | Notes / Prereqs |
|---|---|---:|---|---|---:|---|---|
| T1070.001 | Clear Windows event logs | `fixture_only` | Windows Security | 1102 | 4306 | T1070.001 / null | Do not execute destructive log-clear in shared lab without snapshot/approval. Keep fixture-only unless explicitly approved and isolated. |
| T1003.001 | LSASS memory access / credential dumping | `planned` | Sysmon | 10 | 4303 | T1003.001 / null | **Before execution**, independently verify Sysmon emits EID 10 for LSASS access and rule 4303 fields match (`TargetImage` endswith `lsass.exe`, suspicious `GrantedAccess`). Sysmon config now includes LSASS ProcessAccess include; reload/confirm. |
| T1059.001 | PowerShell execution | `planned` | Windows PowerShell / Sysmon | 4104 / 1 | 4301, 4311 | T1059.001 / null | Review exact Atomic test; ensure PowerShell Script Block Logging/Sysmon process creation are active. Expect noisy benign PowerShell; use isolated host and clear expectations. |
| T1218 | Signed binary proxy execution | `planned` | Sysmon | 1 | 4308 | T1218 / null | Review exact sub-technique/test selected by operator; rule 4308 covers signed-binary proxy execution patterns. Confirm command line/image fields captured. |
| T1110.001 | Brute force / password guessing | `blocked` | Linux auth / sshd | sshd auth failure | 4302 | T1110.001 / null | **Blocked**: current Fluent Bit config is Windows-only; Linux auth/sshd telemetry is not covered. Needs Linux auth source/collector profile and normalization path before realistic validation. |
| T1053.005 | Scheduled task | `live_single_run_detected` | Windows Security / Sysmon | 4698 / 1 | 4305 | T1053.005 / `e16b3b75-dc9e-4cde-a23d-dfa2d0507b3b` | Already detected once (alert 160, RN 55022). Cleanup: remove `spawn` scheduled task. Not attack-validated. |
| T1543.003 | Windows service install | `live_single_run_detected` | Windows System / Security | 7045 / 4697 | 4304 | T1543.003 / `003f466a-6010-4b15-803a-cbb478a314d7` | Already detected once (alert 167, RN 3795). Not attack-validated. |
| T1136.001 | Local account creation | `live_single_run_detected` | Windows Security | 4720 | 4201 | T1136.001 / `6657864e-0323-4206-9344-ac9cd7265a4f` | Detected after parser fix (alert 187, RN 62389). Cleanup: delete `art-test` user / remove from Administrators. Not attack-validated. |
| T1098.007 | Account manipulation (validated via 4732) | `live_single_run_detected` | Windows Security | 4732 / 4728 / 4756 | 4202 | T1098.007 / `fedc87ab-3e43-42a4-a3c1-15f7cb7fdc22` | Detected via T1078.003/4732 behavior (alert 217, RN 67847) after parser fix. Cleanup: remove `art-test` from Administrators, delete user. Not attack-validated. |

## Tomorrow's Execution Checklist

For each remaining **planned** case (T1003.001, T1059.001, T1218):

1. Confirm lab is isolated/snapshotted and required telemetry is active.
2. Review exact Atomic test: `Invoke-AtomicTest <TID> -TestGuids <GUID-or-selected> -ShowDetails`; check prereqs with `-CheckPrereqs`.
3. Run only the approved test. Record start time, host, test GUID, command/arguments as reviewed, and expected rule/event IDs.
4. Wait ~45s for ingest/detection; verify in API/DB/UI:
   ```powershell
   docker compose exec -T postgres psql -U matekk -d cybercore -c "SELECT id,ts,rule_id,level,hostname,source_ip,description FROM alerts ORDER BY id DESC LIMIT 15;"
   ```
5. Run cleanup (`Invoke-AtomicTest <TID> -TestGuids ... -Cleanup`) and verify artifacts removed.
6. Update `backend/lab/test_case_catalog.json`: set `validation_status` appropriately (`live_single_run_detected` if single positive), add evidence note/timestamp fields as used by project convention, keep `attack_validated=false` unless full validation protocol is satisfied.
7. Do **not** mark `attack_validated=true` from a single positive run.

## Pending Cleanup (User Confirmation Needed)

Previous Atomic runs left possible host artifacts. Confirm in elevated PowerShell:

```powershell
# T1053.005 scheduled task
schtasks /Query /TN spawn
schtasks /Delete /TN spawn /F

# T1136.001/T1098.007 local user
net localgroup administrators art-test /delete
net user art-test /delete

# Verify absence
schtasks /Query /TN spawn
net user art-test
```

## Known Issues / Caveats

- **Suricata not a service**: currently manual foreground process. Closing terminal stops capture. If needed, install as Windows service with Suricata's supported service install flow and verify config/interface/EVE path.
- **Suricata rule management on Windows**: `suricata-update` had temp-file permission issues; ET Open rules were manually downloaded/extracted/copied. Revisit rule update process before relying on it operationally.
- **EVE file growth**: `collector/data/suricata-eve.json` can grow quickly with flow/http/tls/stats enabled. Rotate/truncate for lab runs as needed; avoid committing large captures.
- **5156 volume**: WFP connection success (5156) is disabled by default. Enable only on isolated diagnostic hosts with downstream filtering.
- **Rule 5211 source interpretation**: WFP 5157 may attribute to gateway/NAT or observed packet source depending on traffic path; confirm scan source IP and network topology when interpreting alerts.
- **T1110.001 blocked**: no Linux auth/sshd telemetry in current Fluent Bit Windows-focused config.
- **Attack validation count**: remains **zero**. All live Atomic detections are single-run evidence only.
- **Git working tree**: contains uncommitted changes; review before commit/push. Do not commit secrets or large runtime EVE data unintentionally.
