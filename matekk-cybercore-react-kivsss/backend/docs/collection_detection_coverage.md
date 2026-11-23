# Collection Technique Coverage

## Summary

| Technique | Telemetry status | Rule count | Confidence | Remaining gap |
| --- | --- | ---: | --- | --- |
| T1005 Data from Local System | Partial | 1 | Low | Security 4663 and scoped file-system SACLs are not observed or verified. |
| T1025 Data from Removable Media | Partial | 1 | Low | Drive-letter reads do not identify removable devices; no 4663/6416 observed. |
| T1039 Data from Network Shared Drive | Partial | 1 | Low | 5145 auditing is not observed; event is account/share-level, not process-level. |
| T1056 Input Capture | Partial | 1 parent + 4 children | Low | 4104 is filtered but unseen; compiled/API behavior needs EDR. |
| T1056.001 Keylogging | Partial | 1 | Low | Script-only API-name heuristic; no API invocation telemetry. |
| T1056.002 GUI Input Capture | Partial | 1 | Low | Script-only UI API and output heuristic; native UI and screenshot capture are blind. |
| T1056.003 Web Portal Capture | No | 1 | Low | No browser/form telemetry; TLS hides submitted content. |
| T1056.004 Credential API Hooking | No | 1 | Low | No EDR API-call, memory, or hook telemetry. |
| T1074 Data Staged | Partial | 1 parent | Low | Sysmon 11 sees writes, not preceding reads or staging intent. |
| T1074.001 Local Data Staging | Partial | 1 | Low | No read-then-stage correlation; Sysmon 11 is file creation only. |

## Environment Assessment

Observed in CyberCore: Sysmon process-create Event 1 and file-create Event 11 are present. The queried event inventory had no Security 4663, 5145, or 6416, no PowerShell 4104, and no Sysmon 10. A non-elevated `auditpol /get` was denied, so host audit policy could not be verified. The Fluent Bit filters now accept 4663, 5145, and 6416, but that does not enable Windows auditing or SACLs.

CyberCore's native query examples below use PostgreSQL over `ingested_events.normalized_event` (JSONB). They are triage equivalents; the Sigma files are the runtime rules. All event-field names must be checked against raw `EventData` from the target Windows build before raising confidence.

Enable these policies from an elevated shell or domain GPO, then verify with `auditpol /get`:

```powershell
auditpol /set /subcategory:"File System" /success:enable
auditpol /set /subcategory:"File Share" /success:enable
auditpol /set /subcategory:"Detailed File Share" /success:enable
auditpol /set /subcategory:"Plug and Play Events" /success:enable
```

For 4663, add success-audit SACLs to only the user-data directories in scope; enabling the subcategory alone does not produce file events. For PowerShell 4104, enable **Turn on PowerShell Script Block Logging** via GPO at `Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell`; the Fluent Bit profile already filters Event ID 4104. Do not enable PowerShell invocation logging unless its additional volume and privacy impact are accepted.

## T1005: Data from Local System

**Telemetry:** Partial. Required: Security 4663 with `ObjectType`, `ObjectName`, `AccessMask`, and `ProcessName`. Event 4663 is not currently observed. Enable Audit File System success and apply success-audit SACLs to selected Documents/Desktop/Downloads/AppData roots. The process must have permission to read the Security log; Fluent Bit now accepts 4663.

**Rule:** 5501, “Repeated Reads of User Documents by One Process,” `backend/app/rules/sigma/collection/5501_bulk_local_data_reads.yml`; `attack.t1005`; Windows Security audit, Event ID 4663. It correlates 60 `AccessMask=0x1` reads in five minutes by `ProcessName` from selected user-data paths. Medium alert level, low confidence. False positives include backup/indexing, search, antivirus, synchronization, e-discovery, password managers, and RMM tools; tune by signed process, path, host role, and baseline.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ProcessName' AS process_name,
       normalized_event->'fields'->>'ObjectName' AS object_name
FROM ingested_events
WHERE normalized_event->>'event_id' = '4663'
  AND normalized_event->'fields'->>'ObjectType' = 'File'
  AND normalized_event->'fields'->>'AccessMask' = '0x1'
  AND normalized_event->'fields'->>'ObjectName' ~* E'^[A-Z]:\\\\Users\\\\[^\\\\]+\\\\(Documents|Desktop|Downloads|AppData\\\\Roaming)\\\\'
  AND received_at > now() - interval '5 minutes';
```

**Safe validation:** Synthetic fixtures `collection.5501.positive` and `.negative` test 4663 read versus write. The runtime threshold test is 60 matching records in five minutes; expected alert `5501`, with `ProcessName`, `ObjectName`, and `AccessMask` evidence. No file reads are performed by the test.

**Blind spots:** Low-and-slow reads, other directories, API reads not audited by SACLs, or audit-policy tampering. Compensate with scoped SACL coverage, EDR file-read telemetry, and DLP/data-access monitoring.

## T1025: Data from Removable Media

**Telemetry:** Partial. Required: Security 4663 (`ObjectName`, `AccessMask`, `ProcessName`) plus Security 6416 device-recognition telemetry. Neither is currently observed. Enable Audit File System success and scoped SACLs, Audit PNP Activity success, and collect 6416. Event 6416 does not by itself map a device to a drive letter; verify the provider's raw fields and deploy endpoint device/volume inventory if that mapping is needed.

**Rule:** 5502, “Repeated Reads from a Non-System Volume,” `backend/app/rules/sigma/collection/5502_reads_from_non_system_volume.yml`; `attack.t1025`; Windows Security audit, Event ID 4663. It correlates 30 reads in five minutes by process from D: through Z:. Medium alert level, low confidence. It deliberately detects a non-system-volume candidate, not confirmed removable media. False positives include fixed data disks, backup agents, antivirus, indexers, password managers, accessibility tools, and RMM.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ProcessName' AS process_name,
       normalized_event->'fields'->>'ObjectName' AS object_name,
       normalized_event->'fields'->>'AccessMask' AS access_mask
FROM ingested_events
WHERE normalized_event->>'event_id' = '4663'
  AND normalized_event->'fields'->>'AccessMask' = '0x1'
  AND normalized_event->'fields'->>'ObjectName' ~* E'^[D-Z]:\\\\'
  AND received_at > now() - interval '5 minutes';
```

**Safe validation:** Fixtures `collection.5502.positive` and `.negative` verify E: read versus C: read. Four? No: the runtime threshold is 30 events per process in five minutes; expected alert `5502`. A separate 6416 device event should be collected and reviewed to validate the USB/device-to-volume association; no media is accessed by the fixture.

**Blind spots:** MTP, volume-GUID paths, fixed disks assigned D:–Z:, and low-volume access. Compensate with device-control/EDR telemetry that classifies volume type and a verified mount-to-volume join; do not infer removable status from drive letter alone.

## T1039: Data from Network Shared Drive

**Telemetry:** Partial. Required: Security 5145 with `ShareName`, `RelativeTargetName`, and `SubjectUserName`; source address is useful when present. No 5145 events are currently observed. Enable Audit File Share and Audit Detailed File Share success. Fluent Bit now accepts 5145. Audit share checks can be high-volume on file servers.

**Rule:** 5503, “High-Volume Network Share File Checks,” `backend/app/rules/sigma/collection/5503_high_volume_network_share_checks.yml`; `attack.t1039`; Windows Security audit, Event ID 5145. It correlates 80 detailed share checks in five minutes by `SubjectUserName`. Medium alert level, low confidence. It intentionally does not claim process attribution or prove file contents were read. False positives include backup, indexing, antivirus, synchronization, document management, and RMM.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'SubjectUserName' AS actor,
       normalized_event->'fields'->>'ShareName' AS share_name,
       normalized_event->'fields'->>'RelativeTargetName' AS relative_target
FROM ingested_events
WHERE normalized_event->>'event_id' = '5145'
  AND COALESCE(normalized_event->'fields'->>'ShareName', '') <> ''
  AND COALESCE(normalized_event->'fields'->>'RelativeTargetName', '') <> ''
  AND received_at > now() - interval '5 minutes';
```

**Safe validation:** `collection.5503.positive` is synthetic 5145; `.negative` uses 4624. The runtime threshold is 80 events per account in five minutes; expected alert `5503` with actor/share/path evidence.

**Blind spots:** 5145 is not process-granular, may not capture reads on clients without relevant auditing, and misses other protocols or local caches. Compensate with endpoint EDR/file telemetry and SMB server-side auditing; correlate by account, client address, host, and share.

## T1056: Input Capture

**Telemetry:** Partial. The parent roll-up consumes child detections; current candidate child telemetry is PowerShell Operational 4104 `ScriptBlockText`. The collector filters 4104, but no 4104 records were observed and script-block policy could not be read. Enable PowerShell Script Block Logging. General native input/API behavior requires EDR API-call or behavior telemetry.

**Rule:** 5504, “Input Capture Parent Technique Roll-Up,” `backend/app/rules/sigma/collection/5504_input_capture_parent_rollup.yml`; `attack.t1056`. It emits when an enabled child rule 5505–5508 emits, keeping both IDs. High alert level, low confidence. It is not a claim that one log source covers all input capture.

**CyberCore SQL:**

```sql
SELECT ts, hostname, rule_id, description, log
FROM alerts
WHERE rule_id IN (5504, 5505, 5506, 5507, 5508)
ORDER BY ts DESC;
```

For raw candidate events, query PowerShell Event ID 4104 and `fields.ScriptBlockText` using the child queries below.

**Safe validation:** One synthetic 4104 key-hook fixture must emit alert IDs 5505 then 5504. This is in-memory/unit validation only; it does not install a hook or capture input.

**Blind spots:** Compiled code, browser injection, native APIs, device input polling, and API hooks are not visible in PowerShell source logs. Compensate with EDR API/memory telemetry, application control, and privacy-reviewed browser/device monitoring.

## T1056.001: Keylogging

**Telemetry:** Partial. PowerShell Operational 4104, `EventID` and `ScriptBlockText`; filtered but not observed. Enable PowerShell Script Block Logging. Sysmon 1 alone records process creation, not `SetWindowsHookEx` invocation.

**Rule:** 5505, “Script References to Keyboard Hooking APIs,” `backend/app/rules/sigma/collection/5505_keylogging_api_script.yml`; `attack.t1056.001` and parent T1056. It looks for `SetWindowsHookEx`, `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardState`, or `WH_KEYBOARD_LL` in one script block. High level, low confidence; accessibility, hotkey, test, password-manager, and RMM software are expected false positives.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ScriptBlockText' AS script_block
FROM ingested_events
WHERE normalized_event->>'event_id' = '4104'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(SetWindowsHookEx|GetAsyncKeyState|GetKeyState|GetKeyboardState|WH_KEYBOARD_LL)';
```

**Safe validation:** Positive/negative synthetic 4104 fixtures; expected child alert 5505 and parent 5504. No keyboard hook is installed.

**Blind spots:** Compiled or dynamically resolved API calls and direct syscalls. Compensate with EDR API telemetry and signed-binary baselines.

## T1056.002: GUI Input Capture

**Telemetry:** Partial. PowerShell 4104 `ScriptBlockText` is the only present candidate and is not observed. Native UI Automation, text retrieval, screenshots, and OCR need EDR/browser instrumentation.

**Rule:** 5506, “Script Reads GUI Input and Persists or Sends It,” `backend/app/rules/sigma/collection/5506_gui_input_capture_script.yml`; `attack.t1056.002` and parent T1056. It requires both UI/text API indicators and file/network output indicators. High level, low confidence; accessibility, UI automation, password managers, test harnesses, and RMM are false positives.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ScriptBlockText' AS script_block
FROM ingested_events
WHERE normalized_event->>'event_id' = '4104'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(AutomationElement|AutomationElementIdentifiers|ValuePattern|TextPattern|GetWindowText|GetDlgItemText)'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(Add-Content|Out-File|WriteAllText|StreamWriter|Invoke-RestMethod|PostAsync|SendAsync)';
```

**Safe validation:** Synthetic script fixture combines `AutomationElement`/`ValuePattern` with `Out-File`; expected 5506 and parent 5504. Negative omits the output behavior.

**Blind spots:** Native UI APIs, screenshots/OCR, browser DOM reads, and non-PowerShell code. Compensate with EDR/UI-access telemetry and managed browser controls.

## T1056.003: Web Portal Capture

**Telemetry:** No for direct browser/form capture. 4104 is a partial script-only candidate and currently unseen. HTTPS/proxy metadata does not expose form contents; do not collect passwords to improve this rule.

**Rule:** 5507, “Script Collects Credential Fields and Posts Them to a Web Endpoint,” `backend/app/rules/sigma/collection/5507_web_portal_credential_post.yml`; `attack.t1056.003` and parent T1056. It requires credential-themed terms, an HTTP client, and explicit POST behavior in one 4104 script block. High level, low confidence; password managers, login automation, identity tests, provisioning, and RMM can match.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ScriptBlockText' AS script_block
FROM ingested_events
WHERE normalized_event->>'event_id' = '4104'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(Get-Credential|password|passwd|passphrase|one.?time.?code|MFA)'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(Invoke-WebRequest|Invoke-RestMethod|HttpClient|WebRequest|PostAsync|PostObject)'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(-Method\\s+Post|Method\\s*=\\s*Post|PostAsync|PostObject)';
```

**Safe validation:** Synthetic 4104 script fixture has credential terms plus an HTTP POST; expected 5507 and parent 5504. No request is sent.

**Blind spots:** Browser-only phishing and native or obfuscated clients. Compensate with phishing-resistant MFA, managed browser/extension controls, and privacy-preserving URL/domain telemetry; never inspect submitted secrets.

## T1056.004: Credential API Hooking

**Telemetry:** No for the technique itself. This host has no EDR API-call, memory, or hook telemetry. The candidate rule only sees literal API/hooking names in PowerShell 4104; 4104 is filtered but unseen.

**Rule:** 5508, “Script Combines Credential APIs with Hooking Primitives,” `backend/app/rules/sigma/collection/5508_credential_api_hooking_script.yml`; `attack.t1056.004` and parent T1056. It requires a credential API name plus a hook/memory-patching primitive. High level, low confidence; password managers, credential providers, endpoint security, accessibility, and RMM tools may match.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ScriptBlockText' AS script_block
FROM ingested_events
WHERE normalized_event->>'event_id' = '4104'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(CredRead|CredEnumerate|CredUIPromptForCredentials|CredUnPackAuthenticationBuffer|LogonUser)'
  AND normalized_event->'fields'->>'ScriptBlockText' ~* '(Detours|EasyHook|MinHook|VirtualProtect|WriteProcessMemory|SetWindowsHookEx|IAT.?hook)';
```

**Safe validation:** Synthetic script block containing `CredRead` and `VirtualProtect`; expected 5508 and parent 5504. This tests text matching only and does not hook a credential API.

**Blind spots:** Nearly all compiled/native API hooking, dynamic resolution, and kernel hooks. Deploy an EDR sensor that records API/hook or memory behavior and validate its vendor-specific schema before authoring an executable rule; no generic Windows event ID is asserted here.

## T1074: Data Staged

**Telemetry:** Partial. Sysmon 11 file-create is observed. It does not show preceding reads or prove staging intent; Security 4663 or EDR file-read telemetry is needed for read-then-write correlation.

**Rule:** 5509, “Data Staged Parent Technique Roll-Up,” `backend/app/rules/sigma/collection/5509_data_staged_parent_rollup.yml`; `attack.t1074`. It emits when child 5510 crosses its threshold. Medium level, low confidence. Common benign writers include installers, updaters, browsers, backup agents, developer tools, and RMM.

**CyberCore SQL:**

```sql
SELECT ts, hostname, rule_id, description, log
FROM alerts
WHERE rule_id IN (5509, 5510)
ORDER BY ts DESC;
```

**Safe validation:** Four synthetic Sysmon 11 writes by one ProcessGuid in five minutes produce 5510 then 5509. No files are created on the host.

**Blind spots:** Single-file staging, custom paths/extensions, fileless collection, and missing Sysmon events. Compensate with read/write correlation from audited file access or EDR file telemetry plus archive/process lineage.

## T1074.001: Local Data Staging

**Telemetry:** Partial. Sysmon 11 provides `EventID`, `TargetFilename`, `ProcessGuid`, `ProcessId`, and `Image`; Event 11 is observed and already in the collector profile. Reads before writes are not observed.

**Rule:** 5510, “Repeated Archive or Data Writes to Local Staging Paths,” `backend/app/rules/sigma/collection/5510_local_data_staging.yml`; `attack.t1074.001` and parent T1074. It correlates four archive/data-file creates in five minutes by ProcessGuid in Temp/Public/ProgramData paths. Medium level, low confidence; backup, patching, browser cache, build, and endpoint-management workflows are false positives.

**CyberCore SQL:**

```sql
SELECT received_at, hostname,
       normalized_event->'fields'->>'ProcessGuid' AS process_guid,
       normalized_event->'fields'->>'Image' AS image,
       normalized_event->'fields'->>'TargetFilename' AS target_filename
FROM ingested_events
WHERE normalized_event->>'event_id' = '11'
  AND normalized_event->>'channel' = 'Microsoft-Windows-Sysmon/Operational'
  AND normalized_event->'fields'->>'TargetFilename' ~* E'^[A-Z]:\\\\(Windows\\\\Temp|Users\\\\Public|ProgramData|Users\\\\[^\\\\]+\\\\AppData\\\\Local\\\\Temp)\\\\.*\\.(zip|7z|rar|cab|tar|gz|dat|csv|txt)$'
  AND received_at > now() - interval '5 minutes';
```

**Safe validation:** `collection.5510.positive`/`.negative` test a staging-path archive create versus an ordinary program file. Runtime threshold is four matching Event 11 records; expected 5510 and parent 5509.

**Blind spots:** Other directories, custom extensions, low-rate writes, and no file-read context. Compensate with 4663 SACLs on scoped source directories or EDR file-read telemetry and join reads/writes by process GUID.

## Rollout

1. Enable Audit File System success and narrowly scope SACLs; verify 4663 field values and volume.
2. Enable Audit File Share and Detailed File Share success; verify 5145 volume and fields on a file server.
3. Enable Audit PNP Activity success and collect 6416; separately validate device-to-volume mapping before treating 5502 as removable-media evidence.
4. Enable PowerShell Script Block Logging; confirm Event 4104 is arriving. Keep 5505–5508 low confidence and baseline password managers, accessibility tools, test automation, and RMM.
5. Add EDR API/memory/browser telemetry for T1056.003/.004; map its vendor schema before claiming coverage.
6. Tune thresholds using labeled benign data, then evaluate precision/recall. Synthetic fixtures validate code paths only, not real-world detection quality.

The bundled technique reference is ATT&CK v14.1; T1074 and T1074.001 are supplemental records verified against ATT&CK v20 because the older bundled snapshot omits those current IDs. Refresh the full reference bundle separately before representing this as a complete v20 coverage export.

## Coverage Tracker JSON

```json
[
  {"technique_id":"T1005","rule_ids":[5501],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1025","rule_ids":[5502],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1039","rule_ids":[5503],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1056","rule_ids":[5504],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1056.001","rule_ids":[5505],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1056.002","rule_ids":[5506],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1056.003","rule_ids":[5507],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1056.004","rule_ids":[5508],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1074","rule_ids":[5509],"telemetry_status":"assessed","coverage":"partial"},
  {"technique_id":"T1074.001","rule_ids":[5510],"telemetry_status":"assessed","coverage":"partial"}
]
```