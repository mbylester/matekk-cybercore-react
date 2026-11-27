# Atomic Red Team Test Run Log

**Run date:** 2026-11-27  
**Host:** DESKTOP-ICPB9V9 (Windows)  
**Framework:** Invoke-AtomicRedTeam 2.3.0  
**Atomics folder:** `tools/AtomicRedTeam/atomics` (installed without payload binaries)  
**Scope:** One explicitly selected, read-only discovery test, followed by the Priority-50 lab cohort executed in five batches of 10 techniques. Only reviewed, non-elevated atomic tests were executed.

## Test 1 — T1082-7: Hostname Discovery (Windows)

- **ATT&CK technique:** T1082 — System Information Discovery
- **Atomic test GUID:** `85cfbf23-4a1e-4342-8792-007e004b975f`
- **Action:** Runs the built-in `hostname` command and prints the local computer name.
- **Persistence / cleanup:** No persistent changes; no cleanup command required.
- **Command used:**

  ```powershell
  Import-Module Invoke-AtomicRedTeam
  Invoke-AtomicTest T1082 -TestNames 'Hostname Discovery (Windows)' `
    -PathToAtomicsFolder 'C:\matekk-cybercore-react\tools\AtomicRedTeam\atomics'
  ```

- **Result:** PASS. Atomic reported `Exit code: 0` and `Done executing test: T1082-7 Hostname Discovery (Windows)`. The command printed `DESKTOP-ICPB9V9`.
- **Detection evidence:** Execution success confirms only that the test command ran. It does **not** confirm that Sysmon or Fluent Bit recorded and forwarded the event, or that the application generated an alert. Collector delivery and alert verification were not established during this run.

## Priority-50 batch campaign — 2026-11-27

### Execution policy and environment

- **Session identity:** `DESKTOP-ICPB9V9\MATEKKPC06`; `Admin=False`.
- **No payload acquisition:** `-GetPrereqs` and `-Force` were not used. No external payloads were downloaded or staged.
- **Cleanup:** The five executed tests with cleanup commands were followed by `Invoke-AtomicTest ... -Cleanup`. Tests without cleanup used disposable files, a localhost share mapping, or the existing PowerShell profile; manual post-checks confirmed no residual artifacts.
- **Selection:** One reviewed atomic test per Priority-50 technique. Missing YAML files, non-Windows platforms, unmet payload prerequisites, elevation requirements, and deliberately excluded high-risk behaviors are recorded as SKIPPED.
- **Result meaning:** PASS/PARTIAL describes only whether the atomic framework completed the selected command. It is **not** a detection-efficacy result.

Common command pattern:

```powershell
Import-Module Invoke-AtomicRedTeam
Invoke-AtomicTest <TECHNIQUE> -TestGuids '<GUID>' `
  -PathToAtomicsFolder 'C:\matekk-cybercore-react\tools\AtomicRedTeam\atomics' `
  -TimeoutSeconds 60
# Followed by -Cleanup where the atomic defines a cleanup command.
```

Local execution logs were written to `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\atomic_logs\`.

### Batch 1 — techniques 1–10

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 1 | T1552.006 | GPP Passwords (findstr) — `870fe8fb-5e23-4f5f-b89d-dd7fe26f3b5f` | SKIPPED | Prerequisite requires a domain-joined host; this host is not domain joined. |
| 2 | T1555.003 | Simulating access to Chrome Login Data — `3d111226-d09a-4911-8715-fe11664f960d` | SKIPPED | Deliberately excluded to avoid copying a real browser credential database during this run. |
| 3 | T1555.005 | KeePass Database File (.kdbx / .kdb) Discovery via PowerShell — `f8431722-3973-4a60-8da8-a53939b19872` | PASS | Created and discovered a disposable 8-byte `.kdbx` file; cleanup removed it. Exit code 0. |
| 4 | T1556.001 | Skeleton Key via Mimikatz — `0ee8081f-e9a7-4a2e-a23f-68473023184f` | SKIPPED | Mimikatz payload absent; elevation required; high-risk credential-access test excluded. |
| 5 | T1556.008 | — | SKIPPED | No local atomic YAML file. |
| 6 | T1037.001 | Logon Scripts — `d6042746-07d4-4c92-9ad8-e644c114a231` | PASS | Set and then cleaned up `HKCU\Environment\UserInitMprLogonScript` and the disposable logon-script file. Exit code 0. |
| 7 | T1037.003 | — | SKIPPED | No local atomic YAML file. |
| 8 | T1053.002 | At.exe Scheduled task — `4a6c0dc4-0f2a-4203-9298-a5a9bdc21ed8` | SKIPPED | Requires elevated scheduled-task creation and defines no cleanup; current session is not elevated. |
| 9 | T1547.004 | Winlogon Shell Key Persistence - PowerShell — `bf9f9d65-ee4d-4c3e-a843-777d04f19c38` | PASS | Set and then removed the `HKCU` Winlogon `Shell` value. Exit code 0. |
| 10 | T1547.009 | Shortcut Modification — `ce4fc678-364f-4282-af16-2fb4c78005ce` | PASS | Created and invoked a disposable `.url` shortcut to `calc.exe`; cleanup removed it. Exit code 0. |

### Batch 2 — techniques 11–20

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 11 | T1547.014 | HKLM - Add atomic_test key to launch executable as part of user setup — `deff4586-0517-49c2-981d-bbea24d48d71` | SKIPPED | Elevation required. |
| 12 | T1546.010 | Install AppInit Shim — `a58d9386-3080-4242-ab5f-454c16503d18` | SKIPPED | Elevation required; registry and DLL payloads absent. |
| 13 | T1546.015 | COM Hijacking - InprocServer32 — `48117158-d7be-441b-bc6a-d9e36e47b52b` | SKIPPED | Test DLL prerequisite missing. |
| 14 | T1562.002 | — | SKIPPED | No local atomic YAML file. |
| 15 | T1070.004 | Delete a single file - Windows PowerShell — `9dee89bd-9a98-4c4f-9e2d-4256690b0e72` | PASS | `file_to_delete` overridden to a disposable temp file created immediately before the test. Exit code 0; file absent afterward. |
| 16 | T1021.002 | Map Admin Share PowerShell — `514e9cd7-9207-4882-98b1-c8f791bae3c5` | PASS | `computer_name` overridden to this host and `map_name` to `z`; mapped `\\DESKTOP-ICPB9V9\C$` successfully. Exit code 0; PSDrive removed afterward. |
| 17 | T1218.003 | CMSTP Executing Remote Scriptlet — `34e63321-9683-496b-bbc1-7566bc55e624` | SKIPPED | INF payload absent; remote-scriptlet execution excluded. |
| 18 | T1059.005 | Visual Basic script execution to gather local computer information — `1620de42-160a-4fe5-bbaf-d3fef0181ce9` | SKIPPED | Sample VBS payload absent. |
| 19 | T1059.006 | — | SKIPPED | Available atomic tests are Linux-only; host is Windows. |
| 20 | T1218.001 | Compiled HTML Help Local Payload — `5cb87818-0d7c-4469-b7ef-9224107aebe8` | SKIPPED | Local CHM payload absent. |

### Batch 3 — techniques 21–30

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 21 | T1218.002 | Control Panel Items — `037e9d8a-9e46-4255-8b33-2ae3b545ca6f` | SKIPPED | CPL payload absent. |
| 22 | T1218.009 | Regasm Uninstall Method Call Test — `71bfbfac-60b1-4fc0-ac8b-2cedbbdcb112` | SKIPPED | C# source payload absent. |
| 23 | T1218.013 | Inject DLL into Target Process via Mavinject /INJECTRUNNING — `beb540df-3de7-41c8-b863-6c26c1f87dff` | SKIPPED | Elevation required; process-injection test deliberately excluded. |
| 24 | T1218.014 | — | SKIPPED | No local atomic YAML file. |
| 25 | T1546.008 | Atbroker.exe (AT) Executes Arbitrary Command via Registry Key — `444ff124-4c83-4e28-8df6-6efd3ece6bd4` | SKIPPED | Elevation required for the HKLM registry change. |
| 26 | T1546.012 | IFEO Add Debugger — `fdda2626-5234-4c90-b163-60849a24c0b8` | SKIPPED | Elevation required. |
| 27 | T1547.003 | Create a new time provider — `df1efab7-bc6d-4b88-8be9-91f55ae017aa` | SKIPPED | Elevation required; `AtomicTest.dll` payload absent. |
| 28 | T1547.005 | Modify HKLM LSA Security Support Provider configuration — `afdfd7e3-8a0b-409f-85f7-886fdf249c9e` | SKIPPED | Elevation required; LSA configuration change excluded because cleanup failure could affect logon. |
| 29 | T1547.010 | Add Port Monitor persistence in Registry — `d34ef297-f178-4462-871e-9ce618d44e50` | SKIPPED | Elevation required. |
| 30 | T1547.012 | Print Processors — `f7d38f47-c61b-47cc-a59d-fc0368f47ed0` | SKIPPED | Elevation required; `AtomicTest.dll` payload absent. |

No atomic tests were executed in Batch 3; all 10 techniques were skipped for the reasons above.

### Batch 4 — techniques 31–40

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 31 | T1546.007 | Netsh Helper DLL Registration — `3244697d-5a3a-4dfc-941c-550f69f91a4d` | SKIPPED | Elevation required; helper DLL absent. |
| 32 | T1546.009 | Create registry persistence via AppCert DLL — `a5ad6104-5bab-4c43-b295-b4c44c7c6b05` | SKIPPED | Elevation required; DLL absent. |
| 33 | T1546.011 | Application Shim Installation — `9ab27e22-ee62-4211-962b-d36d9a0e6a18` | SKIPPED | Elevation required; shim database and DLL payloads absent. |
| 34 | T1574.001 | DLL Side-Loading using the dotnet startup hook environment variable — `d322cdd7-7d60-46e3-9111-648848da7c02` | SKIPPED | Preloader DLL absent; .NET SDK prerequisite not verified. |
| 35 | T1574.002 | — | SKIPPED | No local atomic YAML file. |
| 36 | T1070.006 | Windows - Modify file creation timestamp with PowerShell — `b3b2c408-2ff0-4a33-b89b-1cb46a9e6a9c` | PASS | `file_path` overridden to a disposable temp file created immediately before the test. Exit code 0; file removed afterward. |
| 37 | T1021.003 | PowerShell Lateral Movement using MMC20 — `6dc74eb1-c9d6-4c53-b3b5-6f50ae339673` | PARTIAL | Framework reported `Done executing test` and `Exit code: 0`, but the embedded COM call failed with `0x800702e4` against `localhost`; no calculator process was spawned. No cleanup is defined. |
| 38 | T1021.005 | Enable Apple Remote Desktop Agent — `8a930abe-841c-4d4f-a877-72e9fe90b9ea` | SKIPPED | macOS-only test; host is Windows. |
| 39 | T1110.004 | Brute Force: Credential Stuffing using Kerbrute Tool — `4852c630-87a9-409b-bb5e-5dc12c9ebcde` | SKIPPED | `kerbrute.exe` and wordlist absent; credential-stuffing test excluded. |
| 40 | T1546.001 | Change Default File Association — `10a08978-2045-4d62-8c42-1957bbbea102` | SKIPPED | Elevation required. |

### Batch 5 — techniques 41–50

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 41 | T1546.002 | Set Arbitrary Binary as Screensaver — `281201e7-de41-4dc9-b73d-f288938cbb64` | SKIPPED | Elevation required. |
| 42 | T1546.013 | Append malicious start-process cmdlet — `090e5aa5-32b6-473b-a49b-21e843a56896` | PASS | Used the existing PowerShell profile; cleanup removed the appended `Start-Process` line. Exit code 0; final profile lines verified. |
| 43 | T1547.006 | Snake Malware Kernel Driver Comadmin — `e5cb5564-cc7b-4050-86e8-f2d9eec1941f` | SKIPPED | Elevation required; kernel-driver-style behavior excluded. Other tests are Linux/macOS-only. |
| 44 | T1547.008 | Modify Registry to load Arbitrary DLL into LSASS - LsaDbExtPt — `8ecef16d-d289-46b4-917b-0dba6dc81cf1` | SKIPPED | Elevation required; DLL payload absent; LSASS modification excluded. |
| 45 | T1547.002 | Authentication Package — `be2590e8-4ac3-47ac-b4b5-945820f2fbe9` | SKIPPED | Elevation required; LSA package DLL absent; LSA configuration change excluded. |
| 46 | T1546.004 | Add command to .bashrc (representative) — `0a898315-4cfa-4007-bafe-33a4646d115f` | SKIPPED | Linux/macOS-only tests; host is Windows. |
| 47 | T1546.005 | Trap EXIT (representative) — `a74b2e07-5952-4c03-8b56-56274b076b61` | SKIPPED | Linux/macOS-only tests; host is Windows. |
| 48 | T1562.003 | — | SKIPPED | No local atomic YAML file. |
| 49 | T1548.001 | Set a SetUID flag on file (representative) — `759055b3-3885-4582-a8ec-c00c9d64dd79` | SKIPPED | Linux/macOS-only tests; host is Windows. |
| 50 | T1059.004 | Command-Line Interface (representative) — `d0c88567-803d-4dca-99b4-7ce65e7b257c` | SKIPPED | Linux/macOS-only tests; host is Windows. |

### Campaign summary

Figures below include the later elevated follow-up run documented after this section. Seven techniques originally skipped for elevation were executed there.

| Measure | Count |
|---|---:|
| Priority-50 techniques in scope | 50 |
| Batches | 5 |
| Techniques per batch | 10 |
| Atomic tests executed | 16 |
| Passed at execution | 13 |
| Partial (framework completed, embedded command failed) | 3 |
| Failed | 0 |
| Skipped | 34 |
| Cleanup commands executed | 10 |

Skipped reasons after the elevated follow-up: no local YAML (6), non-Windows platform (6), elevation required or not authorized (10), missing payload/prerequisite (8), and deliberately excluded high-risk behavior (4).

### Post-run cleanup verification

- `HKCU\Environment\UserInitMprLogonScript`: absent.
- `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`: absent.
- Disposable KeePass database, logon script, desktop log, deletion target, timestomp target, and `.url` shortcut: absent.
- PowerShell drive `z`: absent.
- PowerShell profile: no appended `Start-Process` line remains.
- `calc.exe`: no process left running by the lateral-movement attempt.

### Detection evidence limitation

These results establish only that selected atomic commands ran on the workstation. They do **not** establish that Sysmon, Fluent Bit, the backend ingestion path, or any detection rule observed, retained, or alerted on the activity. No collector-health check, normalized-event query, or alert verification was performed in this campaign. Do not count these executions as independently validated ATT&CK coverage.

## Elevated follow-up run — 2026-11-27

### Scope and launch

Seven techniques that were previously skipped because the agent session was non-elevated were approved for execution in an elevated PowerShell. The two sensitive candidates, #28 T1547.005 (LSA Security Packages) and #43 T1547.006 (kernel-driver-style artifact), were explicitly excluded. The eight payload-blocked techniques remained skipped.

Launch command:

```powershell
Start-Process powershell -Verb RunAs -ArgumentList `
  '-NoProfile','-ExecutionPolicy','Bypass', `
  '-File','C:\Users\MGKKPC08\AppData\Local\Temp\opencode\run_elevated_batch.ps1'
```

A visible UAC window was not observed, but the transcript confirms the script ran with `Admin=True` under `DESKTOP-ICPB9V9\MATEKKPC06` and completed in about 11 seconds. Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\elevated_batch_transcript.txt`. Results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\elevated_results.json`.

### Executed tests

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 8 | T1053.002 | At.exe Scheduled task — `4a6c0dc4-0f2a-4203-9298-a5a9bdc21ed8` | PARTIAL | Framework reported `Done executing test`, but `Exit code: 1`; `at.exe` is deprecated and returned `The binding handle is invalid`. No scheduled task was created, so no cleanup was needed. |
| 11 | T1547.014 | HKLM - Add atomic_test key to launch executable as part of user setup — `deff4586-0517-49c2-981d-bbea24d48d71` | PASS | Created the HKLM Active Setup `atomic_test` key and ran `runonce.exe /AlternateShellStartup`; cleanup removed the key. Exit code 0. |
| 25 | T1546.008 | Atbroker.exe (AT) Executes Arbitrary Command via Registry Key — `444ff124-4c83-4e28-8df6-6efd3ece6bd4` | PARTIAL | Three registry writes succeeded, but the atomic returned `Exit code: 1`; no successful `atbroker /start` output was shown. Cleanup removed the `malware_test` key. |
| 26 | T1546.012 | IFEO Add Debugger — `fdda2626-5234-4c90-b163-60849a24c0b8` | PASS | Added and then removed the `Debugger` value under the calc.exe IFEO key. Exit code 0. |
| 29 | T1547.010 | Add Port Monitor persistence in Registry — `d34ef297-f178-4462-871e-9ce618d44e50` | PASS | Added and then deleted the `AtomicRedTeam` port-monitor key. Exit code 0. |
| 40 | T1546.001 | Change Default File Association — `10a08978-2045-4d62-8c42-1957bbbea102` | PASS | Changed `.hta` to `txtfile`, then restored it to `htafile`. Exit code 0. |
| 41 | T1546.002 | Set Arbitrary Binary as Screensaver — `281201e7-de41-4dc9-b73d-f288938cbb64` | PASS | Copied `cmd.exe` to `C:\Windows\System32\evilscreensaver.scr` and set HKCU screensaver values; cleanup restored the registry and deleted the copied binary. Exit code 0. |

### Elevated candidates not run

| # | Technique | Reason |
|---:|---|---|
| 28 | T1547.005 — LSA Security Packages modification | Explicitly excluded by approval decision. |
| 43 | T1547.006 — kernel-driver-style artifact | Explicitly excluded by approval decision. |
| 12 | T1546.010 — AppInit Shim | Registry file and DLL payloads absent. |
| 27 | T1547.003 — new time provider | `AtomicTest.dll` payload absent. |
| 30 | T1547.012 — Print Processors | `AtomicTest.dll` payload absent. |
| 31 | T1546.007 — Netsh Helper DLL | Helper DLL payload absent. |
| 32 | T1546.009 — AppCert DLL | DLL payload absent. |
| 33 | T1546.011 — Application Shim Installation | Shim database and DLL payloads absent. |
| 44 | T1547.008 — LSASS `LsaDbExtPt` | DLL payload absent. |
| 45 | T1547.002 — Authentication Package | LSA package DLL payload absent. |

### Elevated run summary

| Measure | Count |
|---|---:|
| Elevated tests executed | 7 |
| Passed at execution | 5 |
| Partial (framework completed, command failed or non-zero exit) | 2 |
| Failed | 0 |
| Elevated candidates not run | 10 |
| Cleanup commands executed | 5 |

### Elevated post-run cleanup verification

From the elevated transcript:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\atomic_test`: absent.
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\malware_test`: absent.
- `calc.exe` IFEO `Debugger` value: absent.
- `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\AtomicRedTeam`: absent.
- `.hta` association: `.hta=htafile`.
- `C:\Windows\System32\evilscreensaver.scr`: absent.
- `%USERPROFILE%\backup.reg`: absent.
- Scheduled tasks matching `At*`: none.

As with the earlier campaign, these are execution results only. No Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for the elevated run.
