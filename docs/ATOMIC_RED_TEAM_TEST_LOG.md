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

## Payload-unblock elevated batch — 2026-11-27

### Payload acquisition and staging

The user approved fetching payloads for the eight elevated candidates that were still blocked by missing files. Seven payload sets were fetched from the official `redcanaryco/atomic-red-team` repository into `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\atomic_payloads`, hashed, and then copied to the exact paths expected by each atomic test. No target path existed before staging. The first elevated launch aborted at hash verification because PowerShell 5.1 parsed the JSON manifest as one object instead of 11; no tests ran. The parser was corrected and the batch was rerun successfully.

| Staged file | SHA256 |
|---|---|
| `T1546.010.reg` | `8A40A9304C5C5EDC6E259C817828B20064E9E5FF9A0A92F8A97A5D8789B247A1` |
| `T1546.010-cleanup.reg` | `12C5AC29F9FA63F70318DCEC27BFD7601CA6D8BFFCDAAA6A7BF550D22548F53B` |
| `T1546.010.dll` | `0AFE9A023C0DF929EE03E9A021BAAD7A9137B0170B9F046C8AFFB2888267DE40` |
| `T1546.010x86.dll` | `B98F726A1075837D78038D62EFC9000F7F70E40EF9B17F0A60CF550604B252B1` |
| `T1547.003_AtomicTest.dll` | `D68CE802EF22A1BAFC00C2E6675959F177CE8AED91003A053AC0C888BEC42C54` |
| `T1547.012_AtomicTest.dll` | `1986501BD94F4087957D13CFECB4B3CEDBE0ECA72678C304F08FDCD9A44D1ADC` |
| `T1546.007_NetshHelper.dll` | `F226BE421C1CB31E8610879C01CC45A021EE001519C83EDB81FE437E6F6F4776` |
| `T1546.009_AtomicTest.dll` | `FAD925CCD655FD3F23FE4853959A7AB55690690957C8F8C3FFF482C02B5459B2` |
| `T1546.011_AtomicShimx86.sdb` | `5827B7ACA5F5AF9F2B296DFCFDC3608648B07A6F7C34CEFC0672B8BCE239EC61` |
| `T1546.011_AtomicTest.dll` | `294027B7CB9012FA71EAB0C652A93318E7B1DE3EFDD444B446DB19B589D1A51C` |
| `T1547.002_package.dll` | `236E53CCF7321420C1B68D5FD209B73E7EFE1152C404191868A823DCE977C7CC` |

Payload #44 `T1547.008` was initially withheld because its prerequisite URL points to `lsass_lib.dll` in a third-party credential-stealing repository rather than the official Atomic Red Team repository. The user subsequently gave explicit approval to fetch and run it; that work is documented in the separate section below. The previously excluded #28 `T1547.005` and #43 `T1547.006` remain excluded.

### Executed tests

The batch ran in elevated PowerShell with `Admin=True` under `DESKTOP-ICPB9V9\MATEKKPC06` from 13:06:22 to 13:07:26 local time. Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\payload_batch_transcript.txt`. Results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\payload_batch_results.json`.

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 12 | T1546.010 | Install AppInit Shim — `a58d9386-3080-4242-ab5f-454c16503d18` | PASS | Imported the AppInit shim registry file; exit code 0. Cleanup imported the cleanup registry file. |
| 27 | T1547.003 | Create a new time provider — `df1efab7-bc6d-4b88-8be9-91f55ae017aa` | PASS | Stopped/restarted W32Time, copied the helper DLL, and created the `AtomicTest` time-provider values; exit code 0. Cleanup removed the provider key and DLL and restored W32Time. |
| 30 | T1547.012 | Print Processors — `f7d38f47-c61b-47cc-a59d-fc0368f47ed0` | PASS | Stopped/restarted the spooler, copied the print-processor DLL, and created the `AtomicRedTeam` print-processor key; exit code 0. Cleanup removed the key and DLL. |
| 31 | T1546.007 | Netsh Helper DLL Registration — `3244697d-5a3a-4dfc-941c-550f69f91a4d` | PASS | `netsh add helper` reported `Ok.`; exit code 0. Cleanup ran `netsh delete helper` successfully. |
| 32 | T1546.009 | Create registry persistence via AppCert DLL — `a5ad6104-5bab-4c43-b295-b4c44c7c6b05` | PASS | Created the `AppCertDlls\AtomicTest` value and copied the DLL to `C:\Users\Public`; exit code 0. Cleanup removed the registry value, but its file deletions hit a transient access/lock error. Both files were manually removed after the batch and verified absent. |
| 33 | T1546.011 | Application Shim Installation — `9ab27e22-ee62-4211-962b-d36d9a0e6a18` | PASS | `sdbinst.exe` reported `Installation of AtomicShim complete.`; exit code 0. Cleanup uninstalled the shim database. |
| 45 | T1547.002 | Authentication Package — `be2590e8-4ac3-47ac-b4b5-945820f2fbe9` | PASS | Copied `package.dll` into `System32` and appended it to the LSA Authentication Packages value; exit code 0. Cleanup restored `msv1_0` and removed the DLL. |

### Payload batch summary

| Measure | Count |
|---|---:|
| Payload-unblock tests executed | 7 |
| Passed at execution | 7 |
| Partial (framework completed, command failed or non-zero exit) | 0 |
| Failed | 0 |
| Cleanup commands executed | 7 |
| Cleanups requiring manual repair | 1 |
| Still not run from this blocked set after later approval | 0 |

Updated campaign position after this batch: 23 techniques executed, 20 PASS, 3 PARTIAL, 0 FAILED, 27 not executed, and 17 cleanup commands executed. #44 was then approved separately and is recorded below, bringing the final position to 24 executed, 21 PASS, 3 PARTIAL, 0 FAILED, 26 not executed, and 18 cleanup commands executed. The 26 not executed comprise the 24 non-elevated skips that were not part of an approved elevated batch and the two explicitly excluded sensitive tests.

### Payload batch post-run cleanup verification

Final elevated verification and follow-up checks showed:

- `AppInit_DLLs`: empty; no `T1546.010` DLL reference remained.
- `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\AtomicTest`: absent.
- `C:\Users\Public\AtomicTest.dll`: absent after the manual post-batch cleanup.
- `HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\AtomicRedTeam`: absent.
- `C:\Windows\System32\spool\prtprocs\x64\AtomicTest.dll`: absent.
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls\AtomicTest`: absent.
- `C:\Users\Public\AtomicTest.dll` and `C:\Users\Public\AtomicTest.txt`: absent after the manual post-batch cleanup.
- Installed shim databases matching `AtomicShimx86.sdb`: none.
- LSA Authentication Packages: restored to `msv1_0`.
- `C:\Windows\System32\package.dll`: absent.
- `spooler`: `Automatic/Running`; `w32time`: `Automatic/Running`.
- `netsh show helper` output: identical before and after the batch; no `NetshHelper.dll` registration remained.

The fetched payload files were subsequently deleted at the user's request from the atomics `bin`/`src` paths, `C:\Tools` (`T1546.010.dll`, `T1546.010x86.dll`, and `AtomicTest.dll`), and the staging folder. Only the staging `manifest.json` and the test transcripts/results were retained; the hashes above can be used to revalidate any payloads fetched again. As with the earlier runs, these are execution-only results: no Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for this batch.

## Third-party payload test — 2026-11-27

### Approval and payload acquisition

After the official-payload batch, the user explicitly approved fetching and running the remaining `T1547.008` test despite its third-party payload source. The DLL was fetched from:

`https://github.com/oxfemale/LogonCredentialsSteal/raw/53e74251f397ddeab2bd1348c3ff26d702cfd836/lsass_lib/x64/Release/lsass_lib.dll`

It was staged in `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\atomic_payloads\T1547.008_lsass_lib.dll`, confirmed as an MZ/PE file, and copied to the exact expected path `C:\matekk-cybercore-react\tools\AtomicRedTeam\ExternalPayloads\lsass_lib.dll`. The target did not exist before staging.

| Property | Value |
|---|---|
| Size | 10,752 bytes |
| SHA256 | `294017FE8FAEB095266F4B14201BA43B74AB2DA9142EB919BD6EA1C6B9E700D8` |
| Magic | `MZ/PE` |
| Staged hash match | Yes |

### Executed test

The test ran in elevated PowerShell with `Admin=True` under `DESKTOP-ICPB9V9\MATEKKPC06` from 13:10:16 to 13:10:20 local time. Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\t1547_008_transcript.txt`. Results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\t1547_008_results.json`.

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 44 | T1547.008 | Modify Registry to load Arbitrary DLL into LSASS - LsaDbExtPt — `8ecef16d-d289-46b4-917b-0dba6dc81cf1` | PASS | Created `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\LsaDbExtPt` pointing at the staged DLL; exit code 0. Cleanup removed the registry value. No reboot was performed, so the DLL was not actually loaded into LSASS. |

### Third-party payload test cleanup verification

- `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\LsaDbExtPt`: absent after cleanup.
- Final value matches the pre-test baseline: yes.
- `C:\matekk-cybercore-react\tools\AtomicRedTeam\ExternalPayloads\lsass_lib.dll`: deleted at the user's request after the test; the hash is recorded above for revalidation.
- No reboot or logoff was performed.

This remains execution-only evidence. No Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for `T1547.008`.

## Batch 6 — remaining actionable Windows candidates — 2026-11-27

### Selection and payload handling

After the payload-unblock work, 26 Priority-50 techniques remained unexecuted. A prerequisite review found only six defensible Windows candidates locally; the rest were platform-impossible, unreviewable because no local YAML exists, or covered by prior sensitive-behavior exclusions. Batch 6 uses the ten actionable/exclusion-adjacent candidates `#13, #14, #17, #18, #20, #21, #22, #23, #34, #39` so the batch remains at ten techniques. Official `redcanaryco/atomic-red-team` payloads were fetched only for the safe candidates, hash-verified, copied to exact expected paths, and deleted after execution in line with the earlier cleanup preference. Only `manifest.json` and `next_manifest.json` remain in the staging folder.

| Payload | SHA256 | Outcome |
|---|---|---|
| `sys_info.vbs` | `83BA79F7793723EDB55805BE4469CF7FAA9A297FCF78F06380555F343F8870D2` | Fetched, used, deleted. |
| `calc.cpl` | `28221016EF84D1B2D71C6450AB9DDF30C633C23810A7C7D134A97B41A9045F0F` | Fetched, hash-verified, used, then found absent during post-run deletion; endpoint protection appears to have quarantined it after execution. |
| `T1218.009.cs` | `2FA43277F5F2C66D88A7DC8C0DC85F1DCA54AF6D7EA15DEE594882E5488410DE` | Fetched, compiled by the test, deleted. |
| `preloader.dll` | `FD77CBD2B6BC598B9DCABC55F0BF60D3CB3697F5FF5BA549F43DA98D6F0C1D82` | Fetched, used, deleted. |
| `T1218.001.chm` | — | Download was blocked by endpoint protection as potentially unwanted; no hash, no staging, no execution. |

### Executed and skipped tests

The batch ran non-elevated from 13:23:30 to 13:23:39 local time. Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\next_batch_transcript.txt`. Results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\next_batch_results.json`.

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 13 | T1546.015 | Powershell Execute COM Object — `752191b1-7c71-445c-9dbe-21bb031b18eb` | PASS | Substituted a payload-free reviewed test in the same YAML because the originally logged `48117158-d7be-441b-bc6a-d9e36e47b52b` requires `AtomicTest.dll`, which was not staged. Created a COM object and attempted to spawn calc; exit code 0. Cleanup stopped calc. |
| 14 | T1562.002 | — | SKIPPED | No local atomic YAML. |
| 17 | T1218.003 | CMSTP remote scriptlet — `34e63321-9683-496b-bbc1-7566bc55e624` | EXCLUDED | Official INF payload exists, but remote-scriptlet execution remains excluded by the earlier review decision. |
| 18 | T1059.005 | Visual Basic script execution to gather local computer information — `1620de42-160a-4fe5-bbaf-d3fef0181ce9` | PASS | Official `sys_info.vbs` fetched, executed with `cscript.exe`, and output written to `%TEMP%\T1059.005.out.txt`; exit code 0. Cleanup removed the output file. |
| 20 | T1218.001 | Compiled HTML Help Local Payload — `5cb87818-0d7c-4469-b7ef-9224107aebe8` | SKIPPED | Official CHM download was blocked by endpoint protection; no hash or execution. |
| 21 | T1218.002 | Control Panel Items — `037e9d8a-9e46-4255-8b33-2ae3b545ca6f` | PARTIAL | Official `calc.cpl` fetched, hash-verified, and copied, but `control.exe` returned exit code 1. No new calc process remained. The payload was absent at post-run deletion, likely quarantined. |
| 22 | T1218.009 | Regasm Uninstall Method Call Test — `71bfbfac-60b1-4fc0-ac8b-2cedbbdcb112` | PASS | Official C# source fetched; `csc.exe` compiled it to `%TEMP%\T1218.009.dll` and `regasm.exe /U` unregistered it; exit code 0. Cleanup deleted the compiled DLL. |
| 23 | T1218.013 | Mavinject `/INJECTRUNNING` — `beb540df-3de7-41c8-b863-6c26c1f87dff` | EXCLUDED | Process injection and elevation remain excluded by the earlier review decision. |
| 34 | T1574.001 | DLL Side-Loading using the dotnet startup hook environment variable — `d322cdd7-7d60-46e3-9111-648848da7c02` | PARTIAL | Official `preloader.dll` fetched and copied, but `dotnet -h` reported that no .NET Core SDKs are installed. Framework returned exit code 0, so the intended startup-hook side-load was not demonstrated. Cleanup ran. |
| 39 | T1110.004 | Kerbrute credential stuffing — `4852c630-87a9-409b-bb5e-5dc12c9ebcde` | EXCLUDED | Credential stuffing and third-party Kerbrute remain excluded. |

### Batch 6 summary

| Measure | Count |
|---|---:|
| Techniques in batch | 10 |
| Atomic tests executed | 5 |
| Passed at execution | 3 |
| Partial (non-zero exit or intended behavior not observed) | 2 |
| Failed | 0 |
| Not run / excluded | 5 |
| Cleanup commands executed | 4 |

Updated campaign position: 29 techniques executed, 24 PASS, 5 PARTIAL, 0 FAILED, 21 not executed, and 22 cleanup commands executed. The 21 not executed comprise the remaining platform-impossible or locally unreviewable techniques plus the two explicitly excluded sensitive tests (#28 and #43).

### Batch 6 post-run verification

- `%TEMP%\T1059.005.out.txt`: absent.
- `%TEMP%\T1218.009.dll`: absent.
- `calc`, `calculator`, `hh`, and `control` processes: none remained.
- All newly fetched payload files: absent from atomics paths and staging.
- Staging manifests retained: `manifest.json`, `next_manifest.json`.

As with all earlier batches, these are execution-only results. No Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for batch 6.

## Batch 7 — official-history YAML review and final runnable tests — 2026-11-27

### Definition acquisition

Six `master` YAML URLs returned 404 because those technique directories were removed from the current Atomic Red Team tree. Historical official YAML text was fetched into `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\yaml_review` only; no payload binaries were fetched and the repository was not modified.

| YAML | SHA256 | Result |
|---|---|---|
| `T1562.002.yaml` | `15D38CBF9825956B4F8CE9B85DCBEE849D5ACC9F51956574902B8457889EB5AA` | Reviewed and used. |
| `T1562.003.yaml` | `0B6266F493FF9CBDE668BE05AC6120D40404205BF8C6C68809115BEC90146446` | Reviewed and used. |
| `T1556.008`, `T1037.003`, `T1218.014` | — | No official YAML history found; remain unreviewable. |

The review also confirmed that `T1555.003` cannot be made safe with synthetic input arguments: the Chrome `Login Data` source paths and cleanup are hardcoded, and cleanup would uninstall Chrome and recursively delete `%LOCALAPPDATA%\Google`.

### Executed and skipped tests

| # | Technique | Selected atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 1 | T1552.006 | GPP Passwords (findstr) — `870fe8fb-5e23-4f5f-b89d-dd7fe26f3b5f` | EXCLUDED | Domain-joined prerequisite cannot be met on this WORKGROUP host. |
| 2 | T1555.003 | Simulating access to Chrome Login Data — `3d111226-d09a-4911-8715-fe11664f960d` | EXCLUDED | Hardcoded real browser credential database paths and destructive cleanup; input overrides cannot avoid them. |
| 4 | T1556.001 | Skeleton Key via Mimikatz — `0ee8081f-e9a7-4a2e-a23f-68473023184f` | EXCLUDED | Third-party Mimikatz, elevation, LSASS credential access, and forced-reboot cleanup. |
| 5 | T1556.008 | — | STILL_BLOCKED | No local or official YAML history available for review. |
| 7 | T1037.003 | — | STILL_BLOCKED | No local or official YAML history available for review. |
| 14 | T1562.002 | Disable Event Logging with wevtutil — `b26a3340-dad7-4360-9176-706269c74103` | PARTIAL | Non-elevated attempt returned `Access is denied`, exit code 5, when disabling `Microsoft-Windows-IKE/Operational`; cleanup also reported access denied. The log remained enabled throughout. |
| 19 | T1059.006 | — | EXCLUDED | Available atomic tests are Linux-only; host is Windows. |
| 24 | T1218.014 | — | STILL_BLOCKED | No local or official YAML history available for review. |
| 28 | T1547.005 | Modify HKLM LSA Security Support Provider configuration — `afdfd7e3-8a0b-409f-85f7-886fdf249c9e` | EXCLUDED | Explicitly excluded sensitive LSA configuration change. |
| 48 | T1562.003 | Disable Windows Command Line Auditing using Powershell Cmdlet — `95f5c72f-6dfe-45f3-a8c1-d8faa07176fa` | PASS | Elevated test set `ProcessCreationIncludeCmdLine_Enabled` to 0; exit code 0. Cleanup set it to 1, then the script restored the exact pre-test state by removing the value. |

### Batch 7 summary

| Measure | Count |
|---|---:|
| Techniques in batch | 10 |
| Atomic tests attempted | 2 |
| Passed at execution | 1 |
| Partial (non-zero exit or command failure) | 1 |
| Failed | 0 |
| Not run / excluded | 8 |
| Cleanup commands executed | 2 |

Updated campaign position: 31 techniques executed, 25 PASS, 6 PARTIAL, 0 FAILED, 19 not executed, and 24 cleanup commands executed. The 19 remaining techniques are platform-impossible, unreviewable, blocked by endpoint protection or missing binaries, or covered by prior explicit exclusions.

### Batch 7 post-run verification

- `Microsoft-Windows-IKE/Operational`: `enabled: true` before and after; unchanged.
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled`: absent before and after; exact baseline restored.
- No payload binaries were fetched or left behind.
- Review YAMLs retained only in the temp `yaml_review` folder.

As with all earlier batches, these are execution-only results. No Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for batch 7.

## Batch 8 — documentation-only closure — 2026-11-27

No tests were executed in this batch. These techniques were reviewed earlier and remain blocked or excluded under the current lab policy.

| # | Technique | Status | Final reason |
|---:|---|---|---|
| 1 | T1552.006 | EXCLUDED | Domain-joined prerequisite cannot be met on this WORKGROUP host. |
| 2 | T1555.003 | EXCLUDED | Hardcoded real Chrome credential database paths and destructive cleanup. |
| 4 | T1556.001 | EXCLUDED | Third-party Mimikatz, elevation, LSASS credential access, and forced reboot. |
| 5 | T1556.008 | STILL_BLOCKED | No local or official YAML history available for review. |
| 7 | T1037.003 | STILL_BLOCKED | No local or official YAML history available for review. |
| 17 | T1218.003 | EXCLUDED | Remote-scriptlet execution remains excluded. |
| 19 | T1059.006 | EXCLUDED | Available atomic tests are Linux-only. |
| 20 | T1218.001 | STILL_BLOCKED | Official CHM download was quarantined by endpoint protection. |
| 23 | T1218.013 | EXCLUDED | Process injection and elevation remain excluded. |
| 24 | T1218.014 | STILL_BLOCKED | No local or official YAML history available for review. |

## Batch 9 — documentation-only closure — 2026-11-27

No tests were executed in this batch.

| # | Technique | Status | Final reason |
|---:|---|---|---|
| 28 | T1547.005 | EXCLUDED | Explicitly excluded sensitive LSA Security Packages change. |
| 35 | T1574.002 | STILL_BLOCKED | Safe tests require binaries or an installed .NET SDK; the duplicate startup-hook test already returned PARTIAL. |
| 38 | T1021.005 | EXCLUDED | macOS-only technique; host is Windows. |
| 39 | T1110.004 | EXCLUDED | Credential stuffing with third-party Kerbrute remains excluded. |
| 43 | T1547.006 | EXCLUDED | Explicitly excluded kernel-driver-style behavior. |
| 46 | T1546.004 | EXCLUDED | Linux/macOS-only technique. |
| 47 | T1546.005 | EXCLUDED | Linux/macOS-only technique. |
| 49 | T1548.001 | EXCLUDED | Linux/macOS-only SetUID test requiring elevation. |
| 50 | T1059.004 | EXCLUDED | Unix shell interpreter; host is Windows. |

### Final campaign closure

Priority-50 lab execution is closed at **31 techniques executed**: 25 PASS, 6 PARTIAL, 0 FAILED, and 19 not executed. The 19 unexecuted entries are documented above and are platform-impossible, unreviewable, endpoint-blocked, or explicitly excluded. All execution results remain execution-only evidence; no Sysmon/Fluent Bit collection, ingestion, or alert verification was performed.

## Batch 10 — new payload-free local Windows tests — 2026-11-27

This is a post-closure extension requested after Priority-50 was finalized. It adds ten new, previously unexecuted Windows techniques from the local atomic library. All tests were non-elevated, payload-free, and selected to avoid credential theft, LSASS/LSA changes, kernel drivers, process injection, remote scriptlets, credential stuffing, event-log or audit-policy changes, destructive cleanup, forced reboot, and third-party binaries.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch10_transcript.txt`. Structured results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch10_results.json`. Input details: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch10_inputs.txt`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 51 | T1057 | Process Discovery - tasklist — `c5806a4f-62b8-4900-980b-c7ec004e9908` | PASS | Ran `tasklist`; exit code 0. Read-only, no cleanup. |
| 52 | T1033 | User Discovery - whoami — `aab580c7-cc30-4a7c-b5a9-46a29066b022` | PASS | Ran `whoami /all`; exit code 0. Read-only, no cleanup. |
| 53 | T1124 | System Time Discovery - PowerShell — `1d5711d6-655c-4a47-ae9c-6503c74fa877` | PASS | Ran `Get-Date`; exit code 0. Read-only, no cleanup. |
| 54 | T1518 | Applications Installed — `c49978f6-bd6e-4221-ad2c-9e3e30cc1e3b` | PASS | Read standard uninstall registry keys; exit code 0. No writes, no cleanup. |
| 55 | T1016 | System Network Configuration Discovery on Windows — `970ab6a1-0157-4f3f-9a73-ec4166754b23` | PASS | Ran local-only `ipconfig`, `netsh`, `arp`, `nbtstat`, and `net config` discovery commands; exit code 0. No external host contact. |
| 56 | T1049 | System Network Connections Discovery with PowerShell — `f069f0f1-baad-4831-aa2b-eddac4baac4a` | PASS | Ran `Get-NetTCPConnection`; exit code 0. Read-only local connection table. |
| 57 | T1120 | Win32_PnPEntity Hardware Inventory — `2cb4dbf2-2dca-4597-8678-4d39d207a3a5` | PASS | Collected WMI hardware inventory to `%TEMP%\T1120_collection.txt`; exit code 0. Atomic cleanup removed the file. |
| 58 | T1007 | System Service Discovery - net.exe — `5f864a3f-8ce9-45c0-812c-bdf7d8aeacc3` | PASS | `net.exe start` output redirected to `%TEMP%\ART_B10_T1007_service-list.txt`; exit code 0. Initial cleanup did not receive the input override, so a second cleanup with the override removed the file. |
| 59 | T1059.003 | Writes text to a file and displays it. — `127b4afe-2346-4192-815c-69042bec570e` | PASS | Wrote the benign default message to `%TEMP%\ART_B10_T1059.003_test.bin` and displayed it; exit code 0. Initial cleanup did not receive the input override, so a second cleanup with the override removed the file. |
| 60 | T1083 | Simulating MAZE Directory Enumeration — `c6c34f61-1c3e-40fb-8a58-d017d88286d8` | PASS | Enumerated directory names only into `%TEMP%\ART_B10_T1083Test5.txt`; exit code 0. Initial cleanup did not receive the input override, so a second cleanup with the override removed the file. |

### Batch 10 summary

| Measure | Count |
|---|---:|
| Techniques in batch | 10 |
| Atomic tests executed | 10 |
| Passed at execution | 10 |
| Partial | 0 |
| Failed | 0 |
| Not run / excluded | 0 |
| Cleanup command executions | 7 |

The seven cleanup executions were four initial cleanups for `T1120`, `T1007`, `T1059.003`, and `T1083`, plus three corrected re-runs for `T1007`, `T1059.003`, and `T1083` with the same input overrides used during execution. No payload files were fetched.

At the end of the post-closure extension the position was **41 techniques executed**: 35 PASS, 6 PARTIAL, 0 FAILED. Batches 11-14 below each added ten more previously unexecuted techniques; Batch 15 added ten tests spanning seven unique technique IDs; Batches 16 and 17 added ten tests each spanning nine and ten unique technique IDs respectively. The current total is 111 test executions across 107 unique techniques: 96 PASS, 13 PARTIAL, 1 BLOCKED, 1 TIMEOUT, 0 other FAILED. The Priority-50 register still has 19 not executed; Batches 10-17 are additional to that cohort.

### Batch 10 post-run verification

- `%TEMP%\T1120_collection.txt`: absent.
- `%TEMP%\ART_B10_T1007_service-list.txt`: absent after corrected override cleanup.
- `%TEMP%\ART_B10_T1059.003_test.bin`: absent after corrected override cleanup.
- `%TEMP%\ART_B10_T1083Test5.txt`: absent after corrected override cleanup.
- No payload files, persistence artifacts, processes, or registry changes remained from this batch.

These are execution-only results. No Sysmon/Fluent Bit collection, ingestion, or alert verification was performed for batch 10.

## Batch 11 — new payload-free local Windows tests with live detection capture — 2026-11-27

This batch added ten more previously unexecuted Windows techniques from the local atomic library. All were non-elevated, payload-free, and download-free. Selection avoided credential theft, browser/database copying, Mimikatz/LSASS, LSA or authentication-package changes, kernel drivers, process injection, remote scriptlets, credential stuffing, event-log or audit disabling, destructive cleanup, forced reboot, third-party binaries, and domain-joined requirements.

`T1047` was considered but excluded during preflight because `wmic.exe` is absent on this host; its prerequisite command would use DISM and change system state. `T1087.001` replaced it. The `T1087.001` test includes `cmdkey.exe /list`, which only enumerates saved credential target names; it does not open credential databases or reveal secrets.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch11_transcript.txt`. Structured results: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch11_results.json`. Input details: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch11_final_inputs.txt`. Alert baseline: `batch11_alert_baseline.json`. Alert evidence: `batch11_all_window_alerts.json` and `batch11_alert_evidence.json`. Synthetic checks: `batch11_synthetic_checks.json`. Source health: `batch11_source_health.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 61 | T1614.001 | Discover System Language with chcp — `d91473ca-944e-477a-b484-0e80217cd789` | PASS | Ran `chcp`; exit code 0. Read-only, no cleanup. |
| 62 | T1069.001 | Basic Permission Groups Discovery Windows (Local) — `1f454dd6-e134-44df-bebb-67de70fb6cd8` | PASS | Ran `net localgroup` and `net localgroup "Administrators"`; exit code 0. No writes, no cleanup. |
| 63 | T1135 | View available share drives — `ab39a04f-0c93-4540-9ff2-83f862c385ae` | PASS | Ran `net share`; exit code 0. Read-only local share enumeration, no cleanup. |
| 64 | T1087.001 | Enumerate all accounts on Windows (Local) — `80887bec-5a9b-4efc-a81d-f83eb2eb32ab` | PASS | Ran local account/group enumeration, `dir c:\Users\`, and `cmdkey.exe /list`; exit code 0. No writes, no cleanup. |
| 65 | T1027 | Execute base64-encoded PowerShell — `a50d5a97-2531-499e-a1de-5544c74432c6` | PASS | Encoded and ran the benign override `Write-Host ART_B11_T1027`; exit code 0. No file or download. |
| 66 | T1059.001 | PowerShell Command Execution — `a538de64-1c74-46ed-aa60-b995ed302598` | PASS | Ran the reviewed default base64 payload, which decodes to a benign `Write-Host 'Hello, from PowerShell!'`; exit code 0. |
| 67 | T1140 | Deobfuscate/Decode Files Or Information — `dc6fe391-69e6-4506-bd06-ea5eeb4082f8` | PASS | `certutil -encode`/`-decode` used a disposable text fixture override, not `calc.exe`; exit code 0. Atomic cleanup removed both temp outputs. |
| 68 | T1074.001 | Zip a Folder with PowerShell for Staging in Temp — `a57fbe4b-3440-452a-88a7-943531ac872a` | PASS | Archived one disposable temp text file to `%TEMP%\Folder_to_zip.zip`; exit code 0. Cleanup passed the same `output_file` override and removed the archive. |
| 69 | T1547.001 | Reg Key Run — `e55be3fd-3521-4610-9d1a-e210e42dcf05` | PASS | Added the harmless default `HKCU\...\Run\Atomic Red Team` value; exit code 0. Cleanup removed the exact value. |
| 70 | T1053.005 | Scheduled task Local — `42f53695-ad4a-4546-abb6-7d837f644a71` | PASS | Created one-shot task `spawn` with `hostname.exe` at a future time; exit code 0. Cleanup deleted the task before execution time. |

### Batch 11 summary

| Measure | Count |
|---:|---:|
| Techniques in batch | 10 |
| Atomic tests executed | 10 |
| Passed at execution | 10 |
| Partial | 0 |
| Failed | 0 |
| Not run / excluded during selection | 1 (`T1047`, `wmic.exe` absent) |
| Cleanup command executions | 4 |

Updated overall position after Batch 11: **51 techniques executed**: 45 PASS, 6 PARTIAL, 0 FAILED. The Priority-50 register still has 19 not executed; Batch 10 and Batch 11 are additional to that cohort.

### Batch 11 post-run verification

- `%TEMP%\ART_B11_T1140_source.txt`: absent after manual cleanup.
- `%TEMP%\ART_B11_T1074_source.txt`: absent after manual cleanup.
- `%TEMP%\T1140_calc.txt`: absent after atomic cleanup.
- `%TEMP%\T1140_calc_decoded.exe`: absent after atomic cleanup.
- `%TEMP%\Folder_to_zip.zip`: absent after atomic cleanup.
- `HKCU\...\Run\Atomic Red Team`: absent after atomic cleanup.
- Scheduled task `spawn`: absent after atomic cleanup (`schtasks /query` exit code 1).
- No payload files, processes, persistence artifacts, or fetched binaries remained from this batch.

### Batch 11 detection validation

Pre-run alert baseline at `2026-11-27T06:01:20Z` contained 1,000 non-synthetic alerts with maximum ID `14628` and latest timestamp `2026-11-27T05:57:52Z`. The batch ran from `06:01:39Z` to `06:01:47Z`. A query for `2026-11-27T06:00:00Z`–`06:10:00Z` returned **80 new non-synthetic alerts**, IDs `14629`–`14708`, from `DESKTOP-ICPB9V9`.

Real rule-backed alerts attributable to Batch 11 commands:

| Technique / command | Rule | Alert count | Evidence |
|---|---:|---:|---|
| T1135 `net share` / `net1 share` | 5878 | 4 | Command lines from the atomic execution window |
| T1140 `certutil -decode ...T1140_calc.txt ...T1140_calc_decoded.exe` | 5624 | 2 | Exact temp paths used by the text-fixture test |
| T1547.001 Run-key registry write | 5138 | 2 | Sysmon EventID 13, `TargetObject=...\Run\Atomic Red Team` |
| T1547 parent roll-up | 5765 | 2 | Same Sysmon EventID 13 Run-key event |

Generic or cleanup-related alerts also appeared:

- Rule `5011` / `T1087` produced 54 discovery-burst alerts. The mapped T1069.001 rule `5607` and T1087.001 rule `5608` did not fire. The generic rule did match the exact T1087.001 command line containing `net user`, `cmdkey.exe /list`, and `net localgroup`, plus the T1069.001 `net localgroup` commands.
- Rules `5802` / `T1070` and `5775` / `T1070.009` produced 8 alerts each from `REG DELETE` and `SCHTASKS /Delete` cleanup commands. These are cleanup artifacts, not detection of the scheduled-task creation or Run-key creation under test.
- No persisted alerts were found for T1614.001, T1027, T1059.001, T1074.001, or T1053.005 creation, despite their commands executing successfully.

Synthetic matcher/fixture checks were also run for all ten Batch 11 techniques. Six returned `passed`; four returned `partial` because some mapped rules had no fixture or were unavailable/not testable, not because a fixture failed:

| Technique | Overall | Rule detail |
|---|---|---|
| T1614.001 | passed | 5900 passed |
| T1069.001 | passed | 5607 passed |
| T1135 | passed | 5878 passed |
| T1087.001 | passed | 5608 passed |
| T1027 | passed | 5843 passed |
| T1059.001 | partial | 4102, 4301, 5695, 5696, 6017 passed; 9201 and 9205 not testable |
| T1140 | passed | 5624 passed |
| T1074.001 | partial | 5510 passed; 9224, 9226, 9227 not testable |
| T1547.001 | partial | 5138 passed; 5004 unavailable, 5005 unavailable |
| T1053.005 | partial | 5119, 5120, 5726 passed; 4305 no fixtures, 9201 not testable |

Post-run source health at `2026-11-27T06:03:01Z` still reported `windows-sysmon` healthy with 9,382 sampled events and `windows-events` healthy with 618 sampled events. Security 4688, PowerShell Operational, and System remained unverified, which is consistent with no alerts from the encoded-PowerShell tests.

Batch 11 therefore adds **three techniques with real mapped rule-backed alerts** (T1135, T1140, T1547.001), one generic-rule match for T1087.001/T1069.001 rather than their mapped rules, and matcher/fixture validation for all ten techniques. It is still partial validation, not full validated coverage.

## Batch 12 — discovery, masquerading, and hidden-artifact tests with live alert capture — 2026-11-27

Batch 12 added ten more previously unexecuted Windows atomics, still non-elevated, download-free, and payload-free. It included the first masquerading and hidden-artifact tests in this campaign. No elevated test was used because the executing session is not an administrator; the batched elevated candidates were left for a separately authorized run.

Pre-run alert baseline at `2026-11-27T06:09:42Z`: 1,000 non-synthetic alerts, maximum ID `14714`, latest event timestamp `2026-11-27T06:02:51Z`. Execution ran `06:14:35Z`–`06:14:57Z`; two corrected retries ran `06:15:53Z`–`06:15:59Z`.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch12_transcript.txt`. Structured results: `batch12_results.json` and `batch12_retry_results.json`. Exact inputs: `batch12_inputs.txt`. Alert evidence: `batch12_all_window_alerts.json`, `batch12_alert_evidence.json`. Synthetic checks: `batch12_synthetic_checks.json`. Source health: `batch12_source_health_pre.json`, `batch12_source_health_post.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 71 | T1201 | Examine local password policy — `4588d243-f24e-4549-b2e3-e627acc089f6` | PASS | `net accounts`; exit code 0. Local policy query only; no `/domain`. |
| 72 | T1652 | Device Driver Discovery — `235b30a2-e5b1-441f-9705-be6231c88ddd` | PASS | `driverquery /v /fo list` and `/si /fo list`; exit code 0. Inventory only; no driver changes. |
| 73 | T1654 | Enumerate Windows Security Log via WevtUtil — `fef0ace1-3550-4bf1-a075-9fea55a778dd` | PASS | `wevtutil enum-logs`; exit code 0. Read-only log-name listing; no clearing/disabling. |
| 74 | T1615 | Display group policy information via gpresult — `0976990f-53b1-4d3f-a185-6df5be429d3b` | PASS | `gpresult /z`; exit code 0. Read-only local GPO result query. |
| 75 | T1497.001 | WMI manufacturer/model virtualization check — `4a41089a-48e0-47aa-82cb-5b81a463bc78` | PASS | Read-only `Win32_ComputerSystem` query; exit code 0. |
| 76 | T1202 | Indirect execution via `pcalua.exe` — `cecfea7a-5f03-4cdd-8bc8-6f7c22862440` | PASS | Built-in `pcalua.exe -a calc.exe`; exit code 0. Two newly started calculator processes were stopped by start-time filter. |
| 77 | T1036.003 | Masquerading as `notepad.exe` — `3a2a578b-0a01-46e4-92e3-62e2859b42f0` | PARTIAL | `cscript.exe` copied to `%APPDATA%\notepad.exe`, but the copy exited 1 because `cscript` had no script argument. Retried with `c3d24a39-2bfe-4c6a-b064-90cd73896cb0` (`cmd.exe` copied as `svchost.exe` in user temp); retry PASS, exit code 0, spawned PID stopped by the atomic. |
| 78 | T1036.002 | Right-to-left override batch file — `d7c03c7e-31cd-43c7-859a-ec053f73b23a` | PARTIAL | First attempt lost the unquoted temp-path override. Retry created the file, but Windows Defender blocked `Start-Process` with “file contains a virus or potentially unwanted software.” The file was removed by cleanup; no bypass was attempted. |
| 79 | T1036.005 | C# assembly named `svchost.exe` — `35eb8d16-9820-4423-a2a1-90c4f5edd9ca` | PASS | `Add-Type` compiled a tiny benign assembly in `%TEMP%\ART_B12_T1036.005`; exit code 0; cleanup removed it. |
| 80 | T1564.004 | ADS command execution — `17e7637a-ddaf-4a82-8622-377e20de8fdb` | PASS | Benign `echo` written to and run from an alternate data stream under temp; exit code 0; base file deleted by cleanup. |

### Batch 12 summary

| Measure | Count |
|---:|---:|
| Techniques in batch | 10 |
| Atomic tests initially executed | 10 |
| Initial PASS | 8 |
| Initial PARTIAL | 2 |
| Corrected retries | 2 |
| Final PASS after retry | 9 |
| Final PARTIAL | 1 (`T1036.002`, blocked by Defender) |
| Failed | 0 |

Updated overall position after Batch 12: **61 techniques executed**: 54 PASS, 7 PARTIAL, 0 FAILED. The Priority-50 register still has 19 not executed; Batches 10–12 are additional to that cohort.

### Batch 12 post-run verification

- `%APPDATA%\notepad.exe`: absent after atomic cleanup.
- `%TEMP%\ART_B12_T1036.005\svchost.exe`: absent after atomic cleanup.
- `%TEMP%\ART_B12_RETRY_T1036.003\svchost.exe`: absent after atomic cleanup.
- `%TEMP%\ART_B12_T1564.004_has_ads_cmd.txt` and its ADS: absent after atomic cleanup.
- `%TEMP%\ART_B12_T1036.002` and `%TEMP%\ART_B12_RETRY_T1036.002`: empty; RTLO `.bat` files absent.
- No `calc.exe` or `cscript.exe` processes remained from the tests. One pre-existing `notepad.exe` process started before the batch was left untouched.
- No persistence artifacts, payloads, downloads, or fetched binaries remained.

### Batch 12 detection validation

A query for `2026-11-27T06:14:00Z`–`06:17:00Z` returned **66 new non-synthetic alerts**, IDs `14715`–`14780`, all from host `DESKTOP-ICPB9V9`, with `synthetic=false`.

Real mapped rule-backed alerts attributable to Batch 12 commands:

| Technique / command | Rule | Alert count | Evidence |
|---|---:|---:|---|
| T1201 `net accounts` / `net1 accounts` | 5681 | 4 | Exact `CommandLine` values from the atomic window |
| T1652 `driverquery.exe /v /fo list` | 5881 | 4 | Exact command lines and PowerShell parent |
| T1497.001 `Get-WmiObject Win32_ComputerSystem` | 5897 | 2 | Exact PowerShell command line |
| T1202 `pcalua.exe -a calc.exe` | 5753 | 4 | Exact parent/child command lines |
| T1036.005 temp `svchost.exe` execution | 5833 | 4 | Temp path plus `Add-Type` parent command line |
| T1036.005 parent technique roll-up | 5830 | 6 | Same masquerade events |
| T1036.003 retry: `cmd.exe` copied to temp `svchost.exe` | 5823 | 2 | Retry `06:15:54Z` command line |

Related alerts that were not mapped technique detections for this batch: rule `5011` / `T1087` produced 36 discovery-burst alerts from the read-only enumeration commands; rules `5843` / `T1027` and `5675` / `T1027.004` each produced 2 alerts from `csc.exe` during the local `Add-Type` compile. These are genuine events but are collateral to the technique under test.

No persisted alerts were found for T1654 (`wevtutil enum-logs`, mapped rule 5879), T1615 (`gpresult /z`, mapped rule 5853), T1564.004 (mapped rule 5660 expects PowerShell ADS activity), or T1036.002 (execution blocked by Defender). This is a rule-coverage gap, not a collector gap: the source-health snapshot at `2026-11-27T06:16:10Z` still showed `windows-sysmon` healthy with 9,367 sampled events and `windows-events` healthy with 633; Security, PowerShell Operational, and System remained unverified.

Synthetic matcher/fixture checks for all ten Batch 12 techniques produced six `passed` and four `partial` results. All `partial` results were due to correlation rules marked not testable, not fixture failures:

| Technique | Overall | Rule detail |
|---|---|---|
| T1201 | partial | 5681 passed; 9207 not testable |
| T1652 | passed | 5881 passed |
| T1654 | passed | 5879 passed |
| T1615 | partial | 5853 passed; 9223 not testable |
| T1497.001 | passed | 5897 passed |
| T1202 | partial | 5753 passed; 9214 and 9217 not testable |
| T1036.003 | partial | 5823 passed; 9221 not testable |
| T1036.002 | passed | 5832 passed |
| T1036.005 | passed | 5833 passed |
| T1564.004 | passed | 5660 passed |

Batch 12 adds **six techniques with real mapped rule-backed alerts** (T1201, T1652, T1497.001, T1202, T1036.005, T1036.003) and matcher/fixture validation for all ten. It remains partial validation, not full validated coverage.

## Batch 13 — advanced local script, LOLBin, and registry tests — 2026-11-27

Batch 13 moved into more advanced territory: local scriptlets, signed-script and LOLBin execution, MSBuild inline tasks, a reversible HKCU registry value, a dedicated ACL target, and PowerShell history behavior. All ten candidates were non-elevated, download-free, and built from locally created benign stubs. No UAC bypass was attempted; the executing session was not an administrator.

Pre-run baseline at `2026-11-27T06:22:18Z`: 1,000 non-synthetic alerts, max ID `14780`, latest event `06:15:59Z`. Main execution ran `06:24:36Z`–`06:27:46Z`; the corrected JScript retry ran `06:28:24Z`–`06:28:27Z`.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch13_transcript.txt`. Spec: `batch13_spec.json`. Results: `batch13_results.json` and `batch13_retry_results.json`. Exact inputs: `batch13_inputs.txt`. Alert evidence: `batch13_all_window_alerts.json`, `batch13_alert_evidence.json`. Synthetic checks: `batch13_synthetic_checks.json`. Source health: `batch13_source_health_pre.json`, `batch13_source_health_post.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 81 | T1036.007 | File Extension Masquerading — `c7fa0c3b-b57f-4cba-9118-863bf4e653fc` | PARTIAL | Nine benign masqueraded temp copies were created from `whoami.exe` and echo-only VBS/PS1 stubs. Execution timed out after 90 seconds with `exit -1073741502`. Atomic cleanup removed all copies. |
| 82 | T1059.007 | JScript execution via `cscript` — `01d75adf-ca1b-4dd1-ac96-7c9550ad1035` | PARTIAL → PASS | Initial local stub had a JScript syntax error (exit 1). Retry with `WScript.Echo("T1059.007");` passed with exit code 0. Output file removed by atomic cleanup. |
| 83 | T1112 | Ursnif Malware Registry Key Creation — `c375558d-7c25-45e9-bd64-7b23a97c1db0` | PASS | Created inert binary value under `HKCU\Software\AppDataLow\...`; key did not exist beforehand. Cleanup removed it; `REGKEY_AFTER=False`. |
| 84 | T1127.001 | MSBuild inline task execution — `58742c0f-cb01-44cd-a60b-fb26e8871c93` | PASS | Built a tiny local XML project with built-in `msbuild.exe`; exit code 0. Project file deleted manually after execution. |
| 85 | T1216.001 | PubPrn.vbs signed-script bypass — `9dd29a1f-1e16-4862-be83-913b10a88f6c` | PARTIAL | Ran `pubprn.vbs` with a local echo-only scriptlet; exit code 1. No download was used. Scriptlet deleted manually afterward. |
| 86 | T1218.005 | Mshta JavaScript GetObject local scriptlet — `1483fab9-4f52-4217-a9ce-daa9d7747cae` | BLOCKED | `Invoke-AtomicTest` could not start the process: “Access is denied.” No bypass was attempted. Local scriptlet was deleted by post-check. |
| 87 | T1218.010 | Regsvr32 local COM scriptlet execution — `449aa403-6aba-47ce-8a37-247d21ef0306` | PARTIAL | `regsvr32 /s /u /i` with a local scriptlet timed out after 90 seconds (`exit -1`). No `CyberCoreBatch13.SafeTest` COM registration remained; scriptlet deleted. |
| 88 | T1218.011 | Rundll32 VBScript command execution — `638730e7-7aed-43dc-bf8c-8117f805f5bb` | BLOCKED | Process start returned “Access is denied.” Override used `cmd.exe /c exit`, so no GUI process was left. No bypass was attempted. |
| 89 | T1222.001 | `icacls` grant on dedicated folder — `a8206bcc-f282-40a9-a389-05d9c0263485` | PASS | Granted `:F` to `%USERNAME%` on a dedicated empty `C:\Users\Public\T1222.001_cacls` folder; exit code 0. ACL reset and folder removed afterward. |
| 90 | T1070.003 | Prevent PowerShell history logging — `2f898b81-3e97-4abb-bc3f-a95138988370` | PASS | Set `PSReadLine` history style to `SaveNothing`; atomic cleanup and saved-original restore returned `SaveIncrementally`. No history file was deleted. |

### Batch 13 summary

| Measure | Count |
|---:|---:|
| Techniques in batch | 10 |
| Initial PASS | 5 |
| Initial PARTIAL | 3 |
| Initial BLOCKED | 2 |
| Corrected retries | 1 |
| Final PASS | 5 |
| Final PARTIAL (including blocked) | 5 |
| Failed | 0 |

Updated overall position after Batch 13: **71 techniques executed**: 59 PASS, 12 PARTIAL, 0 FAILED. The Priority-50 register still has 19 not executed; Batches 10–13 are additional to that cohort.

### Batch 13 post-run verification

- All nine `T1036.007_masquerading.*` temp copies and both source stubs: absent.
- `%TEMP%\T1059.007.out.txt` and `T1059.007.sys_info.js`: absent.
- `HKCU\Software\AppDataLow\Software\Microsoft\3A861D62-51E0-15700F2219A4`: absent (was absent before the test).
- `%LOCALAPPDATA%\Temp\T1127.001.csproj`: absent.
- `%TEMP%\T1216.001.sct`, `T1218.005.sct`, and `T1218.010.sct`: absent.
- `HKEY_CLASSES_ROOT\CyberCoreBatch13.SafeTest`: absent.
- `C:\Users\Public\T1222.001_cacls`: absent; ACL reset before removal.
- `%TEMP%\T1070.003.history.style`: absent; history style restored to its original value.
- No test-started `whoami`, `wscript`, `cscript`, `mshta`, `regsvr32`, `rundll32`, or `calc` processes remained.

### Batch 13 detection validation

A query for `2026-11-27T06:24:00Z`–`06:30:00Z` returned **88 new non-synthetic alerts**, IDs `14781`–`14868`, all from `DESKTOP-ICPB9V9` with `synthetic=false`.

Real mapped rule-backed alerts attributable to Batch 13 commands:

| Technique / command | Rule | Alert count | Evidence |
|---|---:|---:|---|
| T1036.007 masquerade temp filenames | 5816 | 2 | Exact `T1036.007_masquerading.*` paths, but matched on cleanup `del` command lines |
| T1036 parent roll-up | 5830 | 2 | Same cleanup command lines |
| T1127.001 `msbuild.exe` with temp project | 5754 | 4 | Exact MSBuild command and spawned `cmd.exe` |
| T1216.001 `pubprn.vbs` with local scriptlet | 5793 | 2 | Exact `cscript.exe /b ... script:C:\...\T1216.001.sct` command line |
| T1216 parent roll-up | 5813 | 2 | Same `cscript.exe` event |
| T1222.001 `icacls ... /grant MATEKKPC06:F` | 5825 | 2 | Exact command on the dedicated Public folder |
| T1222 parent roll-up | 5828 | 2 | Same `icacls` event |

Related but not mapped technique detections for this batch: rule `5011` / `T1087` produced 54 discovery-burst alerts from the `whoami.exe` masquerade copies; rule `5729` / `T1059.005` produced 4 `cscript` alerts; rule `5697` / `T1055` produced 4 alerts; rules `5775` / `5802` produced 8 alerts from the `reg delete` cleanup; correlation rule `9217` produced 2 alerts. No alerts were found for T1112's `reg add`, T1218.005, T1218.010, T1218.011, or T1070.003.

Synthetic matcher/fixture checks for all ten Batch 13 techniques returned nine `passed` and one `partial`:

| Technique | Overall | Rule detail |
|---|---|---|
| T1036.007 | passed | 5816 passed |
| T1059.007 | passed | 5114, 5729, 6009 passed |
| T1112 | partial | 5151, 5713 passed; 9203 not testable |
| T1127.001 | passed | 5117 passed |
| T1216.001 | passed | 5793 passed |
| T1218.005 | passed | 5110 passed |
| T1218.010 | passed | 5111 passed |
| T1218.011 | passed | 5112, 5727 passed |
| T1222.001 | passed | 5825 passed |
| T1070.003 | passed | 5655 passed |

Post-run source health at `2026-11-27T06:28:37Z` still reported `windows-sysmon` healthy with 9,238 sampled events and `windows-events` healthy with 762; Security, PowerShell Operational, and System remained unverified.

Batch 13 adds **four techniques with real mapped rule-backed alerts** (T1036.007, T1127.001, T1216.001, T1222.001) and matcher/fixture validation for all ten. It remains partial validation, not full validated coverage.

## Batch 14 — collection, staging, transfer encoding, and ACL enumeration — 2026-11-27

Batch 14 extended into collection/archive staging, loopback-only port and ICMP transfer simulations, encoded HTTP POST, short CPU load, security-tool enumeration, compression, and read-only service ACL review. All ten tests were non-elevated and download-free. No UAC bypass or security-control bypass was attempted; the executing session was not an administrator. Every network target was loopback-only.

Pre-run baseline at `2026-11-27T06:39:01Z`: 1,000 non-synthetic alerts, max ID `14870`, latest event `06:28:37Z`. Main execution ran `06:46:49Z`–`06:47:17Z`; the corrected T1132.001 retry ran `06:48:04Z`–`06:48:09Z`.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch14_transcript.txt`. Spec: `batch14_spec.json`. Results: `batch14_results.json` and `batch14_retry_results.json`. Exact inputs: `batch14_inputs.txt`. Alert evidence: `batch14_all_window_alerts.json`. Synthetic checks: `batch14_synthetic_checks.json`. Source health: `batch14_source_health_pre.json`, `batch14_source_health_post.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 91 | T1005 | Search files of interest and save them to a single zip — `d3d9af44-b8ad-4375-8b0a-4bff4b7e419c` | PASS* | Zipped `lmhosts.sam` from `C:\Windows\System32\drivers\etc` into a temp-only `data.zip`. The built-in cleanup failed because its `$outputZip` variable is undefined in the cleanup scope (`C:\data.zip`); manual removal deleted the zip and staging directory. |
| 92 | T1046 | Port-Scanning /24 Subnet with PowerShell — `05df2a79-dba6-4088-a804-9ca0802ca8e4` | PASS | Loopback-only list override `127.0.0.1,127.0.0.1`, ports `80,445`, 100 ms timeout; exit code 0. Port 445 was reported open. |
| 93 | T1048.003 | Exfiltration Over Alternative Protocol - ICMP — `dd4b4421-2e25-4593-90ae-7021947ad12e` | PASS | Sent the local `hosts` file as ICMP payload bytes to `127.0.0.1`; exit code 0. No external destination. |
| 94 | T1132.001 | XOR Encoded data — `c3ed6d2a-e3ad-400d-ad78-bbfdbfeacc08` | PARTIAL → PASS | Initial POST to `http://127.0.0.1/` was refused (WebException) with exit code 0. Retry used a bounded local TCP listener on `127.0.0.1:18765`, returned HTTP 200, and exited 0. Listener job was removed. |
| 95 | T1496 | Windows - Simulate CPU Load with PowerShell — `44315fb0-f78d-4cef-b10f-cf21c1fe2c75` | PASS | Two jobs for five seconds using short overrides; exit code 0. No test jobs remained after the runner exited. |
| 96 | T1518.001 | Security Software Discovery - powershell — `7f566051-f033-49fb-89de-b6bacab730f0` | PASS | Read-only process description/name queries; exit code 0. This GUID is non-elevated; other T1518.001 variants still require separate handling. |
| 97 | T1560 | Compress Data for Exfiltration With PowerShell — `41410c60-614d-4b9d-b66e-b0192dd9c597` | PASS | Compressed `C:\Windows\System32\drivers\etc` into a temp-only zip; exit code 0. Atomic cleanup removed the zip. |
| 98 | T1560.001 | Compress a File for Exfiltration using Makecab — `2a7bc405-9555-4f49-ace2-b2ae2941d629` | PASS | Used the existing `hosts` file as input and a temp CAB output, avoiding the dependency's `C:\Temp\sam.hiv` prerequisite; exit code 0. Cleanup removed the CAB. |
| 99 | T1574.011 | Service Registry Permissions Weakness — `f7536d63-7fd4-466f-89da-7e48d550752a` | PASS | Read-only `get-acl` enumeration of HKLM service keys with `spooler` as the named service; exit code 0. No registry changes. |
| 100 | T1025 | Identify Documents on USB and Removable Media via PowerShell — `0b29f7e3-a050-44b7-bf05-9fb86af1ec2e` | PASS | Read-only `Get-Volume` enumeration reported “No removable media.”; exit code 0. |

\* PASS is recorded on atomic exit code 0. The T1005 cleanup defect is called out explicitly; the artifact was removed manually and verified absent.

### Batch 14 summary

| Measure | Count |
|---:|---:|
| Techniques in batch | 10 |
| Initial PASS | 9 |
| Initial PARTIAL | 1 |
| Corrected retries | 1 |
| Final PASS | 10 |
| Final PARTIAL | 0 |
| Failed | 0 |

Updated overall position after Batch 14: **81 techniques executed**: 69 PASS, 12 PARTIAL, 0 FAILED. The Priority-50 register still has 19 not executed; Batches 10–14 are additional to that cohort.

### Batch 14 post-run verification

- `%TEMP%\ART-T1005\data.zip` and the `ART-T1005` directory: absent after manual cleanup.
- `%TEMP%\ART-T1560-data.zip`, `%TEMP%\ART-T1560-output.cab`, `C:\Temp\sam.hiv`, `C:\Temp\art.zip`, and `C:\data.zip`: absent.
- No `Get-Job` entries and no test-started PowerShell, `cmd`, `makecab`, or `ping` processes remained.
- No service, registry, or filesystem configuration was changed outside the temporary test artifacts.

### Batch 14 detection validation

A query for `2026-11-27T06:46:00Z`–`06:49:00Z` returned **32 new non-synthetic alerts**, IDs `14875`–`14906`, all from `DESKTOP-ICPB9V9`:

| Rule | Technique label | Count | Cause observed in log |
|---|---|---:|---|
| 5011 | T1087 | 28 | Generic discovery-burst rule triggered by `whoami.exe` process-create events around each atomic invocation |
| 5009 | T1003.002 | 4 | Generic SAM/NTDS rule matched `sam` inside the T1005 command prefix (`C:\Windows\System32\drivers\etc` / `.sam`); two later alerts came from manual verification commands |

**No technique-mapped rule fired for any of the ten Batch 14 techniques.** Mapped rules 5501 (T1005), 5141/6007 (T1046), 5633 (T1048.003), 5985 (T1132.001), 4003 (T1496), 5669 (T1518.001), 5018 (T1560), 5610 (T1560.001), 5755 (T1574.011), and 5502 (T1025) produced zero alerts.

The exported Sysmon alert log truncates `CommandLine` at the beginning of the inline script block, for example `CommandLine: "powershell.exe" & {$start`. Later tokens such as `Compress-Archive`, `makecab`, `bxor`, `Get-Volume`, and `get-acl` were not present in the stored alert text. This is consistent with the mapped rules not matching, but it does not by itself prove the rule engine saw only the truncated value. `/api/events/normalized` still returned HTTP 503, so normalized full command lines could not be inspected to confirm the hypothesis. This is recorded as an open rule/visibility gap, not as validated coverage.

Synthetic matcher/fixture checks for the ten techniques returned four `passed`, four `partial`, and two `not_testable`:

| Technique | Overall | Rule detail |
|---|---|---|
| T1005 | partial | 5501 passed; 9224 not testable |
| T1046 | passed | 5141, 6007 passed |
| T1048.003 | passed | 5633 passed |
| T1132.001 | passed | 5985 passed |
| T1496 | not_testable | 4003 has no fixtures |
| T1518.001 | passed | 5669 passed |
| T1560 | not_testable | 5018 unavailable |
| T1560.001 | passed | 5610 passed |
| T1574.011 | partial | 5755 passed; 9211 not testable |
| T1025 | partial | 5502 passed; 9225 not testable |

Eight Batch 14 techniques therefore have synthetic matcher/fixture evidence; T1496 and T1560 do not. Post-run source health at `2026-11-27T06:48:47Z` reported `windows-sysmon` healthy with 8,986 sampled events and `windows-events` healthy with 1,014; Security, PowerShell Operational, and System remained unverified because of the sample limit.

Batch 14 adds **zero techniques with real mapped rule-backed alerts**. It remains execution evidence plus matcher/fixture evidence for a subset, and it must not be counted as detection coverage.

## Batch 15 — obfuscated carriers, hidden filenames, and indirect scripts — 2026-11-27

Batch 15 ran ten payload-free atomic tests covering **seven unique technique IDs** (four T1027.009 carrier variants). All tests were non-elevated and used temp-only artifacts; no downloaded payloads, no UAC bypass, and no security-control changes. `manage-bde.wsf` was absent on this host, so its candidate was replaced with a verified WSF carrier test before execution.

Pre-run baseline at `2026-11-27T06:52:36Z`: 1,000 non-synthetic alerts, max ID `14908`, latest event `06:50:47Z`. Execution ran `06:59:27Z`–`06:59:45Z`.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch15_transcript.txt`. Spec: `batch15_spec.json`. Results: `batch15_results.json`. Exact inputs: `batch15_inputs.txt`. Alert evidence: `batch15_all_window_alerts.json`. Synthetic checks: `batch15_synthetic_checks.json`. Source health: `batch15_source_health_pre.json`, `batch15_source_health_post.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 101 | T1027.001 | Pad Binary to Change Hash — `a374947c-2573-4a51-8da8-4e42539f33e0` | PASS | Copied `cmd.exe` to a temp target manually to satisfy the local dependency, then appended two bytes; exit code 0. Cleanup removed the file. |
| 102 | T1027.009 | Payload overlay in carrier EXE — `09b8f49c-58b8-49f4-bec7-d80d9163fb5c` | PASS | Wrote 128 bytes plus a simulated MZ header string to a temp `.exe`; never executed. Cleanup removed it. |
| 103 | T1027.009 | Base64 string in INI carrier — `1920a80e-7376-4d9f-afe9-1c7f8b0882ba` | PASS | Wrote benign INI text with an embedded simulated payload string; cleanup removed it. |
| 104 | T1027.009 | Base64 string in PowerShell script carrier — `8112d9ba-fac8-41c3-9aa9-595246be967a` | PASS | Wrote a string-assignment `.ps1`, not executed; cleanup removed it. |
| 105 | T1027.009 | Base64 string in WSF carrier — `f989c010-dc48-41e7-83b8-a0b781e76a0f` | PASS | Wrote an inert WSF with a constant string, not executed; cleanup removed it. |
| 106 | T1027.017 | Inline JavaScript in SVG — `de3ac2f1-41e7-411a-be75-2ba35354d181` | PASS | Generated a temp SVG with script text; not opened in a browser. Cleanup removed it. |
| 107 | T1027.018 | Zero-width space filename — `5917f0fd-c6d4-4af8-b89d-f3db06349c49` | PASS | Created a benign `secret\u200b.txt`; cleanup removed it. Wildcard check confirmed zero leftovers. |
| 108 | T1036 | File extension restoration via `esentutl` — `ba3f1b66-0c42-4cef-b316-12cff72b70db` | PASS | Copied benign text from `.txt` to `.exe` with signed `esentutl`; never executed. Cleanup removed both files and the staging directory. |
| 109 | T1564.003 | Hidden Window — `f151ee37-9e2b-47e6-80e4-550b9f999b7a` | PASS | Launched a hidden PowerShell that only wrote text and exited; no GUI process. |
| 110 | T1216.002 | SyncAppvPublishingServer signed-script proxy — `275d963d-3f36-476c-8bef-a2a3960ee6eb` | PASS | Used the built-in VBS proxy with a benign `Write-Output`; exit code 0. |

### Batch 15 summary

| Measure | Count |
|---:|---:|
| Atomic tests in batch | 10 |
| Unique technique IDs | 7 |
| PASS | 10 |
| PARTIAL | 0 |
| Failed | 0 |

Updated overall position after Batch 15: **91 atomic test executions** across **88 unique technique IDs**: 79 PASS, 12 PARTIAL, 0 FAILED. Earlier batches counted one test per technique; Batch 15 is the first to repeat a technique ID, so both counts are recorded. The Priority-50 register still has 19 not executed; Batches 10–15 are additional to that cohort.

### Batch 15 post-run verification

- All five `ART_B15_*` temp artifacts, `T1027_017_script_element.svg`, and the zero-width-space text file: absent.
- `C:\Users\Public\Libraries\staging` and its `payload.txt`/`payload.exe`: absent.
- No jobs and no test-started PowerShell, `cmd`, `cscript`, `wscript`, or `esentutl` processes remained.

### Batch 15 detection validation

A query for `2026-11-27T06:59:00Z`–`07:01:00Z` returned **36 new non-synthetic alerts**, IDs `14921`–`14956`, all from `DESKTOP-ICPB9V9`. Every alert came from generic rule **5011** (T1087 discovery burst), triggered by `whoami.exe` process-create events around each invocation. **No technique-mapped rule fired for any Batch 15 test.** The same inline-command truncation caveat from Batch 14 applies.

Synthetic matcher/fixture checks were available for four of the seven unique technique IDs:

| Technique | Overall | Rule detail |
|---|---|---|
| T1027.001 | passed | 5922 passed |
| T1027.009 | passed | 5926 passed |
| T1036 | passed | 5830 passed |
| T1564.003 | passed | 5659 passed |
| T1027.017 | no mapping | `/test` returned 404; no entry in `backend/attack_coverage.json` |
| T1027.018 | no mapping | `/test` returned 404; no entry in `backend/attack_coverage.json` |
| T1216.002 | no mapping | `/test` returned 404; no entry in `backend/attack_coverage.json` |

Post-run source health at `2026-11-27T07:00:07Z` reported `windows-sysmon` healthy with 8,758 sampled events and `windows-events` healthy with 1,242; Security, PowerShell Operational, and System remained unverified.

Batch 15 adds **zero techniques with real mapped rule-backed alerts** and four techniques with synthetic matcher evidence. It is execution evidence plus partial matcher evidence, not detection coverage.

## Batch 16 — discovery, loopback transfer, screen capture, and browser bookmarks — 2026-11-27

Batch 16 ran ten payload-free atomic tests covering **nine unique technique IDs** (T1018 had two tests). All were non-elevated with external endpoints overridden to loopback; no payload downloads, no UAC bypass, and no security-control changes.

Execution ran `2026-11-27T07:05:33Z`–`07:06:02Z`. The alert window `07:04:00Z`–`07:10:00Z` returned 34 new non-synthetic alerts, IDs `14957`–`14990`, all from `DESKTOP-ICPB9V9`.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch16_transcript.txt`. Spec: `batch16_spec.json`. Results: `batch16_results.json`. Exact inputs: `batch16_inputs.txt`. Alert evidence: `batch16_all_window_alerts.json`. Synthetic checks: `batch16_synthetic_checks.json`. Retry/diagnostic transcript: `batch16_t1071_retry.txt`. Source health: `batch16_source_health_post.json`.

| # | Technique | Atomic test / GUID | Result | Notes |
|---:|---|---|---|---|
| 111 | T1012 | Inspect SystemStartOptions registry value — `96257079-cdc1-4aba-8705-3146e94b6dce` | PASS | Read-only `reg.exe query`; exit code 0. |
| 112 | T1016.001 | Internet connection check via ping — `e184b6bd-fb28-48aa-9a59-13012e33d7dc` | PASS | `ping -n 4 127.0.0.1`; external default overridden to loopback. |
| 113 | T1018 | Remote system discovery via `nltest` — `52ab5108-3f6f-42fb-8ba3-73bc054f22c8` | PASS | `nltest /dclist:127.0.0.1` returned `ERROR_NO_SUCH_DOMAIN` (host is WORKGROUP) but exit code 0. |
| 114 | T1018 | Remote system discovery via `arp` — `2d5a61f5-0447-4be4-944a-1f8530ed6574` | PASS | Read-only `arp -a`; exit code 0. |
| 115 | T1030 | Network data transfer in small chunks — `f0287b58-f4bc-40f6-87eb-692e126e7f8f` | PASS | Bounded loopback TCP listener on `127.0.0.1:18766` served a 1 KB chunked POST with HTTP 200; listener removed, sample file deleted. |
| 116 | T1071.001 | Malicious user agents — `81c13829-f6c9-45b8-85a6-053366d55297` | BLOCKED | Windows Defender blocked the command line (ThreatID `2147938691`) at `Process.Start()`, producing "Access is denied". Reproduced on one bounded retry. No bypass attempted. |
| 117 | T1113 | Screen capture via `CopyFromScreen` — `e9313014-985a-48ef-80d9-cde604ffc187` | PASS | Captured the lab desktop to a temp PNG; cleanup removed it. |
| 118 | T1217 | Firefox bookmarks discovery via `where` — `4312cdbc-79fc-4a9c-becc-53d49c734bc5` | PARTIAL | Exit code 1 because no `places.sqlite` exists on this host, but the process-create event fired rule 5851 (see below). |
| 119 | T1571 | Uncommon port test via `Test-NetConnection` — `21fe622f-8e53-4b31-ba83-6d333c2583f4` | PASS | Loopback probe to `127.0.0.1:8081`; expected connection failure, exit code 0. |
| 120 | T1680 | Local storage discovery via PSDrive — `3a4d51bd-b0f5-4249-821c-ba8997c42c00` | PASS | Read-only `Get-PSDrive`/`Get-Volume`; exit code 0. |

### Batch 16 summary

| Measure | Count |
|---:|---:|
| Atomic tests in batch | 10 |
| Unique technique IDs | 9 |
| PASS | 8 |
| PARTIAL | 1 |
| BLOCKED (Windows Defender) | 1 |
| Failed for other reasons | 0 |

Updated overall position after Batch 16: **101 atomic test executions** across **97 unique technique IDs**: 87 PASS, 13 PARTIAL, 1 BLOCKED, 0 other FAILED. The Priority-50 register still has 19 not executed; Batches 10–16 are additional to that cohort.

### Batch 16 post-run verification

- `T1030_sample.txt` and `ART_B16_T1113.png`: absent. The loopback listener job completed and was removed; zero jobs remained.
- No test-started PowerShell, `cmd`, `cscript`, `wscript`, or `esentutl` processes remained.

### Batch 16 detection validation

| Alert source | Rule | Technique | Count | Assessment |
|---|---|---|---:|---|
| Sysmon process-create | 5011 | T1087 | 28 | Generic discovery burst, not mapped to Batch 16 tests. |
| Sysmon process-create | 5697 | T1055 | 4 | Incidental: emitted during the 07:07:08Z Defender-blocked diagnostic retry, not from an intentional cross-process-injection atomic. Not counted as T1055 coverage. |
| Sysmon process-create | 5851 | T1217 | 2 | **Real mapped hit.** Matched `CommandLine: "cmd.exe" /c where /R C:\Users\ places.sqlite` with parent `run_batch16.ps1`, at 07:05:45Z during test #118. Two alerts are duplicate ingestion of the same process-create event. |

This is the first real mapped rule-backed alert since Batch 13. T1217 is therefore promoted in the alert-backed evidence set, but the atomic itself remains PARTIAL because no Firefox profile existed on the host; the detection value came from the process command line, not from finding bookmark data.

Synthetic matcher/fixture checks were available for eight of the nine unique technique IDs:

| Technique | Overall | Rule detail |
|---|---|---|
| T1012 | passed | 5875 passed |
| T1016.001 | passed | 5874 passed |
| T1018 | passed | 5136 passed, 6006 passed |
| T1030 | partial | 5982 passed, 9235 not_testable |
| T1071.001 | passed | 5857 passed |
| T1113 | passed | 5850 passed |
| T1217 | passed | 5851 passed |
| T1571 | passed | 5862 passed |
| T1680 | no mapping | `/test` returned 404; no entry in `backend/attack_coverage.json` |

Post-run source health at `2026-11-27T07:07:49Z` reported `windows-sysmon` healthy with 8,828 sampled events and `windows-events` healthy with 1,172; Security, PowerShell Operational, and System remained unverified.

Batch 16 adds **one technique with real mapped rule-backed alerts (T1217 / rule 5851)** and eight techniques with synthetic matcher evidence. T1071.001 was blocked by endpoint protection before its payload could execute, so its synthetic pass must not be treated as execution validation.

## Batch 17 — user-hive persistence, clipboard, IPC, LOLBins, and local compilers — 2026-11-27

Batch 17 ran ten payload-free atomic tests covering **ten unique technique IDs**. Every missing source/payload was replaced with a locally created inert stub; no `-GetPrereqs`, downloads, third-party binaries, or elevation were used.

Pre-run baseline at `2026-11-27T07:32:18Z`: 1,000 non-synthetic alerts, max ID `14992`, latest event `07:09:26Z`. Execution ran `07:34:00Z`–`07:42:18Z` including three bounded retries.

Transcript: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch17_transcript.txt`. Retry transcripts: `batch17_retry_transcript.txt`, `batch17_retry2_transcript.txt`, `batch17_retry3_transcript.txt`. Specs/results: `batch17_spec.json`, `batch17_results.json`, `batch17_retry*.json`. Exact inputs: `batch17_inputs.txt`. Alert evidence: `batch17_all_window_alerts.json`. Synthetic checks: `batch17_synthetic_checks.json`. Source health: `batch17_source_health_pre.json`, `batch17_source_health_post.json`.

| # | Technique | Atomic test / GUID | Final result | Notes |
|---:|---|---|---|---|
| 121 | T1546 | HKCU Command Processor AutoRun — `36b8dbf9-59b1-4e9b-a3bb-36e80563ef01` | PASS | Benign `whoami.exe` value; cleanup removed `AutoRun`; post-check confirmed absence. |
| 122 | T1115 | Clipboard store/execute — `0cd14633-58d4-4422-9ede-daa2c9474ae7` | PASS | Clipboard saved before, restored after; temp text removed. |
| 123 | T1559 | Create Named Pipe — `17521690-2183-460f-a182-5dfd6f9f0a7f` | PASS | In-memory named pipe held 30 s then disposed; no artifact. |
| 124 | T1218 | Gpscript logon option — `5bcda9cd-8e85-48fa-861d-b5a85d91d48c` | PASS | Built-in `gpscript.exe /logon`; no assigned logon scripts on this WORKGROUP host. |
| 125 | T1505.003 | Web Shell Written to Disk — `0a2ce662-1efa-496f-a472-2fe7b080db16` | PARTIAL → PASS after absolute-path retry | Three inert text stubs copied to temp drop dir; both dirs removed. |
| 126 | T1091 | USB Malware Spread Simulation — `d44b7297-622c-4be8-ad88-ec40d7563c75` | PASS | No removable drives present, so no file was written; exit code 0. |
| 127 | T1218.008 | Odbcconf Load Response File — `331ce274-f9c9-440b-9f8c-a1006e1fce0b` | TIMEOUT | Inert empty RSP caused `odbcconf.exe` to hang for the full 90 s on both attempts. The runner misclassified this as PASS (exit `-1` does not match its failure regex); it is recorded here as TIMEOUT, not a successful execution. Rule 5661 still fired on the process create. |
| 128 | T1127 | Jsc.exe compile JavaScript — `1ec1c269-d6bd-49e7-b71b-a461f7fa7bc8` | PARTIAL → PASS after third bounded retry | Needed a JScript.NET stub (`import System; Console.WriteLine(...)`); two earlier stubs failed to compile. Generated EXE was not executed by the atomic. |
| 129 | T1010 | List Process Main Windows via C# — `fe94a1c3-3e22-4dc9-9fdf-3a8bdbc10dc4` | PARTIAL → PASS after absolute-path retry | Benign `EnumWindows` stub compiled and ran, printing only window titles. |
| 130 | T1106 | CreateProcess via API — `99be2089-c52d-4a4a-b5c3-261ee42c8b62` | PARTIAL → PASS after absolute-path retry | Benign stub compiled and launched `hostname.exe`; no leftover process. |

### Batch 17 summary

| Measure | Count |
|---:|---:|
| Atomic tests in batch | 10 |
| Unique technique IDs | 10 |
| PASS | 9 |
| TIMEOUT | 1 |
| PARTIAL / FAILED after retry | 0 |

Updated overall position after Batch 17: **111 atomic test executions** across **107 unique technique IDs**: 96 PASS, 13 PARTIAL, 1 BLOCKED, 1 TIMEOUT, 0 other FAILED. The Priority-50 register still has 19 not executed; Batches 10–17 are additional to that cohort.

### Batch 17 post-run verification

- All stub files, compiled EXEs, copied JS files, web-shell src/drop directories, and the ODBCCONF RSP were absent after cleanup/post steps.
- Registry `AutoRun` value absent. Clipboard restored. No jobs and no test-started processes remained.

### Batch 17 detection validation

The window `07:33:00Z`–`07:45:00Z` returned 74 new non-synthetic alerts, IDs `14993`–`15066`, all from `DESKTOP-ICPB9V9`:

| Rule | Technique | Count | Assessment |
|---|---|---:|---|
| 5011 | T1087 | 58 | Generic discovery burst, not mapped to Batch 17 tests. |
| 5661 | T1218.008 | 4 | **Real mapped hit from its own test.** Matched `Image=C:\Windows\System32\odbcconf.exe; CommandLine=odbcconf.exe -f "ART_B17_T1218_008.rsp"` under parent `run_batch17.ps1`. |
| 5675 | T1027.004 | 6 | Incidental mapped hit from `csc.exe` compiling stubs in the user-writable temp path during T1010/T1106. T1027.004 was not an executed technique in this batch, so this is not promoted as T1027.004 coverage. |
| 5843 | T1027 | 6 | Incidental parent roll-up on the same `csc.exe` process creates. |

Synthetic matcher/fixture checks:

| Technique | Overall | Rule detail |
|---|---|---|
| T1546 | passed | 5764 passed |
| T1115 | partial | 5852 passed, 9222 not_testable |
| T1559 | passed | 5831 passed |
| T1218 | not_testable | 4302 no_fixtures, 9202 not_testable |
| T1505.003 | passed | 5692 passed |
| T1091 | passed | 5992 passed, 6052 passed |
| T1218.008 | passed | 5661 passed |
| T1127 | partial | 5754 passed, 9209 not_testable |
| T1010 | passed | 5999 passed |
| T1106 | passed | 5930 passed |

Post-run source health at `2026-11-27T07:42:28Z` reported `windows-sysmon` healthy with 8,772 sampled events and `windows-events` healthy with 1,228; Security, PowerShell Operational, and System remained unverified.

Batch 17 adds **one technique with real mapped rule-backed alerts from its own test (T1218.008 / 5661)** and nine techniques with synthetic matcher evidence. The T1027.x alerts were genuine but incidental to local compiler use and are not promoted.

## Revised summary, problems, and gaps — 2026-11-27

### What this work actually shows

This campaign began as a broad execution record and now includes partial detection validation. Across the Priority-50 work and the Batch 10-17 extensions, **111 atomic tests were executed** across **107 unique technique IDs**: 96 PASS, 13 PARTIAL, 1 BLOCKED, 1 TIMEOUT, and 0 other FAILED. The Priority-50 cohort itself remains closed at **31 executed**, 25 PASS, 6 PARTIAL, and 19 not executed. Batch 10 added ten new payload-free Windows discovery/command tests outside the original Priority-50 register; Batches 11–13 added ten each and captured live alerts for subsets; Batches 14 and 15 produced only generic alerts; Batch 16 regained a real mapped rule hit (T1217 / 5851) while one test was blocked by Windows Defender; Batch 17 added ten more with a mapped hit for T1218.008 / 5661 and one timeout.

The strongest result is operational: most selected atomics ran to completion, cleanup was checked, endpoint-blocking and missing-prerequisite cases were recorded, and unsafe tests were not forced through. The analytic result is now partial but real: Sysmon/Fluent Bit ingestion, backend alert creation, named rule hits, and synthetic fixtures were verified for specific techniques in Batches 11–13. Batch 14 is a useful negative case: all ten atomics executed cleanly, but only generic rules fired and no mapped rule hit. PASS still means the atomic framework completed the selected command with an acceptable exit status; it does not by itself mean the behavior was fully reproduced or that a detection fired.

### Main problems found

1. **Execution is not detection coverage.** Batch 10 remained execution-only, the follow-up plus Batches 11–13, 16, and 17 established rule hits for only a subset, and Batches 14–15 produced none. The log must not be read as "111 covered detections."
2. **Some PASS/partial results are misleading without caveats.** `T1574.001` exited 0 but did not demonstrate the intended startup-hook side-load because no .NET SDK is installed. `T1021.003` completed at the framework level but the COM call failed with `800702e4`. `T1546.008` wrote registry state but returned exit 1. `T1562.002` returned access denied and changed nothing.
3. **Cleanup fidelity was inconsistent.** Some atomics restore fixed values rather than the exact pre-test state. `T1562.003` had to be manually restored to the original absent registry value. In Batch 10, `T1007`, `T1059.003`, and `T1083` cleanup first ran without the same input overrides used for execution, leaving temp files behind; corrected override-based cleanup removed them.
4. **Payload handling reduced repeatability.** Payloads were fetched, hash-verified, used, and then deleted at the user’s request. The tests cannot be rerun without refetching. `T1218.001.chm` was blocked by endpoint protection, and `calc.cpl` appears to have been quarantined after the test.
5. **One test used an exceptional third-party source.** `T1547.008` was run only after explicit approval because its DLL came from a third-party credential-stealing repository. It was hash-verified and cleaned up, but no reboot was performed, so the DLL was not loaded into LSASS.
6. **Test substitutions and exclusions affect comparability.** `T1546.015` used a different payload-free GUID from the same YAML instead of the originally logged DLL-based test. Several techniques were excluded for safety or feasibility, so the campaign is not uniform across all 50 Priority-50 entries.
7. **Environment constraints blocked real coverage.** The host is a WORKGROUP member, not domain-joined; it has no .NET SDK; it is Windows-only; Chrome contains real credential databases; and several official YAMLs no longer exist locally or upstream.

### What is still lacking

- Sysmon/Fluent Bit/backend/rule/alert verification now exists for a subset in the detection validation follow-up, Batches 11–13, 16, and 17, but not for every batch or every technique. Batches 14 and 15 had alert ingestion but no mapped rule hits. Batch 16's T1055 alerts and Batch 17's T1027.x alerts were incidental side effects and are not counted as coverage.
- Rule IDs and fixtures are now mapped for 75 synthetically checked techniques (46 through Batch 13, eight in Batch 14, four in Batch 15, eight in Batch 16, nine more in Batch 17), but real alert-backed evidence is still limited to a subset.
- Long inline PowerShell command lines appear truncated in the stored alert log. Source inspection found that matched-field values are clipped only when alerts are serialized (`correlation_engine.py:61`, 72 chars; `database.py:820`, 1000-char log clip), not in the Sigma matcher itself, which receives full normalized field values (`detection_engine.py:290-294`). Ingestion-side truncation remains unverified because `/api/events/normalized` returned 503 during this window; Batch 14 misses should therefore be investigated as rule-condition mismatches first.
- Elevated tests were not run in Batches 12–14 because the executing session is not an administrator; no UAC bypass was attempted.
- No proof that the intended adversary behavior occurred for the PARTIAL cases and the `T1574.001` exit-0 caveat.
- No exact-before/after state capture for every test that touched registry, logs, or services.
- No domain controller, .NET SDK, or safe replacement tests for the blocked prerequisites.
- No rerunnable payload set, because the fetched payload files were deleted.
- No commit or review of the modified log; only the local working tree contains the change.

### Honest conclusion

The work is a controlled atomic-execution exercise with strong safety discipline and documented limitations. The detection validation follow-up, Batches 11–13, 16, and 17 add partial end-to-end evidence for a subset, but not full validated coverage. Batches 14 and 15 add execution evidence only, plus matcher evidence for eight and four techniques respectively; three Batch 15 techniques have no rule mapping at all. Batch 16 adds one real mapped alert (T1217 / 5851), eight matcher-checked techniques, one Defender-blocked test, and one unmapped technique. Batch 17 adds one real mapped alert from its own test (T1218.008 / 5661), nine matcher-checked techniques, and one timeout with incidental compiler alerts. The remaining work is to align rule conditions with the executed commands, verify the remaining sources, finish narrowing the truncation check to ingestion and export paths, add missing rule mappings, and map real alerts to named rules and fixtures before promoting techniques in the coverage register.

## Detection validation follow-up — 2026-11-27

### Stack state during validation

This section records the original follow-up, which reused the earlier campaign traffic; no new attack execution was needed for that pass. Batches 11–14 later performed fresh execution with live alert capture and are documented separately above.

- Docker containers: `frontend`, `api`, `fluent-bit-validation`, `postgres`, `redis`, `seaweedfs`, and `opensearch` were up.
- Windows services: `fluent-bit`, `Sysmon64`, and `WazuhSvc` were running.
- API health: `http://127.0.0.1:8000/health` returned `ok=true`, `ready=true`, `database_available=true`, `redis_available=true`, and `worker_alive=true`. Simulation was disabled.
- OpenSearch `http://127.0.0.1:9200` was healthy, but no application event indices existed. Persisted detections were verified through the API/database, not through an OpenSearch index.
- Active Windows Fluent Bit config: `C:\Users\MGKKPC08\AppData\Local\Matekk\fluent-bit.yaml`. It collects Setup/Windows PowerShell/Application and `Microsoft-Windows-Sysmon/Operational`, adds `source=log` and `platform=windows`, and ships to `/api/events/fluent-bit` with `agent-id=DESKTOP-ICPB9V9`.

Source health snapshot at `2026-11-27T05:50:10Z` reported:

| Source | Status | Events sampled (24 h) | Required-field completeness |
|---|---|---:|---|
| `windows-sysmon` | healthy | 9,386 | 1.0 for `hostname`, `event_time`, `event_id`, `channel` |
| `windows-events` | healthy | 614 | 1.0 for `hostname`, `event_time`, `event_id`, `channel` |
| `windows-security` | unverified_sample_limit | 0 | no sample |
| `windows-powershell` | unverified_sample_limit | 0 | no sample |
| `windows-system` | unverified_sample_limit | 0 | no sample |

This means Sysmon-based validation is supportable; Security 4688/PowerShell Operational source claims remain unverified on this host.

### Pipeline validation

`POST /api/detection/pipeline-validation` was executed and returned `status=passed`. It used synthetic TEST-NET data for `T1590.005`, rule `5941`.

- Rule preflight: passed.
- Fluent Bit delivery: accepted the event with HTTP 201.
- Alert creation: synthetic alert `#14624` created.
- IP field mapping: source and destination fields mapped correctly.
- Scope: the endpoint explicitly states this verifies pipeline delivery and field mapping, not real-world detection efficacy.

Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_pipeline_validation.json`.

### Synthetic rule/fixture checks

`POST /api/detection/coverage/{technique_id}/test` was executed for 16 techniques already exercised in the campaign. All 16 returned `status=passed`.

| Technique | Rules checked | Result |
|---|---|---|
| T1057 | 5606 | passed |
| T1033 | 5604 | passed |
| T1124 | 5880 | passed |
| T1518 | 5844 | passed |
| T1016 | 5603 | passed |
| T1049 | 5605 | passed |
| T1120 | 5882 | passed |
| T1007 | 5891 | passed |
| T1059.003 | 5301, 5730 | passed |
| T1083 | 5602 | passed |
| T1053.002 | 5164, 5642 | passed |
| T1546.008 | 5620 | passed |
| T1562.003 | 5709 | passed |
| T1021.003 | 5693, 5722 | passed |
| T1574.001 | 5717 | passed |
| T1547.008 | 5699 | passed |

Scope: this endpoint tests loaded Sigma matchers with repository-owned positive/benign fixtures only. It creates no alerts and does not exercise collector delivery or persisted alert creation. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_synthetic_checks.json`.

### Persisted alerts produced by real atomic commands

The following detections were created from actual atomic execution traffic from `DESKTOP-ICPB9V9`; they were not synthetic.

| Technique / test window | Rule | Alert count | Evidence |
|---|---:|---:|---|
| Batch 10 T1007 `net.exe start` | 5891 | 4 | `net1 start` / parent `net.exe start` with the redirected temp output path |
| Batch 10 T1016 `ipconfig /all` | 5603 | 2 | `ipconfig /all` and parent command containing `netsh`, `arp`, `nbtstat`, `net config` |
| Batch 10 T1120 WMI PnP inventory | 5882 | 2 | `Get-WMIObject Win32_PnPEntity` command line |
| Elevated T1053.002 `at 13:20 /interactive cmd` | 5642 | 2 | `at` command line from the atomic execution window |
| T1218.009 Regasm payload test | 5675, 5843, 5627 | 2 each | `csc.exe` compiling `T1218.009.dll`, its parent roll-up, and `regasm.exe /U` |
| T1562.002 wevtutil attempt | 5682, 5803 | 2 each | `wevtutil sl "Microsoft-Windows-IKE/Operational" /e:false` |

Additional non-synthetic alerts appeared but do not prove the intended technique mapping:

- Rule `5011` / `T1087` produced 38 discovery-burst alerts during Batch 10, largely from `whoami.exe`. The T1033 `whoami` test therefore produced a generic account-discovery alert, not the mapped T1033 rule `5604` quser rule.
- Rule `5007` / `T1134` produced 4 token-manipulation alerts from elevated PowerShell launchers around `T1547.008`, but mapped T1547.008 rule `5699` did not fire.

Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_window_evidence.json` and `detection_evidence_alerts.json`.

### What this validation does and does not establish

Established:

- The Fluent Bit-to-API-to-alert pipeline works end to end for at least one synthetic test event.
- Sysmon and Windows-event sources were healthy during validation with complete required fields in the sample.
- The loaded Sigma matchers passed all 16 synthetic positive/benign checks.
- Six exercised techniques produced real persisted alerts with rule IDs and command lines matching the atomic activity: T1007, T1016, T1120, T1053.002, T1218.009, and T1562.002.

Not established:

- No real persisted alerts were found for T1057, T1033, T1124, T1518, T1049, T1059.003, T1083, T1562.003, T1021.003, T1574.001, or T1547.008, despite their synthetic matcher checks passing.
- T1033 generated a T1087 alert instead of its mapped rule.
- T1547.008 did not generate its mapped LSASS driver rule; the DLL was not loaded into LSASS because no reboot was performed.
- Security 4688, PowerShell Operational, and System sources were not verified from sampled events, so rules depending on those sources remain unvalidated on this host.
- OpenSearch contained no application indices; detection evidence came from the API/database layer.

Status after the original follow-up: **partial end-to-end validation**, not full validated coverage. Six techniques had real rule-backed alerts, 16 had matcher/fixture validation, and the intake pipeline was proven. Batch 11 extended this to 26 synthetically checked techniques and three additional real mapped rule-backed alerts (T1135, T1140, T1547.001). Batch 12 extended it to 36 synthetically checked techniques and six more real mapped rule-backed alerts (T1201, T1652, T1497.001, T1202, T1036.005, T1036.003). Batch 13 extended it to 46 synthetically checked techniques and four more real mapped rule-backed alerts (T1036.007, T1127.001, T1216.001, T1222.001). Batch 14 added eight synthetically checked techniques with no mapped alerts; Batch 15 added four more with no mapped alerts and found three techniques with no rule mapping at all. Batch 16 added eight more synthetically checked techniques and one real mapped rule-backed alert (T1217 / 5851), while finding T1680 unmapped and T1071.001 blocked by Windows Defender. Batch 17 added nine more synthetically checked techniques and one real mapped rule-backed alert from its own test (T1218.008 / 5661), plus incidental T1027.x compiler alerts and one ODBCCONF timeout. Overall status remains partial validation. The remaining gaps are rule-condition mismatches, missing mappings, inline-script command-line truncation, unverified sources, endpoint-protection blocks, and techniques whose atomic behavior was not observable by the mapped rule.

## Batch 18 — T1082 system information discovery and live alert check — 2026-11-30

A read-only Windows Atomic test was run after capturing the pre-run maximum persisted alert ID (`16062`). The test queried local system information and a read-only disk registry key; it created no persistent artifacts, so no cleanup command was required.

| Test | Result | Observed backend evidence |
|---|---|---|
| T1082-1 System Information Discovery — GUID `66703791-c902-4560-8770-42b8a91f7667` | PASS; Atomic exit code 0 | Two new persisted alerts from mapped rule 5601, “System information discovery via systeminfo,” ATT&CK T1082 (IDs 16065 and 16066). |
| Incidental discovery-burst alerts | Not counted as T1082 | Two alerts from rule 5011 / T1087 (IDs 16063 and 16064) appeared in the same window. They are recorded as incidental and not credited to T1082. |

Fluent Bit metrics after the run reported Windows event inputs (`winlog.0` and `winevtlog.1`), HTTP output errors 0, failed retries 0, and dropped records 0. The persisted alerts establish that this particular test reached the backend and matched rule 5601 on this host. They do not establish benign false-positive rates, performance, or broad T1082 effectiveness. The collector still reported a large retried-record counter and a storage backlog; those counters need separate drain-age and recovery analysis. Windows Security, PowerShell Operational, and System source health were not established by this test.

This is execution and observed alert evidence, not an independent efficacy evaluation. It does not change the ATT&CK register’s independently validated technique count without a reviewed evaluation record.

## Follow-up — T1033 rule mapping correction — 2026-11-30

The T1033 `whoami` mismatch was corrected in the local rule catalog. Rule 5604 now matches Sysmon process creation events for `whoami.exe` as well as `quser.exe`; the broad rule 5011 no longer treats `whoami` as T1087 account discovery. `net user` and `nltest` remain mapped to T1087.

| Verification | Result | Evidence |
|---|---|---|
| Targeted Sigma matcher test | PASS | `test_t1033_rule_matches_whoami_atomic_behavior` |
| Targeted alert-mapping test | PASS | `test_t1087_account_discovery_and_t1033_whoami_map_separately`; verifies whoami maps to 5604/T1033 and `net user` stays T1087 |
| Backend container rebuild and restart | PASS | Docker API container started; `/api/ready` returned HTTP 200 with database and Redis available |
| Live Atomic T1033 rerun | NOT RUN | Existing prior Atomic run established the mismatch; the correction is currently verified by targeted automated tests only |

Do not count this as end-to-end T1033 validation until the Atomic test is rerun and the resulting persisted alert is confirmed. This rule/fixture correction does not establish independent efficacy.

## Follow-up — T1069.001 local group mapping correction — 2026-11-30

Rule 5607 previously required `net1.exe localgroup administrators`, while the recorded Atomic test ran `net localgroup` and `net localgroup "Administrators"`. Rule 5607 now matches localgroup enumeration from either `net.exe` or `net1.exe`, and generic rule 5011 no longer claims `net localgroup` as T1087. Generic `net user`, `net group`, `net view`, and `nltest` account-discovery matches remain under T1087.

Focused validation passed: the Phase 3 fixture suite and alert-mapping checks completed with **546 passed**. The specific T1069.001 rule fires for `net.exe localgroup`; a parent rollup may create an additional related alert. A backend rebuild was attempted, but Docker Engine stopped before completion and the API became unreachable; the new image and running deployment are therefore not confirmed. No live Atomic rerun was performed, so end-to-end T1069.001 alert delivery is not yet confirmed.
