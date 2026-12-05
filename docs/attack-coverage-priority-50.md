# ATT&CK priority-50 coverage cohort

> **Correction (2026-11-27):** This register preserves the original
> priority-50 planning cohort and its 17-completed/33-planned split. That split
> is historical, not a statement about the current catalog. Later rules and
> profile changes must be checked against each row before claiming
> retrospective completion. Current profile totals are Windows 321 and Linux 45
> fully covered techniques at the catalog/test/configured-telemetry level;
> independent attack-validation coverage remains zero. See
> [attack-coverage-phase5.md](attack-coverage-phase5.md) for current exports.

## Scope and counting

This is the working register for the request to fully cover **50 additional
techniques**. The cohort excludes techniques already fully covered in the
pre-work baseline and uses only the existing Windows and Linux collector
profiles. It is not a claim that all 50 are covered.

“Completed” means the current Windows profile has a mapped rule, a named
synthetic positive/benign fixture test, and a configured, rule-compatible
source. It does not mean an attack was run or detection effectiveness was
independently evaluated. “Planned” techniques remain uncovered until rule,
test, and profile evidence are implemented and verified.

The Windows profile is `collector/fluent-bit.yaml`; the Linux profile is
`collector/fluent-bit-linux.yaml`. The Windows profile collects the Security,
Sysmon, and PowerShell channels shown below. Security 4688 command-line fields
depend on the applicable Windows audit policy. The Linux profile retains raw
auditd, journal, auth, cron, and syslog records; some planned Linux techniques
require parsing or enabling the relevant audit records before they can qualify
as fully covered.

## Completed (17 of 50)

| # | Technique | Tactic | Profile and telemetry | Rule | Synthetic test evidence |
|---:|---|---|---|---:|---|
| 1 | T1552.006 — Group Policy Preferences | Credential Access | Windows Security 4688 | 5157 | `phase5.5157.positive` / `phase5.5157.negative` |
| 2 | T1555.003 — Credentials from Web Browsers | Credential Access | Windows Security 4688 | 5158 | `phase5.5158.positive` / `phase5.5158.negative` |
| 3 | T1555.005 — Password Managers | Credential Access | Windows Security 4688 | 5159 | `phase5.5159.positive` / `phase5.5159.negative` |
| 4 | T1556.001 — Domain Controller Authentication | Credential Access | Windows Sysmon 13 | 5160 | `phase5.5160.positive` / `phase5.5160.negative` |
| 5 | T1556.008 — Network Provider DLL | Credential Access | Windows Sysmon 13 | 5161 | `phase5.5161.positive` / `phase5.5161.negative` |
| 6 | T1037.001 — Logon Script (Windows) | Persistence | Windows Sysmon 13 | 5162 | `phase5.5162.positive` / `phase5.5162.negative` |
| 7 | T1037.003 — Network Logon Script | Persistence | Windows Sysmon 11 | 5163 | `phase5.5163.positive` / `phase5.5163.negative` |
| 8 | T1053.002 — At | Persistence | Windows Security 4688 | 5164 | `phase5.5164.positive` / `phase5.5164.negative` |
| 9 | T1547.004 — Winlogon Helper DLL | Persistence | Windows Sysmon 13 | 5165 | `phase5.5165.positive` / `phase5.5165.negative` |
| 10 | T1547.009 — Shortcut Modification | Persistence | Windows Sysmon 11 | 5166 | `phase5.5166.positive` / `phase5.5166.negative` |
| 11 | T1547.014 — Active Setup | Persistence | Windows Sysmon 13 | 5167 | `phase5.5167.positive` / `phase5.5167.negative` |
| 12 | T1546.010 — AppInit DLLs | Persistence | Windows Sysmon 13 | 5168 | `phase5.5168.positive` / `phase5.5168.negative` |
| 13 | T1546.015 — Component Object Model Hijacking | Persistence | Windows Sysmon 13 | 5169 | `phase5.5169.positive` / `phase5.5169.negative` |
| 14 | T1562.002 — Disable Windows Event Logging | Defense Evasion | Windows Security 4719 | 5170 | `phase5.5170.positive` / `phase5.5170.negative` |
| 15 | T1070.004 — File Deletion | Defense Evasion | Windows Sysmon 23/26 | 5171 | `phase5.5171.positive` / `phase5.5171.negative` |
| 16 | T1021.002 — SMB/Windows Admin Shares | Lateral Movement | Windows Security 5140/5145 | 5172 | `phase5.5172.positive` / `phase5.5172.negative` |
| 17 | T1218.003 — CMSTP | Defense Evasion | Windows Sysmon 1 | 5173 | `phase5.5173.positive` / `phase5.5173.negative` |

The paired fixtures are synthetic and are exercised by
`test_phase3_sigma_rules_match_positive_and_reject_negative_events` or the
specific test named in the telemetry registry. Fixture tests are regression
checks for matcher behavior, not attack-validation evidence.

## Planned (33 of 50)

The collector channel/event families in this table are already present in the
named profile. A source being collected does **not** by itself establish
technique coverage: the required fields, event policy, rule behavior, and
positive/benign tests must still be verified. In particular, auditd-based
Linux work must confirm that the host emits the relevant audit records; the
collector currently retains raw audit text and does not parse EXECVE fields
into process events.

| # | Technique | Tactic | Candidate profile/source | Remaining work / caveat |
|---:|---|---|---|---|
| 18 | T1059.005 — Visual Basic | Execution | Windows Sysmon 1 | Add a behavior-specific process rule, paired tests, and mapping. |
| 19 | T1059.006 — Python | Execution | Windows Sysmon 1 | Add a behavior-specific process rule, paired tests, and mapping; account for approved developer use. |
| 20 | T1218.001 — Compiled HTML File | Defense Evasion | Windows Sysmon 1 | Add process/argument rule and benign installer cases. |
| 21 | T1218.002 — Control Panel | Defense Evasion | Windows Sysmon 1 | Add process/argument rule and benign Control Panel cases. |
| 22 | T1218.009 — Regsvcs/Regasm | Defense Evasion | Windows Sysmon 1 | Add process/argument rule and benign .NET registration cases. |
| 23 | T1218.013 — Mavinject | Defense Evasion | Windows Sysmon 1 | Add process rule and benign near-miss tests; detection is limited to observable invocation evidence. |
| 24 | T1218.014 — MMC | Defense Evasion | Windows Sysmon 1 | Add process/argument rule and benign console-management cases. |
| 25 | T1546.008 — Accessibility Features | Persistence | Windows Sysmon 13; Security 4688 | Verify registry/process fields, then add a narrow rule and paired tests. |
| 26 | T1546.012 — Image File Execution Options Injection | Persistence | Windows Sysmon 13 | Match the relevant IFEO debugger values; test normal application settings as benign. |
| 27 | T1547.003 — Time Providers | Persistence | Windows Sysmon 13 | Match the time-provider registration values; validate registry-path fields. |
| 28 | T1547.005 — Security Support Provider | Persistence | Windows Sysmon 13 | Match relevant LSA package registration values; test approved security software. |
| 29 | T1547.010 — Port Monitors | Persistence | Windows Sysmon 13 | Match print-monitor registration values; test approved printer software. |
| 30 | T1547.012 — Print Processors | Persistence | Windows Sysmon 13 | Match print-processor registration values; test approved printer software. |
| 31 | T1546.007 — Netsh Helper DLL | Persistence | Windows Sysmon 13 | Match helper registration changes; validate registry values and false positives. |
| 32 | T1546.009 — AppCert DLLs | Persistence | Windows Sysmon 13 | Match AppCert DLL registration changes; test approved application/security software. |
| 33 | T1546.011 — Application Shimming | Persistence | Windows Sysmon 13; Security 4688 | Verify shim database/registry evidence and create behavior-specific tests. |
| 34 | T1574.001 — DLL Search Order Hijacking | Defense Evasion | Windows Sysmon 1/7/11 | Correlate image load with file placement; verify available EventData fields and false positives. |
| 35 | T1574.002 — DLL Side-Loading | Defense Evasion | Windows Sysmon 1/7 | Correlate image load with process context; validate fields and benign application updates. |
| 36 | T1070.006 — Timestomp | Defense Evasion | Windows Sysmon 2 | Confirm Event ID 2 is enabled in the deployed Sysmon configuration; add tests before claiming coverage. |
| 37 | T1021.003 — Distributed Component Object Model | Lateral Movement | Windows Sysmon 1; Security 4688 | Add a scoped process/command rule; process creation alone may not prove remote DCOM use. |
| 38 | T1021.005 — VNC | Lateral Movement | Windows Sysmon 1; Security 4688 | Add service/process evidence and distinguish authorized remote-support use. |
| 39 | T1110.004 — Credential Stuffing | Credential Access | Windows Security 4625/4624 | Add correlation tests across source, account, and time; distinguish from ordinary failures. |
| 40 | T1546.001 — Change Default File Association | Persistence | Windows Sysmon 13 | Match relevant file-association changes and test legitimate application installs. |
| 41 | T1546.002 — Screensaver | Persistence | Windows Sysmon 13 | Match screensaver registration/configuration changes and test user personalization. |
| 42 | T1546.013 — PowerShell Profile | Persistence | Windows Sysmon 11/13; PowerShell 4104 | Correlate profile-file changes or relevant script content; validate policy and field availability. |
| 43 | T1547.006 — Kernel Modules and Extensions | Persistence | Linux auditd / journal | Verify module-load audit records are enabled and parseable; add paired tests. |
| 44 | T1547.008 — LSASS Driver | Persistence | Windows Sysmon 6/11 | Verify Event ID 6 is collected by the deployed profile (the Windows lab filter may omit it); add tests. |
| 45 | T1547.002 — Authentication Package | Persistence | Windows Sysmon 13 | Match package registration changes; test approved authentication software. |
| 46 | T1546.004 — Unix Shell Configuration Modification | Persistence | Linux auditd / syslog | Verify audit rules record shell startup-file changes and extract paths from raw events. |
| 47 | T1546.005 — Trap | Persistence | Linux auditd / syslog | Establish which supported shell trap changes are observable; otherwise remove from the cohort. |
| 48 | T1562.003 — Impair Command History Logging | Defense Evasion | Windows PowerShell 4104 / Sysmon 1; Linux auditd | Scope OS-specific behavior, verify fields and log policy, and test benign administration. |
| 49 | T1548.001 — Setuid and Setgid | Privilege Escalation | Linux auditd | Parse file mode/ownership or relevant execution records; verify audit rules capture changes. |
| 50 | T1059.004 — Unix Shell | Execution | Linux auditd / journal | Parse auditd EXECVE/process fields or suitable shell records; verify events are present and add paired tests. |

The planned entries are a prioritized engineering backlog, **not covered
techniques**. If source-policy or field checks show that an item cannot be
detected with the existing profiles, it must be replaced with another
observable candidate or left as an honest gap. Do not count it toward the 50
until all three evidence requirements pass.

## Historical cohort progress

| State | Count |
|---|---:|
| Completed additional techniques at register snapshot | 17 |
| Planned additional techniques at register snapshot | 33 |
| Total target | 50 |

At that snapshot, Windows profile coverage was 73 fully covered techniques
overall: the measured 56-technique pre-work baseline plus 17 completed cohort
entries. Linux was 9 fully covered techniques overall. Those 73/9 totals are
retained as historical evidence and are superseded by the current figures
below. Profile totals are not the same as the number of techniques in this
additional-work cohort.

## Current profile coverage (2026-11-27)

| Measure | Windows | Linux |
|---|---:|---:|
| Fully covered at catalog/test/configured-telemetry level | 321 | 45 |
| Partial | 57 | 333 |
| Telemetry only | 0 | 1 |
| Gap | 167 | 166 |
| Not applicable | 80 | 80 |
| Independently attack-validated | 0 | 0 |

The current exported coverage inventory contains 523 unique runtime rules
across 384 techniques with any mapping, including six out-of-scope mappings;
378 techniques are in-scope claimed coverage. No row in this historical cohort
is retroactively marked complete without re-verifying its rule, named fixtures,
and profile-compatible telemetry.
## Validation follow-up — 2026-11-27

A detection-validation pass was performed after the Atomic Red Team execution campaign. It did not change the completed/planned counts above. The register still requires rule, named fixture, and rule-compatible source evidence; attack execution alone does not promote a technique, and matcher-only checks do not prove collector delivery or alert creation.

Evidence sources:

- Full execution and validation detail: `docs/ATOMIC_RED_TEAM_TEST_LOG.md`.
- Synthetic matcher/fixture checks: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_synthetic_checks.json`.
- Pipeline validation: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_pipeline_validation.json`.
- Persisted alert evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\detection_window_evidence.json`.

### Real alert-backed validation from atomic execution

| Technique | Rule | Result | Caveat |
|---|---:|---|---|
| T1053.002 | 5642 | Real non-synthetic alert from `at 13:20 /interactive cmd` | Rule 5164 did not fire; synthetic fixtures for both 5164 and 5642 passed. |
| T1218.009 | 5675, 5843, 5627 | Real non-synthetic alerts from `csc.exe` compile and `regasm.exe /U` | Planned entry #22 now has strong rule/fixture/telemetry evidence, but source-specific verification has not been promoted in this register. |
| T1562.002 | 5682, 5803 | Real non-synthetic alerts from attempted `wevtutil sl ... /e:false` | The attack command failed with access denied; detection matched the attempted command, not a successful state change. |

Additional techniques outside this cohort with real alert-backed evidence: T1007 rule 5891, T1016 rule 5603, and T1120 rule 5882.

A later Batch 11 added ten more techniques outside this cohort. Three gained real mapped rule-backed alerts: T1135 rule 5878, T1140 rule 5624, and T1547.001 rule 5138. T1069.001 and T1087.001 matched only generic rule 5011, not their mapped rules 5607 and 5608. Synthetic matcher/fixture checks passed or partially passed for all ten Batch 11 techniques, but no register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch11_all_window_alerts.json` and `batch11_synthetic_checks.json`.

Batch 12 added ten further non-elevated techniques outside this cohort. Six gained real mapped rule-backed alerts: T1201 rule 5681, T1652 rule 5881, T1497.001 rule 5897, T1202 rule 5753, T1036.005 rule 5833, and T1036.003 rule 5823 (on a corrected retry). T1654, T1615, and T1564.004 produced no alerts despite successful execution; T1036.002 was blocked by Windows Defender. All ten had synthetic matcher/fixture checks, six fully passed and four partially passed because of not-testable correlation rules. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch12_alert_evidence.json` and `batch12_synthetic_checks.json`.

Batch 13 added ten advanced but non-elevated techniques outside this cohort. Four gained real mapped rule-backed alerts: T1036.007 rule 5816 (matched on cleanup command lines), T1127.001 rule 5754, T1216.001 rule 5793, and T1222.001 rule 5825. T1112, T1218.005, T1218.010, T1218.011, and T1070.003 produced no mapped alerts; two LOLBin tests were blocked with “Access is denied” and one timed out. Synthetic checks passed for nine techniques and partially passed for T1112. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch13_alert_evidence.json` and `batch13_synthetic_checks.json`.

Batch 14 added ten non-elevated collection, staging, loopback transfer, encoding, and read-only enumeration techniques outside this cohort. All ten executed with exit code 0 after a bounded loopback listener retry for T1132.001. No technique-mapped rule fired; only generic rule 5011 (28 alerts) and rule 5009 (4 alerts) appeared in the alert window. Synthetic checks passed for four techniques, partially passed for four, and were not testable for T1496 and T1560. Long inline PowerShell command lines appear truncated in the stored alert log, which is a candidate explanation for the mapped-rule misses. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch14_all_window_alerts.json` and `batch14_synthetic_checks.json`.

Batch 15 added ten non-elevated obfuscation/hidden-artifact tests spanning seven unique technique IDs. All ten passed with exit code 0 and clean removal. Only generic rule 5011 fired (36 alerts); no mapped rule hit. Synthetic checks passed for T1027.001, T1027.009, T1036, and T1564.003; T1027.017, T1027.018, and T1216.002 have no rule mapping in `backend/attack_coverage.json`. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch15_all_window_alerts.json` and `batch15_synthetic_checks.json`.

Batch 16 added ten non-elevated discovery, loopback-transfer, screen-capture, and browser-bookmark tests spanning nine unique technique IDs. Eight passed, T1217 was PARTIAL (no Firefox DB present), and T1071.001 was blocked by Windows Defender at process start (ThreatID 2147938691) with no bypass attempted. Rule 5851 produced a real mapped alert for T1217 on the exact `where /R C:\Users\ places.sqlite` command line; the T1055 alerts in the same window were incidental to the blocked retry and are not counted. Synthetic checks passed for eight techniques; T1680 has no rule mapping. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch16_all_window_alerts.json` and `batch16_synthetic_checks.json`.

Batch 17 added ten payload-free tests spanning ten unique technique IDs: user-hive persistence, clipboard, named-pipe IPC, LOLBins, inert web-shell stubs, removable-media simulation, and local compilers. Nine passed; T1218.008 timed out after 90 s on an inert empty response file and is recorded as TIMEOUT, not PASS. Rule 5661 produced a real mapped alert for T1218.008 on the exact `odbcconf.exe -f "ART_B17_T1218_008.rsp"` command line. Rules 5675/5843 also fired on `csc.exe` compiler activity from the T1010/T1106 stubs, but T1027.004/T1027 were not executed techniques, so those alerts are incidental and not promoted. Synthetic checks passed for nine techniques; T1218 and T1127 were not testable in full because of not-testable/no-fixture correlation rules. No register counts were promoted. Evidence: `C:\Users\MGKKPC08\AppData\Local\Temp\opencode\batch17_all_window_alerts.json` and `batch17_synthetic_checks.json`.

### Synthetic matcher/fixture validation

All 16 checked techniques returned `passed` from `POST /api/detection/coverage/{technique_id}/test`: T1057, T1033, T1124, T1518, T1016, T1049, T1120, T1007, T1059.003, T1083, T1053.002, T1546.008, T1562.003, T1021.003, T1574.001, and T1547.008. This validates loaded Sigma matchers and repository-owned positive/benign fixtures only; no alerts are created and collector delivery is not exercised.

### Remaining validation gaps

- Sysmon and Windows-event sources were healthy in the source-health sample; Security 4688, PowerShell Operational, and System sources were unverified.
- No real mapped alerts were observed for T1546.008, T1562.003, T1021.003, T1574.001, or T1547.008 despite passing synthetic fixture checks.
- T1033 `whoami` produced generic T1087 rule 5011 alerts instead of mapped T1033 rule 5604.
- T1547.008 produced only generic elevated-PowerShell T1134 alerts; mapped rule 5699 did not fire because no reboot loaded the DLL into LSASS.
- The pipeline-validation event was synthetic and used TEST-NET addresses; it proves intake/field mapping, not real-world efficacy.

The register therefore remains **17 completed / 33 planned / 50 target**, with partial validation evidence recorded for a subset.
