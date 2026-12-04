# Phase 3 non-Sigma source inventory

This phase is inventory and reconciliation only. No source file, runtime
rule file, or curated Sigma rule was edited or converted. The state below
is a planned disposition; a later phase must be approved before conversion.

## Summary

| Metric | Count |
| --- | ---: |
| Candidate rules in | 58 |
| Migrated (eligible for later conversion) | 51 |
| Merged (already represented in Sigma) | 6 |
| Quarantined | 1 |
| Source files fingerprinted | 5 |
| Curated Sigma rules (unchanged) | 473 |
| Curated Sigma rules loaded | 473 |

## State definitions

- `migrated`: unique rule ID with a usable ATT&CK mapping; eligible for a
  later approved conversion. No conversion occurred in this phase.
- `merged`: already represented by a curated Sigma rule, either through
  the same numeric rule ID and technique or a one-to-one YARA mirror.
- `quarantined`: no usable ATT&CK behavior mapping or an unresolved
  collision; retained in place pending an explicit decision.

## Counts by source

| Source | In | Migrated | Merged | Quarantined |
| --- | ---: | ---: | ---: | ---: |
| Python built-in | 20 | 19 | 1 | 0 |
| Python correlation | 2 | 2 | 0 | 0 |
| YAML correlation | 29 | 29 | 0 | 0 |
| Hardcoded correlation | 1 | 1 | 0 | 0 |
| Hardcoded threat intel | 1 | 0 | 0 | 1 |
| YARA | 5 | 0 | 5 | 0 |

## Full inventory

| Source ID | Rule ID | Source | Location | Title | Techniques | Tactics | State | Sigma mirror | Reason |
| --- | ---: | --- | --- | --- | --- | --- | --- | --- | --- |
| `python-correlation-1100` | 1100 | Python correlation | `backend/app/rules/rule.py:99` | SSH brute force: repeated failures from same source | T1110.001 | credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-correlation-1201` | 1201 | Python correlation | `backend/app/rules/rule.py:104` | Repeated Windows logon failures followed by success | T1110.001 | credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5001` | 5001 | Python built-in | `backend/app/rules/rule.py:67` | Cron persistence modification | T1053.003 | execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5002` | 5002 | Python built-in | `backend/app/rules/rule.py:68` | Systemd unit file creation | T1543.002 | persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5003` | 5003 | Python built-in | `backend/app/rules/rule.py:69` | WMI persistence subscription | T1546.003 | persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5004` | 5004 | Python built-in | `backend/app/rules/rule.py:70` | Registry run key modification | T1547.001 | persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5005` | 5005 | Python built-in | `backend/app/rules/rule.py:71` | Startup folder modification | T1547.001 | persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5006` | 5006 | Python built-in | `backend/app/rules/rule.py:72` | UAC bypass via fodhelper | T1548.002 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5007` | 5007 | Python built-in | `backend/app/rules/rule.py:73` | Token manipulation / impersonation | T1134 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5008` | 5008 | Python built-in | `backend/app/rules/rule.py:74` | LSASS memory dump | T1003.001 | credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5009` | 5009 | Python built-in | `backend/app/rules/rule.py:75` | SAM or NTDS access | T1003.002 | credential_access | merged | 5009 | rule_id 5009 is already represented in Sigma backend/app/rules/sigma/credential_access/5009_sam_access.yml with matching technique(s) T1003.002 |
| `python-builtin-5010` | 5010 | Python built-in | `backend/app/rules/rule.py:76` | Kerberoasting tooling | T1558.003 | credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5011` | 5011 | Python built-in | `backend/app/rules/rule.py:77` | Discovery burst (net/nltest/whoami) | T1087 | discovery | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5012` | 5012 | Python built-in | `backend/app/rules/rule.py:78` | PsExec remote execution | T1569.002 | execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5013` | 5013 | Python built-in | `backend/app/rules/rule.py:79` | WinRM remote execution | T1021.006 | lateral_movement | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5014` | 5014 | Python built-in | `backend/app/rules/rule.py:80` | RDP session initiation | T1021.001 | lateral_movement | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5015` | 5015 | Python built-in | `backend/app/rules/rule.py:81` | Shadow copy deletion | T1490 | impact | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5016` | 5016 | Python built-in | `backend/app/rules/rule.py:82` | Mass file encryption indicator | T1486 | impact | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5017` | 5017 | Python built-in | `backend/app/rules/rule.py:83` | Service stop for impact | T1489 | impact | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5018` | 5018 | Python built-in | `backend/app/rules/rule.py:84` | Archive then upload | T1560 | collection | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5019` | 5019 | Python built-in | `backend/app/rules/rule.py:85` | DNS anomaly / beaconing | T1071.004 | command_and_control | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `python-builtin-5020` | 5020 | Python built-in | `backend/app/rules/rule.py:86` | Credential file access | T1552.001 | credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9201` | 9201 | YAML correlation | `backend/app/rules/correlation_rules.yml:3` | Office execution followed by download and scheduled task | T1059.001, T1053.005 | execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9202` | 9202 | YAML correlation | `backend/app/rules/correlation_rules.yml:12` | First rule-matched use of a suspicious Windows utility on host | T1218 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9203` | 9203 | YAML correlation | `backend/app/rules/correlation_rules.yml:21` | Suspicious registry modification followed by untrusted scheduled task | T1112, T1053 | defense_evasion, execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9204` | 9204 | YAML correlation | `backend/app/rules/correlation_rules.yml:30` | UAC elevation bypass followed by event logging tampering | T1548, T1562.002 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9205` | 9205 | YAML correlation | `backend/app/rules/correlation_rules.yml:39` | PowerShell Win32 API abuse followed by scripted remote lateral movement | T1059.001, T1021 | execution, lateral_movement | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9206` | 9206 | YAML correlation | `backend/app/rules/correlation_rules.yml:48` | Domain trust discovery followed by WMI execution | T1482, T1047 | discovery, execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9207` | 9207 | YAML correlation | `backend/app/rules/correlation_rules.yml:57` | Password policy discovery followed by AS-REP Roasting | T1201, T1558.004 | discovery, credential_access | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9208` | 9208 | YAML correlation | `backend/app/rules/correlation_rules.yml:66` | Ingress tool transfer followed by suspicious Windows service persistence | T1105, T1543.003 | command_and_control, persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9209` | 9209 | YAML correlation | `backend/app/rules/correlation_rules.yml:76` | Mark-of-the-Web bypass followed by developer utility proxy execution | T1553.005, T1127 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9210` | 9210 | YAML correlation | `backend/app/rules/correlation_rules.yml:85` | Token impersonation escalation followed by SID-History injection | T1134.002, T1134.005 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9211` | 9211 | YAML correlation | `backend/app/rules/correlation_rules.yml:94` | Code signing policy tampering followed by service registry hijack | T1553.006, T1574.011 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9212` | 9212 | YAML correlation | `backend/app/rules/correlation_rules.yml:103` | ADCS certificate theft tooling followed by logon script modification | T1649, T1037.003 | credential_access, persistence | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9213` | 9213 | YAML correlation | `backend/app/rules/correlation_rules.yml:112` | Scripted archive staging followed by outbound transfer | T1560.002, T1041 | collection, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9214` | 9214 | YAML correlation | `backend/app/rules/correlation_rules.yml:121` | Token impersonation followed by indirect LOLBin execution | T1134.003, T1202 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `hardcoded-correlation-9215` | 9215 | Hardcoded correlation | `backend/app/services/correlation_engine.py:507` | Heartbeat-gated telemetry silence (possible ETW/Sysmon blinding) | T1562.006 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9216` | 9216 | YAML correlation | `backend/app/rules/correlation_rules.yml:130` | Defense evasion followed by forced system shutdown/reboot | T1562.002, T1529 | defense_evasion, impact | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9217` | 9217 | YAML correlation | `backend/app/rules/correlation_rules.yml:139` | Indirect LOLBin execution followed by clearing persistence | T1202, T1070.009 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9218` | 9218 | YAML correlation | `backend/app/rules/correlation_rules.yml:148` | Token impersonation followed by untrusted VNC lateral movement | T1134.003, T1021.005 | defense_evasion, lateral_movement | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9219` | 9219 | YAML correlation | `backend/app/rules/correlation_rules.yml:157` | Custom encrypted blob staging followed by outbound transfer | T1560.003, T1041 | collection, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9220` | 9220 | YAML correlation | `backend/app/rules/correlation_rules.yml:166` | Office outbound template fetch followed by suspicious child execution | T1221, T1204.002 | defense_evasion, execution | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9221` | 9221 | YAML correlation | `backend/app/rules/correlation_rules.yml:175` | System utility masquerade copy followed by network history clearing | T1036.003, T1070.007 | defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9222` | 9222 | YAML correlation | `backend/app/rules/correlation_rules.yml:184` | Clipboard data harvesting followed by outbound script connection | T1115, T1041 | collection, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9223` | 9223 | YAML correlation | `backend/app/rules/correlation_rules.yml:193` | Group Policy discovery followed by GPO abuse | T1615, T1484.001 | discovery, defense_evasion | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9224` | 9224 | YAML correlation | `backend/app/rules/correlation_rules.yml:202` | Bulk local file read followed by local data staging | T1005, T1074.001 | collection | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9225` | 9225 | YAML correlation | `backend/app/rules/correlation_rules.yml:211` | Removable media access followed by data staging | T1025, T1074 | collection | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9226` | 9226 | YAML correlation | `backend/app/rules/correlation_rules.yml:220` | Network share access followed by local data staging | T1039, T1074.001 | collection | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9227` | 9227 | YAML correlation | `backend/app/rules/correlation_rules.yml:229` | Keylogger hook injection followed by local data staging | T1056.001, T1074.001 | collection | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9228` | 9228 | YAML correlation | `backend/app/rules/correlation_rules.yml:238` | Credential API hooking followed by outbound script connection | T1056.004, T1041 | collection, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9229` | 9229 | YAML correlation | `backend/app/rules/correlation_rules.yml:247` | Browser session cookie theft followed by outbound transfer | T1539, T1041 | credential_access, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `yaml-correlation-9230` | 9230 | YAML correlation | `backend/app/rules/correlation_rules.yml:256` | YARA packed binary dropped followed by outbound C2 transfer | T1027.002, T1041 | defense_evasion, exfiltration | migrated | - | unique rule ID with usable ATT&CK mapping; eligible for a later approved conversion into the Sigma tree |
| `hardcoded-threat-intel-9301` | 9301 | Hardcoded threat intel | `backend/app/services/detection_engine.py:39` | Local threat-intelligence indicator match | - | - | quarantined | - | no ATT&CK technique; threat-intel indicator matching infers no ATT&CK behavior |
| `yara-CyberCore_Binary_Padding_Overlay` | - | YARA | `collector/yara/cybercore_evasion.yar:1` | CyberCore_Binary_Padding_Overlay | T1027.001 | defense_evasion | merged | 5922 | YARA rule is already mirrored as Sigma 5922 with matching ATT&CK technique T1027.001 |
| `yara-CyberCore_Embedded_Base64_PE_In_File` | - | YARA | `collector/yara/cybercore_evasion.yar:58` | CyberCore_Embedded_Base64_PE_In_File | T1027.009 | defense_evasion | merged | 5926 | YARA rule is already mirrored as Sigma 5926 with matching ATT&CK technique T1027.009 |
| `yara-CyberCore_Software_Packing_UPX_MPRESS` | - | YARA | `collector/yara/cybercore_evasion.yar:14` | CyberCore_Software_Packing_UPX_MPRESS | T1027.002 | defense_evasion | merged | 5923 | YARA rule is already mirrored as Sigma 5923 with matching ATT&CK technique T1027.002 |
| `yara-CyberCore_Steganography_Appended_PE_In_Image` | - | YARA | `collector/yara/cybercore_evasion.yar:30` | CyberCore_Steganography_Appended_PE_In_Image | T1027.003 | defense_evasion | merged | 5924 | YARA rule is already mirrored as Sigma 5924 with matching ATT&CK technique T1027.003 |
| `yara-CyberCore_Stripped_Or_Reflective_PE` | - | YARA | `collector/yara/cybercore_evasion.yar:45` | CyberCore_Stripped_Or_Reflective_PE | T1027.008 | defense_evasion | merged | 5925 | YARA rule is already mirrored as Sigma 5925 with matching ATT&CK technique T1027.008 |

## Merged sources

These source rules already have a Sigma counterpart. Their source files
remain untouched; they are recorded as merged to avoid duplicate rule IDs
or duplicate detections in a future conversion.

| Source ID | Rule ID | Sigma rule | Technique | Reason |
| --- | ---: | ---: | --- | --- |
| `python-builtin-5009` | 5009 | 5009 | T1003.002 | rule_id 5009 is already represented in Sigma backend/app/rules/sigma/credential_access/5009_sam_access.yml with matching technique(s) T1003.002 |
| `yara-CyberCore_Binary_Padding_Overlay` | - | 5922 | T1027.001 | YARA rule is already mirrored as Sigma 5922 with matching ATT&CK technique T1027.001 |
| `yara-CyberCore_Embedded_Base64_PE_In_File` | - | 5926 | T1027.009 | YARA rule is already mirrored as Sigma 5926 with matching ATT&CK technique T1027.009 |
| `yara-CyberCore_Software_Packing_UPX_MPRESS` | - | 5923 | T1027.002 | YARA rule is already mirrored as Sigma 5923 with matching ATT&CK technique T1027.002 |
| `yara-CyberCore_Steganography_Appended_PE_In_Image` | - | 5924 | T1027.003 | YARA rule is already mirrored as Sigma 5924 with matching ATT&CK technique T1027.003 |
| `yara-CyberCore_Stripped_Or_Reflective_PE` | - | 5925 | T1027.008 | YARA rule is already mirrored as Sigma 5925 with matching ATT&CK technique T1027.008 |

## Quarantined sources

| Source ID | Rule ID | Source | Reason |
| --- | ---: | --- | --- |
| `hardcoded-threat-intel-9301` | 9301 | `backend/app/services/detection_engine.py:39` | no ATT&CK technique; threat-intel indicator matching infers no ATT&CK behavior |

## Verification

- Source SHA-256 digests are recorded in
  `backend/tools/migrate/phase3_source_inventory.json`; reruns fail on drift.
- Curated Sigma baseline: in=473, migrated=444,
  merged=27, quarantined=2.
- Curated Sigma rules loaded after inventory: 473.
- Fixture match snapshot unchanged: `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00`.
- Reconciliation invariant:
  in=58 = migrated=51 + merged=6 + quarantined=1.

## Open decisions

- 51 migrated candidates need an explicit conversion
  decision before any source or runtime rule changes are made.
- Python rule 5009 and five YARA rules are already mirrored in Sigma;
  confirm export de-duplication behavior before generating Sigma/Wazuh files.
- Hardcoded threat-intel rule 9301 is quarantined because indicator matches
  do not imply ATT&CK behavior; confirm this long-term disposition.
- Earlier Phase 2 metadata decisions remain open: 20 rules without
  `test_events`/`confidence_rationale`/`known_evasions`, the two multi-tactic
  5211/5212 tags, quarantined Sigma rules 2001/3002, and parent-technique tags.
