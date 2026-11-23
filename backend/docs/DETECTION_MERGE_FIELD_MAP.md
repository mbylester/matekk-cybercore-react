# Five-technique detection merge field map

| Sigma field | Wazuh JSON field | Notes |
|---|---|---|
| `EventID` | `win.system.eventID` | Normalize integer as a string |
| `Channel` | `win.system.channel` | 4104 and Security/Sysmon channels |
| `Image` | `win.eventdata.image` / `win.eventdata.newProcessName` | Normalize decoder-dependent aliases |
| `NewProcessName` | `win.eventdata.newProcessName` | Security 4688 |
| `ParentImage` | `win.eventdata.parentImage` / `win.eventdata.parentProcessName` | Verify decoder fields |
| `ParentCommandLine` | `win.eventdata.parentCommandLine` | Verify decoder fields |
| `CommandLine` | `win.eventdata.commandLine` | EID 1/4688 |
| `ScriptBlockText` | `win.eventdata.scriptBlockText` | EID 4104 |
| `SourceImage` | `win.eventdata.sourceImage` | Sysmon EID 10 |
| `TargetImage` | `win.eventdata.targetImage` | Sysmon EID 10 |
| `GrantedAccess` | `win.eventdata.grantedAccess` | Sysmon EID 10 |
| `CallTrace` | `win.eventdata.callTrace` | Optional noise-context field |
| `TargetObject` | `win.eventdata.targetObject` | Sysmon EID 13 |
| `Details` | `win.eventdata.details` | Sysmon EID 13 |
| `SubjectUserName` | `win.eventdata.subjectUserName` | Security events |
| `TaskName` | `win.eventdata.taskName` | Security 4698 |
| `TaskContent` | `win.eventdata.taskContent` | Security 4698 where available |

## Merge manifest

Use `backend/app/rules/wazuh/mitre_atomic_merge_manifest.json` as the
cross-platform map. It preserves the existing Sigma rule IDs and assigns
custom Wazuh IDs as alternate platform mappings. It does not assign T1033 as
a fallback.
