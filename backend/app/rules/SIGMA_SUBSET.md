# Sigma YAML subset and reviewed Windows rules

The backend loads `sigma/*.yml` at startup. This is a deliberately small,
Sigma-inspired subset, not a general Sigma implementation. Invalid YAML,
unsupported operators or condition syntax, invalid correlation configuration,
and duplicate rule IDs raise `SigmaRuleError` with the source file path; rules
are not silently skipped.

## Supported rule format

- `logsource` requires `product: windows` and a supported `service` (one
  service or a list of services) and `category`.
- Each detection selector is a mapping of event field names to scalar values
  or scalar lists. Fields in a selector are ANDed; a scalar list is ORed.
  A list of selector mappings is ORed.
- Field modifiers are `equals` (default), `contains`, `startswith`, `endswith`,
  and `re`. Matching is case-insensitive. Regular expressions use Python's
  regular-expression syntax.
- `detection.condition` accepts selector names with `and`, `or`, `not`, and
  parentheses. Unsupported Sigma expressions such as `1 of selection*`,
  `all of`, aggregation clauses in the condition, or field modifiers combined
  with `|all` are rejected.
- Optional `correlation` accepts exactly `field`, `count`, and `timeframe`
  (positive integer plus `s`, `m`, `h`, or `d`). Matching events are grouped
  by the configured field, host, and synthetic status. The in-memory threshold
  emits one alert and clears that group. It is not durable across restarts,
  does not correlate across hosts, and is not a substitute for the dedicated
  Windows failure-then-success rule 1201.
- Required metadata is validated and retained on each loaded rule:
  `mitre`, `required_fields`, `severity_rationale`, `benign_explanations`, and
  `tuning`. The alert evidence records the rule, MITRE ID, event ID, channel,
  matched fields, source message, host, event time, and synthetic status.
- The engine preserves its existing first-match-per-event behavior. When an
  event can match multiple rules, the rule order determines which alert is
  emitted; keep more specific rules before broader ones.

`EventID`, `Channel`, and common Windows/Sysmon fields are matched from the
normalized event metadata and structured `fields` map. The normalizer retains
raw EventData/OCSF properties in that map. Rules should target only fields
verified in the collector's actual records; missing telemetry fields result
in a non-match.

## Reviewed rule catalog

The severity is an investigation priority, not a probability that an alert is
malicious. Every rule below is heuristic; synthetic fixture tests verify code
behavior, not real-world detection quality.

| Rule | Intended behavior and required telemetry | Logic and assumptions | Benign explanations and tuning | Severity and alert evidence |
| --- | --- | --- | --- | --- |
| 4101 | Office directly starts a script host or shell. Sysmon 1 or Security 4688; `ParentImage`, `Image`, `CommandLine`, `User`, and process IDs/GUIDs when present. | Parent image ends in a known Office executable; child image ends in `cmd`, `cscript`, `mshta`, PowerShell/`pwsh`, or `wscript`; command line must be present. | Macros, add-ins, document conversion, and enterprise automation. Validate paths, signer, user, business workflow, and expected parent-child pairs. | Medium: unusual ancestry is useful context but not proof of malicious execution. Evidence includes event ID, parent/child images, command lines, user, IDs/GUIDs, MITRE T1204.002. |
| 4301 | Encoded PowerShell, or hidden PowerShell combined with no-profile. Security 4688; `Image`, `CommandLine`, `User`, and parent context if available. | PowerShell executable plus encoded-command argument, or both hidden-window and no-profile arguments. Depends on process-creation auditing and command-line inclusion. | Endpoint management and approved non-interactive scripts. Review parent, signer, account, script-block logs, and management-tool baseline. | High: obfuscated/hidden invocation reduces visibility but is not conclusive. Evidence contains matched process fields and MITRE T1059.001. |
| 4302 | Selected LOLBins use arguments associated with remote retrieval or script proxy execution. Security 4688; `Image`, `CommandLine`, and `User`. | Match `certutil`, `mshta`, `rundll32`, `regsvr32`, or `bitsadmin` with one of the configured argument strings. | Software deployment and administrators legitimately use these tools. Review signer, parent process, destination/file, user, and approved tooling; add narrow tuning only after baseline review. | High: suspicious binary/argument combinations merit review, not attribution. Evidence contains executable, command line, event, channel, and MITRE T1218. |
| 4303 | Process accesses LSASS with selected access masks. Sysmon 10; `TargetImage`, `GrantedAccess`, `SourceImage`, `CallTrace`, and `User`. | Target image ends in `lsass.exe` and access mask equals one of the listed values. Requires Sysmon ProcessAccess collection and exact mask representation. | Endpoint protection and diagnostic software may inspect LSASS. Validate signer/path, source process, access mask, call trace, and approved security tools. | High: LSASS access is sensitive; access alone does not establish credential theft. Evidence includes target/source and selected available fields, MITRE T1003.001. |
| 4201 | Windows local/domain account creation. Security 4720; `SubjectUserName` and `TargetUserName`. | Event ID 4720 with a non-empty target name. | Approved provisioning and help-desk workflows. Correlate subject, target, host role, and change record. | Medium: a security-relevant change commonly occurs during administration. Evidence includes event, channel, subject/target, and MITRE T1136.001. |
| 4202 | Member added to the built-in local Administrators group. Security 4732; `TargetSid`, `MemberName`, and `SubjectUserName`. | Event ID 4732, built-in group SID `S-1-5-32-544`, and non-empty member. SID avoids localized group-name matching. | Approved endpoint-management or administrator changes. Review initiating subject, member, device role, and change record. | High: local privilege changes merit prompt review. Evidence includes group SID, member, subject, event, and MITRE T1098.007. |
| 4304 | Windows service installation/change. System 7045; `ServiceName`, `ImagePath`, and `AccountName` when present. | Every 7045 is reported; the event does not establish whether the installation is malicious. | Software installers, drivers, and management agents routinely install services. Validate image path, signer, service account, host, installer, and change record. | Medium: persistence-relevant change, intentionally broad. Evidence includes event/channel and available structured service fields, MITRE T1543.003. |
| 4305 | Scheduled task creation. Security 4698; `SubjectUserName`, `TaskName`, `TaskContent` when present. | Every 4698 is reported; task action/content details are context, not a required match. | Windows, management agents, and applications create tasks. Review author, action, arguments, trigger, user, and software baseline. | Medium: persistence-relevant change, not proof of misuse. Evidence includes event/channel and available task fields, MITRE T1053.005. |
| 4306 | Windows Security audit log cleared. Security 1102; `SubjectUserName`. | Event ID 1102. | Authorized maintenance and incident response may clear logs. Preserve forwarded telemetry and validate account and maintenance record. | High: audit-history loss can impede investigation. Evidence includes event/channel, subject where present, and MITRE T1070.001. |
| 1201 | Repeated remote Windows logon failures followed by success from the same source. Security 4625 then 4624; host, `IpAddress`, `TargetUserName`, `LogonType`. | At least five failures in 300 seconds followed by success, grouped by host/IP/user/logon type; only LogonType 3 or 10; loopback/missing IP and placeholder users are ignored. | Mistyped passwords, shared NAT/VPN, jobs, lockout recovery. Tune threshold/window with labeled data and assess source-IP identity limitations. | High: correlation increases relevance but does not confirm compromise. Evidence includes host/user/IP/type, failure and success events, count/window. |

### Validation notes

Check the installed endpoint's actual channel names, event IDs, and field
shapes before enabling reliance on a rule. The checked-in Fluent Bit profile
collects the required channels/event IDs, but collection filters and audit
policies must also be enabled on the host. For example, 4688 command-line data
requires the relevant Windows audit policy; Sysmon Event ID 10 requires
ProcessAccess configuration; Security 4698 must include the event's task
details if those fields are expected.

Measure quality on a representative, independently labeled dataset. Keep
normal-use baseline data and authorized isolated-lab test data labeled
separately, and report precision, recall, and false-positive rates with sample
counts and host/day breakdowns. Do not treat these synthetic fixtures as
evidence of real-world precision or recall.
