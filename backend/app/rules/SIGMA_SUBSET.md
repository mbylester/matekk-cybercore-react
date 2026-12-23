# Detection rule catalog and reviewed Windows rules

The backend loads curated `sigma/<tactic>/*.yml` files recursively and the
project-specific models under `sigma_converted/`. `sigma_loader.py` is the
catalog facade; `rule.py` exposes the runtime rule collection. Curated rules
use a deliberately limited, portable Sigma subset validated with pySigma and
compiled by the project compiler. Converted rules support matcher, count-group,
event-transition, sequence, first-seen, heartbeat, and threat-intelligence
models. Invalid curated YAML, unsupported operators or conditions, invalid
correlation configuration, and duplicate rule IDs fail catalog validation
rather than being silently skipped.

## Supported rule format

- Curated `logsource` supports `product: windows` with configured Windows
  services, or `product: linux` with `auth`, `auditd`, `process`, or `fim`;
  each also requires a supported `category`. The Linux profile forwards auth
  journal entries and raw auditd records. Command-based Linux rules inspect
  those raw messages when the host audit rules record the relevant activity;
  the current profile does not emit normalized `linux-process` events.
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
  `required_fields`, `severity_rationale`, `benign_explanations`, and `tuning`,
  plus lifecycle status, confidence, author, version, and references. The alert
  evidence records the rule, MITRE ID (or `unmapped`), event ID, channel,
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
| 4201 | Windows local or domain account creation. Security 4720; `SubjectUserName` and `TargetUserName`. | Event ID 4720 with a non-empty target name. | Approved provisioning and help-desk workflows. Correlate subject, target, host role, and change record. | Medium: a security-relevant change commonly occurs during administration. Evidence includes event, channel, subject/target, and MITRE T1136. |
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

## Built-in Linux patterns and correlation

The deterministic Linux rules require an explicit `platform: linux` label.
The rules are triage heuristics, not conclusions about malicious intent.
Rule IDs, severity, source, platform, required input, and optional ATT&CK
metadata are declared with each YAML rule; converted runtime models are
validated by their project-specific schema. ATT&CK coverage is derived from
loaded mappings; unmapped patterns are intentionally not counted as technique
coverage.

| Rule | Required source and match | Benign explanations / expected false positives | ATT&CK mapping |
| --- | --- | --- | --- |
| 1001 | Linux log containing an SSH `Failed password` record with user and source IP. | Mistyped passwords, health checks, and authorized remote administration. | No technique mapping by itself; individual failures are not proof of password guessing. |
| 1002 | Linux log containing `Invalid user` and source IP. | Internet background scans and administrator typos. | No technique mapping by itself. |
| 6122 | Linux log containing an SSH `Failed publickey` record with user and source IP. | A client offering several keys before the right one, and expired automation keys. | T1110, Brute Force. |
| 6123 | Linux log containing a PAM `authentication failure` from anything except SSH and sudo, such as `su` or the console. | Mistyped passwords and locked service accounts. | T1110.001, Password Guessing. |
| 1003 | Linux log reporting an accepted SSH login for `root`. | Authorized break-glass or legacy administration. Treat as high-priority review, not proof of compromise. | T1021.004, SSH. |
| 2001 | Linux log with `sudo:` and `COMMAND=`. | Every routine sudo command can match; this is intentionally a broad audit signal. Reviewers should not treat it as proof of abuse. | T1548.003, Sudo and Sudo Caching; mapped for investigation context, not confirmed abuse. |
| 2002 | Linux log with a sudo authentication failure or incorrect password. | Mistyped credentials and normal privilege elevation attempts. | Unmapped: a failed sudo authentication alone does not establish abuse of elevation. |
| 3002 | FIM event changing `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, or `/etc/ssh/sshd_config`. | Package upgrades, configuration management, account administration, and approved hardening. Baseline authorized writers and change windows. | T1098, Account Manipulation; broad file changes require review and are not proof of tampering. |
| 4001 | Linux process command line contains `/dev/tcp/`, `nc`/`ncat -e`, or `socat ... exec:`. | Authorized network diagnostics and lab tooling can use similar shell features. Validate parent, user, destination, and host role. | T1059.004, Unix Shell. |
| 4002 | Linux process command line pipes `curl` or `wget` output to `sh`, `bash`, or `zsh`. | Controlled bootstrap and deployment scripts can use this pattern. Prefer reviewed local artifacts and verify source, parent, and user. | T1105, Ingress Tool Transfer. |
| 4003 | Linux process command line contains `xmrig`, `minerd`, or `cpuminer`. | Authorized, explicitly approved mining workloads or test samples. Verify executable identity and workload owner. | T1496, Resource Hijacking. |
| 4004 | Linux process command line sets a setuid mode with `chmod` (numeric mode or `+s`). | Package installation and system administration may set legitimate privilege bits. Review target path, owner, parent, and change record. | T1548.001, Setuid and Setgid. |

### Correlation thresholds and validation

| Correlation | Threshold | Grouping and expected behavior | Expected false positives |
| --- | --- | --- | --- |
| 1100, SSH failures | Five failed logins within 60 seconds. | Grouped by hostname and source IP. Lines are grouped into connections first, so the sshd line, the PAM line and the journal copy of one attempt count once, and `message repeated N times` counts N. Keys offered in one connection count once, and not at all if that login succeeds. The individual 1001/1002/6122 observations remain alerts; an SSH line from PAM only counts here. | Shared NAT/VPN egress, password managers, monitoring probes, and repeated user mistakes. |
| 1201, Windows logon | Five Event ID 4625 failures within 300 seconds, followed by Event ID 4624. | Grouped by host, source IP, username, and logon type; only remote-interactive/network types 10 and 3 with usable source IP and username participate. | Shared egress, scheduled jobs, lockout recovery, and mistyped passwords. |
| Sigma aggregation | Per-rule `correlation.count` within its declared `timeframe`. | Grouped by rule, hostname, correlation field, and synthetic/operational boundary; one alert is emitted when the count is met. | Tune to a labeled environment baseline; this in-memory state is not durable across backend restarts. |

Pytest fixtures cover positive and nearby negative samples for the deterministic
Linux patterns and curated Windows rules. They also check the SSH and Windows
threshold boundaries and expiry windows. These tests establish expected code
behavior only; no representative production dataset has been labeled, so
precision and real-world false-positive rates remain unmeasured.
