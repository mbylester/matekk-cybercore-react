# Phase 3 detection pack

Phase 3 adds 40 experimental Sigma rules (IDs 5101-5140) to the existing
curated pack. Rules are stored under `app/rules/sigma/phase3/`, grouped by
behavioral tactic. Every rule records its ATT&CK mapping, severity and
confidence rationales, required fields, false-positive guidance, tuning notes,
known evasions, and positive/negative synthetic fixture references.

| Tactic grouping | Rules | Primary telemetry |
|---|---:|---|
| Initial access | 4 | Windows Security authentication |
| Execution | 10 | Windows Security process creation |
| Persistence | 7 | Windows Sysmon/Security/System and Linux auth/auditd |
| Privilege escalation | 2 | Windows Security and Linux auth |
| Defense evasion | 4 | PowerShell Operational and Linux auditd |
| Credential access | 7 | Windows Security and Linux auditd |
| Discovery | 2 | Windows Security process creation |
| Lateral movement | 2 | Windows Security process creation |
| Impact | 2 | Windows Security process creation |
| **Total** | **40** | |

The checked-in profile availability report currently lists 60 curated rules
including the pre-existing 20: 44 have required fields and event IDs in the
default Windows profile, 44 in the Windows lab profile, and 11 in the Linux
auth/auditd profile. These are configuration-based availability counts, not
proof that a collector is deployed, healthy, or forwarding the events.

All Phase 3 rules are `experimental`. Their 80 positive/negative records are
synthetic matcher fixtures. Passing those tests verifies predicate behavior
only; no rule in this pack is claimed as validated against an emulated attack
or a labeled attack dataset. ATT&CK validation, precision, recall, and noise
metrics remain pending the Phase 6 evaluation harness.

## Known telemetry gaps

- Email and identity-provider telemetry are absent, so phishing attachment and
  identity-provider detections are not implemented.
- No web application or network flow/DNS feed is configured, so public-facing
  application exploitation, beaconing, DNS anomalies, and archive-then-upload
  detections remain unavailable.
- Sysmon Operational is collected, but registry-event coverage depends on the
  deployed Sysmon configuration emitting Event ID 13. The Run-key rule is
  experimental; WMI-subscription persistence remains uncovered.
- Linux process and FIM streams are not in the approved Linux profile. Linux
  auditd rules only match raw audit records when the host audit policy emits
  the relevant path/command data.
- Process injection, mass-encryption behavior, lateral movement sequences,
  and multi-event attack chains require richer telemetry or correlation. They
  are not established by these single-event rules.

The next phase is correlation/stateful detection. No additional Phase 4 work
should begin until the user approves this Phase 3 pack.
