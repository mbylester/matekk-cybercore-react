# Phase 3 detection pack

The current 5000+ Sigma pack contains 77 rules across 67 ATT&CK techniques.
It includes the original execution, credential access, persistence, defense
evasion, discovery, lateral movement, and impact rules; the Linux-specific
counterparts added for account, discovery, execution, persistence, defense
evasion, and service-impact behaviors; and the web/firewall reconnaissance
rules.

The checked-in profile availability report lists 41 rules runnable in the
default profile, 38 in the Windows lab profile, and 29 in the Linux profile.
These counts indicate configuration compatibility, not that a collector is
deployed, healthy, or forwarding the required events.

The coverage export currently reports 62 test-referenced covered techniques.
Thirty-seven have configured Linux auth or auditd telemetry; 25 do not. Some
behaviors have distinct Linux ATT&CK sub-techniques, such as systemd timers
and XDG autostart, and are not mapped to Windows scheduled-task or registry
startup techniques. Windows-only behaviors remain Windows-only.

All rules remain `experimental` or `testing`. Positive/negative synthetic
fixtures validate matcher behavior only. No rule in this pack is independently
validated against an emulated attack or labeled dataset; precision, recall,
false-positive rates, and detection efficacy remain unmeasured.

## Linux telemetry caveats

The Linux profile reads authentication journal entries and raw auditd records.
The host audit rules also record process execution arguments for Linux
command-based detections. Process auditing is high-volume and can capture
sensitive command arguments, so enable it only in the isolated lab. General
file-integrity collection is not configured. The host audit rules must be
loaded and Fluent Bit must forward `linux-auditd` records for these rules to
run.

Email, identity-provider, and web application telemetry are not configured.
Process injection, mass-encryption behavior, lateral-movement sequences, and
other multi-event chains require richer telemetry or correlation; they are not
established by these single-event rules.

Run catalog validation and focused tests from `backend`:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py tests/test_mitre_coverage.py
```
