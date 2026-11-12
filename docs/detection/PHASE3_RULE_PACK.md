# Phase 3 — Prioritized Sigma detections

## Pack summary

The current 5000+ pack contains 77 Sigma rules across 67 unique ATT&CK
Enterprise techniques:

- `5009`: Windows SAM hive access.
- `5101`–`5164`: curated Windows and Linux execution, credential access,
  persistence, defense evasion, discovery, and lateral movement detections.
- `5201`–`5210`: web and firewall reconnaissance, scanning, and correlation.
- `5301`–`5302`: command shell and user-profile executable detections.

Each rule file records the plain-language description, detection logic,
required normalized fields, ATT&CK mapping, severity and confidence reasoning,
false-positive guidance, tuning notes, known evasions, and positive/negative
synthetic fixture references. Rules remain in `experimental` or `testing`
status; fixtures validate predicate behavior, not real-world detection
effectiveness.

## Test and telemetry status

The focused rule suite executes a positive and a negative synthetic event for
every pack rule. Catalog validation also checks pySigma parsing, supported
compiler semantics, mapped fields, fixture manifests, and required rule
metadata.

Current collector-profile availability for these 77 rules:

| Profile | Runnable rules |
| --- | ---: |
| Default | 41 |
| Windows lab | 38 |
| Linux | 29 |

Counts overlap. Rules that lack a matching checked-in collector remain
explicitly unavailable rather than being counted as deployed coverage. The
Linux profile now supports auditd-backed Linux variants for cross-platform
account, discovery, execution, persistence, defense-evasion, and impact
behaviors. The coverage report lists 62 test-referenced covered techniques;
37 have configured Linux auth or auditd telemetry and 25 currently do not.
Windows-specific techniques are not relabeled as Linux coverage. Linux
systemd timers and XDG autostart use their own ATT&CK sub-technique mappings
rather than being mislabeled as Windows scheduled tasks or registry startup.

Auditd captures process execution arguments to support the Linux command-based
rules. This adds substantial event volume and can record sensitive command
arguments, so it is intended only for the isolated lab. Account and group
management rules use dedicated audit watches. Both require the host rules in
`collector/audit/50-cybercore.rules` to be loaded and Fluent Bit to forward
`linux-auditd` records.

No rule in this pack has independent attack-simulation or public-dataset
validation yet. The 67 mapped techniques are claimed coverage; unit fixture
results are reported separately and do not establish precision, recall,
false-positive rate, or prevalence. Those metrics require an isolated benign
emulation/replay harness and representative baseline data.

## Validation

From `backend`, run:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py
```

The current Sigma catalog has 108 rules. The availability validator reports
22 pre-existing metadata/fixture findings; none is introduced by the new
Linux rules. Do not treat these counts as production performance or
analyst-outcome metrics.
