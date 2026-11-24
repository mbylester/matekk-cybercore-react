# Phase 2 schema normalization

Normalization is structural. Detection logic, `rule_id`, severity,
`severity_override`, `required_fields`, and MITRE technique IDs are
protected by before/after fingerprints.

## Summary

| Metric | Count |
| --- | ---: |
| Rules processed | 473 |
| Files rewritten | 46 |
| Key order normalized | 26 |
| `severity_rationale` wrapped as list | 21 |
| Tag lists normalized | 2 |
| MITRE names aligned to ATT&CK | 4 |
| Line endings normalized to LF | 46 |
| Protected fingerprints unchanged | True |
| Rules loaded after normalization | 473 |
| Fixture match snapshot sha256 | `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00` |

## State distribution preserved from Phase 1

- in = 473
- migrated = 444
- merged = 27
- quarantined = 2

## Changed rules

| Rule | Key order | Rationale wrapped | Tags | MITRE name | LF endings |
| ---: | --- | --- | --- | --- | --- |
| 1001 | - | yes | - | - | - |
| 1002 | - | yes | - | - | - |
| 1003 | - | yes | - | - | - |
| 2001 | - | yes | - | - | - |
| 2002 | - | yes | - | - | - |
| 3002 | - | yes | - | - | - |
| 4001 | - | yes | - | - | - |
| 4002 | - | yes | - | - | - |
| 4003 | - | yes | - | - | - |
| 4004 | - | yes | - | - | - |
| 4101 | - | yes | - | - | - |
| 4102 | - | yes | - | - | - |
| 4201 | yes | yes | yes | - | - |
| 4202 | - | yes | - | - | - |
| 4301 | - | yes | - | - | - |
| 4302 | - | yes | - | - | - |
| 4303 | - | yes | - | - | - |
| 4304 | - | yes | - | - | - |
| 4305 | - | yes | - | - | - |
| 4306 | - | yes | - | - | - |
| 5009 | yes | yes | yes | - | - |
| 5137 | - | - | - | yes | - |
| 5138 | yes | - | - | - | - |
| 5148 | yes | - | - | - | - |
| 5201 | yes | - | - | - | - |
| 5202 | yes | - | - | - | - |
| 5203 | yes | - | - | - | - |
| 5204 | yes | - | - | - | - |
| 5205 | yes | - | - | - | - |
| 5206 | yes | - | - | yes | - |
| 5207 | yes | - | - | yes | - |
| 5208 | yes | - | - | yes | - |
| 5209 | yes | - | - | - | - |
| 5210 | yes | - | - | - | - |
| 5301 | yes | - | - | - | - |
| 5302 | yes | - | - | - | - |
| 5501 | yes | - | - | - | - |
| 5502 | yes | - | - | - | - |
| 5503 | yes | - | - | - | - |
| 5504 | yes | - | - | - | - |
| 5505 | yes | - | - | - | - |
| 5506 | yes | - | - | - | - |
| 5507 | yes | - | - | - | - |
| 5508 | yes | - | - | - | - |
| 5509 | yes | - | - | - | - |
| 5510 | yes | - | - | - | - |

## Tag rewrites

| Rule | Before | After |
| ---: | --- | --- |
| 4201 | attack.persistence, attack.t1136.001 | attack.t1136.001, attack.persistence |
| 5009 | attack.credential-access, attack.t1003.002, attack.credential_access | attack.t1003.002, attack.credential_access |

## MITRE name rewrites

| Rule | Technique | Before | After |
| ---: | --- | --- | --- |
| 5137 | T1069.002 | Permission Groups Discovery: Domain Groups | Domain Groups |
| 5206 | T1592.002 | Gather Victim Host Information: Software | Software |
| 5207 | T1589.003 | Gather Victim Identity Information: Employee Names | Employee Names |
| 5208 | T1591.001 | Gather Victim Org Information: Physical Locations | Determine Physical Locations |

## Open metadata gaps (not auto-filled)

- Missing `test_events`: 20 rules (1001, 1002, 1003, 2001, 2002, 3002, 4001, 4002, 4003, 4004, 4101, 4201, 4202, 4302, 4303, 4304, 4305, 4306, 5211, 5212)
- Missing `confidence_rationale`: 20 rules
- Missing `known_evasions`: 20 rules
- Multiple tactic tags retained: 2 rules (5211, 5212)
- Parent-technique tags such as `attack.t1056` are retained by design (158 occurrences across 158 rules).

These gaps need an explicit decision or new source content; normalization
did not fabricate rationales, fixtures, or metadata values.
