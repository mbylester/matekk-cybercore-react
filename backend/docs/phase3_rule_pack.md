# Phase 3 detection pack

## Current catalog

The current catalog contains 525 Sigma YAML files: 473 curated rules and 52
converted rules. The converted set supports seven execution models—matcher,
count group, event transition, sequence, first-seen, heartbeat, and threat
intelligence—so not every rule is a single-event Sigma predicate.

The exported ATT&CK coverage inventory contains 523 unique runtime rules, all
mapped to valid Enterprise v14.1 techniques. Those rules touch 384 techniques;
six mappings are explicitly out of the selected telemetry scope, leaving 378
in-scope claimed techniques. Of the 625 techniques in the reference, 321 meet
the catalog-level rule, named-test, and configured-telemetry condition, 57 are
partial, 167 are in-scope gaps, and 80 are explicitly out of scope. Independent
attack-validation coverage remains zero.

The validator catalog contains 440 `experimental`, 84 `testing`, and one
`stable` rule. Lifecycle defaults are environment-specific; see
[rule_lifecycle.md](rule_lifecycle.md). Passing synthetic fixtures does not
promote a rule or establish precision, recall, false-positive rate, or
production detection efficacy.

## Profile availability

The checked-in availability report measures source and field compatibility,
not collector deployment or health:

| Profile | Runnable rules |
|---|---:|
| Default Windows | 436 |
| Windows lab | 248 |
| Linux | 55 |
| NDR | 20 |
| Cloud | 14 |
| YARA | 5 |
| Windows ETW | 3 |
| Threat intelligence | 1 |

Counts overlap. A runnable rule can still be unavailable on a host whose audit
policy, Sysmon configuration, permissions, or log paths differ from the
checked-in profile. A non-runnable rule remains visible as unavailable rather
than being counted as deployed coverage.

## Fixtures and validation

Every curated rule has named positive and benign-negative fixture references.
The fixture catalog stores normalized synthetic records, while
`backend/tests/rule_fixture_manifest.yml` separately maps rule IDs to pytest
functions. The validator checks both contracts. Fixture tests demonstrate the
authored matcher behavior only; they are not attack emulation or labeled-data
validation.

Run catalog validation and focused tests from `backend`:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py tests/test_mitre_coverage.py
```

## Linux telemetry caveats

The Linux profile retains raw auditd, journal, auth, cron, and syslog records.
The host audit rules record selected process execution arguments and file
changes for Linux command and persistence detections. Process auditing is
high-volume and can capture sensitive command arguments, so enable it only in
an authorized, isolated lab. General file-integrity collection is not
configured, and raw audit text is not parsed into normalized process events by
the current Linux profile.

The host rules in `collector/audit/50-cybercore.rules` must be loaded and
Fluent Bit must forward `linux-auditd` records before auditd-backed rules can
run. Email, identity-provider, web-application, DNS/network-flow, and other
absent sources are not established by this pack.

## Historical snapshot

Before the 2026-11-27 reconciliation, this document reported 77 rules across
67 techniques, 41/38/29 rules runnable in the default/lab/Linux profiles, and
62 test-referenced techniques. Those figures described an earlier catalog and
are retained only as historical evidence; they are not current coverage.
