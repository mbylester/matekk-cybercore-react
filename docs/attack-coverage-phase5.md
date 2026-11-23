# ATT&CK coverage status and exports

The coverage page uses the selected collector profile and the live rule catalog.
Its figures describe loaded rule mappings, named test references, and
configured telemetry—not observed attacks, evaluation results, or detection
effectiveness.

The Phase 1 baseline is preserved in [attack-coverage-gap.csv](./attack-coverage-gap.csv).
The generated [after-state gap export](./attack-coverage-after.csv) includes
every technique that is not fully covered, including explicitly out-of-scope
techniques and their reason.

## Status definitions

| Status | Meaning |
|---|---|
| Fully covered | A mapped rule, a named test reference, and a configured, rule-compatible telemetry alternative are present. |
| Rule only | A mapped rule and named test reference exist, but no configured compatible telemetry alternative is present. |
| Test missing | A mapped rule exists without a named test reference. |
| Telemetry only | A configured technique-specific telemetry alternative exists without a mapped rule. |
| Gap | No mapped rule or configured technique-specific telemetry alternative is present. |
| Not applicable | Explicitly classified outside the current Windows/Linux endpoint and log telemetry scope, with a reason. Not included in coverage denominators. |

Tactic percentages use fully covered techniques divided by in-scope techniques.
If a tactic has no in-scope techniques, its percentage is shown as N/A.
ATT&CK Navigator disabled gray entries represent not-applicable techniques;
yellow means configured catalog coverage that is incomplete or not independently
validated; green requires separate evaluation evidence.

## Windows profile snapshot

This snapshot is generated from the current Windows collector profile as of the
latest feasible-rule batch.
Run `python tools/generate_coverage.py` from `backend` to refresh the coverage
JSON, Navigator layer, and after-state CSV.

| Status | Techniques |
|---|---:|
| Fully covered | 73 |
| Rule only | 12 |
| Telemetry only | 0 |
| Test missing | 6 |
| Gap | 454 |
| Not applicable | 80 |
| Total | 625 |

Immediately before the Phase 5 reclassification, the same 56 techniques met
the rule + test-reference + configured-telemetry checks, displayed as 56/625
(9.0%). Phase 5 adds no detection rules or validation evidence: it identifies
80 techniques as out of the selected telemetry scope, so the honest
in-scope-only figure is now 56/545 (10.3%).

The 80 not-applicable techniques are 45 Resource Development techniques and 35
passive Reconnaissance techniques. Active scanning and phishing-for-information
techniques are not blanket-classified out of scope.

| Tactic | Before Phase 5 | After Phase 5 | Current fully covered |
|---|---:|---:|---:|
| Collection | 0 / 37 | 0 / 37 | 0.0% |
| Command and Control | 0 / 40 | 0 / 40 | 0.0% |
| Credential Access | 20 / 64 | 20 / 64 | 39.1% (25 / 64) |
| Defense Evasion | 15 / 191 | 15 / 191 | 10.5% (20 / 191) |
| Discovery | 5 / 46 | 5 / 46 | 10.9% |
| Execution | 8 / 36 | 8 / 36 | 25.0% (9 / 36) |
| Exfiltration | 0 / 19 | 0 / 19 | 0.0% |
| Impact | 3 / 27 | 3 / 27 | 11.1% |
| Initial Access | 1 / 21 | 1 / 21 | 4.8% |
| Lateral Movement | 2 / 23 | 2 / 23 | 13.0% (3 / 23) |
| Persistence | 9 / 115 | 9 / 115 | 16.5% (19 / 115) |
| Privilege Escalation | 8 / 104 | 8 / 104 | 15.4% (16 / 104) |
| Reconnaissance | 0 / 44 | 0 / 9 | 0.0% |
| Resource Development | 0 / 45 | 0 / 0 eligible | N/A |

## Additional feasible coverage target — in progress

The user selected a re-ranked target of **50 additional techniques**, excluding
the existing fully covered baseline, limited to evidence produced by the
current Windows/Linux profiles. The 17 completed and 33 planned entries are
listed in [the priority-50 register](./attack-coverage-priority-50.md). So far,
17 additional Windows techniques are
fully covered with a mapped rule, paired synthetic positive/benign tests, and
a configured compatible telemetry source:

- Eight initial detections: Group Policy Preferences credential search,
  browser credential-database access, password-manager vault archiving, LSA
  authentication-package changes, network-provider registration, per-user
  logon-script configuration, SYSVOL logon-script creation, and Windows
  `at.exe` job creation.
- Five persistence detections: Winlogon Notify registration, Startup-folder
  shortcut creation, Active Setup StubPath changes, AppInit DLL registration,
  and COM server registration.
- Four additional detections: audit-policy changes, deletion of Windows
  event-log files, access to SMB administrative shares, and silent CMSTP INF
  execution.

These rules use event channels and IDs already in the Windows profile; no new
sensor integration was added. This is rule/test/config coverage, not observed
attacks or independent rule-evaluation evidence.

The current total is 73/625 on Windows, up from the measured 56/625 before this
additional-coverage work. **17 of the requested 50 additional techniques are
complete; 33 remain.** Linux remains at 9 fully covered techniques. Behaviors
requiring input-capture, cloud identity, network-monitoring, or other absent
evidence remain gaps.
