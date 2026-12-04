# ATT&CK coverage status and exports

Snapshot: **2026-11-27**
Reference: **ATT&CK Enterprise v14.1**

The coverage page uses the selected collector profile and the live rule
catalog. Its figures describe loaded rule mappings, named test references, and
configured telemetry—not observed attacks, evaluation results, or detection
effectiveness.

The Phase 1 baseline is preserved in
[attack-coverage-gap.csv](./attack-coverage-gap.csv). The generated
[after-state gap export](./attack-coverage-after.csv) includes every technique
that is not fully covered, including explicitly out-of-scope techniques and
their reason. Regenerate the coverage JSON, Navigator layer, and after-state
CSV from the repository root with:

```shell
python backend/tools/generate_coverage.py
python backend/tools/generate_technique_gap_register.py
```

## Status definitions

| Status | Meaning |
|---|---|
| Fully covered | A mapped rule, a named test reference, and a configured, rule-compatible telemetry alternative are present. |
| Partial | A mapped rule exists, but at least one required test or compatible-telemetry condition is missing. This includes former rule-only and test-missing states. |
| Telemetry only | A configured technique-specific telemetry alternative exists without a mapped rule. |
| Gap | No mapped rule or configured technique-specific telemetry alternative is present. |
| Not applicable | Explicitly classified outside the current Windows/Linux endpoint and log telemetry scope, with a reason. Not included in coverage denominators. |

Tactic percentages use fully covered techniques divided by in-scope
techniques. If a tactic has no in-scope techniques, its percentage is N/A.
ATT&CK Navigator disabled gray entries represent not-applicable techniques;
yellow means configured catalog coverage that is incomplete or not
independently validated; green requires separate evaluation evidence.

## Current profile snapshots

| Status | Windows | Linux |
|---|---:|---:|
| Fully covered | 321 | 45 |
| Partial | 57 | 333 |
| Telemetry only | 0 | 1 |
| Gap | 167 | 166 |
| Not applicable | 80 | 80 |
| Total | 625 | 625 |

The current exported catalog contains 523 unique runtime coverage rules, all
mapped to valid v14.1 techniques. They touch 384 techniques, including six
explicitly out-of-scope mappings, leaving 378 in-scope claimed techniques.
Windows currently has 321 fully covered techniques; Linux has 45. Independent
attack-validation coverage remains **zero** for both profiles. The 166
techniques marked telemetry-unassessed are unknown, not proven absent.

These are profile-specific catalog/test/configuration results. A configured
source does not prove that a deployed host emits the required event IDs or
fields, and a passing synthetic fixture does not establish precision, recall,
or detection efficacy.

## Historical Phase 5 baseline

Immediately before Phase 5 reclassification, 56 techniques met the rule,
named-test, and configured-telemetry checks, displayed as 56/625 (9.0%).
Phase 5 added no detection rules or validation evidence: it identified 80
techniques as out of the selected telemetry scope, making the in-scope-only
baseline 56/545 (10.3%). The 80 not-applicable techniques were 45 Resource
Development and 35 passive Reconnaissance techniques; active scanning and
phishing-for-information were not blanket-classified out of scope.

The earlier Windows snapshot later reached 73 fully covered techniques after
17 additions from the priority-50 cohort. Those 73/9 Windows/Linux totals are
superseded by the 321/45 profile snapshots above. Historical tactic tables
from that period are not current exports.

## Additional feasible coverage target — historical register

The original request selected 50 additional techniques, excluding the then
fully covered baseline and limited to evidence from the existing Windows and
Linux profiles. The
[priority-50 register](./attack-coverage-priority-50.md) preserves the initial
17-completed/33-planned cohort and its engineering caveats. That split is a
historical planning snapshot, not the current catalog status; later rule and
profile work must be checked against each entry before claiming retrospective
completion.

The original 17 additions were:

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

Those additions used channels and event IDs already in the Windows profile.
They established rule/test/configuration coverage only, not observed attacks or
independent rule-evaluation evidence. Behaviors requiring input capture, cloud
identity, network monitoring, or other absent evidence remain gaps unless a
current compatible source and rule are present.
