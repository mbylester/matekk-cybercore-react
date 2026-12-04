# Phase 1 — ATT&CK Coverage Baseline and Gap Analysis

Status: **Ready for review and approval**  
Baseline: committed rule catalog at `5de9e92c05ca409e882eb40c301600d8757b5e65`  
ATT&CK reference: Enterprise v14.1, pinned to STIX data revision
`a877bf5144c5188b102eb035a8959ff68feddd7b`

> **Correction (2026-11-27):** This report preserves the historical Phase 1
> baseline. The current working tree has 525 YAML rule files (473 curated and
> 52 converted), 523 unique exported runtime rules, 384 techniques with a rule
> mapping, 378 in-scope claimed techniques, and 166 telemetry-unassessed
> techniques. Use the [current gap register](../DETECTION_GAP_REGISTER.md) and
> [current Phase 5 coverage report](../../attack-coverage-phase5.md) for current
> counts and regeneration commands.

## Executive summary

The committed catalog does not match the request's stated baseline of 40
deterministic rules. It contains 91 base rule entries, 2 correlation entries,
and 2 custom correlation rules: **95 unique rule IDs**. This report uses that
committed catalog and excludes rules added only in the working tree.

The supplied ATT&CK attachment identifies itself as v20.0, not v14. The
coverage reference and Navigator layer therefore use the official v14.1
Enterprise STIX release, rather than treating the attachment as v14 data.
There are 625 active techniques in the pinned v14.1 reference.

| Measure | Baseline |
|---|---:|
| Unique rule IDs | 95 |
| Rules mapped to at least one valid v14.1 technique | 93 |
| Rules without a valid mapping | 2 |
| Invalid ATT&CK mappings | 0 |
| Unique techniques claimed by a rule | 63 / 625 (10.1%) |
| Techniques with a rule, named test reference, and configured telemetry | 45 / 625 (7.2%) |
| Independently evaluated techniques | 0 |
| Production prevalence / false-positive rate measured | No |

The 45 techniques are **test-referenced**, not independently validated. A
named unit-test reference is not evidence that an ATT&CK emulation or labeled
evaluation passed. The coverage API and JSON keep claimed, test-referenced,
and independently evaluated measures distinct.

This report is the historical Phase 1 baseline. Current catalog gaps and
follow-up evidence requirements are tracked in the
[Detection Capability Gap Register](../DETECTION_GAP_REGISTER.md).

## Method and evidence

The technique universe comes from the pinned ATT&CK v14.1 Enterprise
reference in `backend/app/data/attack_v14_techniques.json`. Rule mappings are
checked against that reference; rules with no valid mapping remain visible in
the inventory. The matrix includes direct required fields and log source
metadata, plus upstream rule IDs and source details for correlations.

Coverage states mean:

| State | Count | Interpretation |
|---|---:|---|
| `covered` | 45 | Valid rule mapping, at least one named test reference, and a configured telemetry alternative |
| `rule_without_test` | 18 | A rule claims the technique, but no valid named test reference is recorded |
| `partial` | 0 | A rule and test reference exist, but no configured telemetry alternative matches |
| `telemetry_only` | 2 | A documented technique-specific telemetry alternative is configured, but no rule maps to it |
| `neither` | 1 | No rule or documented telemetry alternative |
| `telemetry_unassessed` | 559 | Technique-specific telemetry feasibility has not been assessed; this is not evidence that telemetry is absent |

The remaining 580 techniques are gaps against the test-reference criterion.
This metric describes catalog and configuration evidence only; it does not
measure detection quality, event prevalence, alert volume, or false positives.
No independent attack validation evidence was supplied or recorded.

## Existing-rule inventory notes

- Rule IDs 2001 and 3002 are intentionally left unmapped: their generic sudo
  and sensitive-file-change signals do not establish a sufficiently specific
  ATT&CK behavior on their own.
- Rule 4202 maps to the v14.1 parent technique T1098 because the previously
  associated child ID T1098.007 is not in this ATT&CK release.
- Office child-process rule 4101 maps to T1059, the valid parent technique;
  its behavior does not justify a more specific sub-technique mapping.
- No invalid v14.1 technique IDs remain in the catalog.

## Telemetry actually configured

The matrix was checked against `collector/fluent-bit.yaml` and
`collector/fluent-bit-linux.yaml`, not against the broader source list in the
request.

| Platform / source | Configured collection |
|---|---|
| Windows Security | Security channel, filtered to Event IDs 4624, 4625, 4648, 4672, 4688, 4698, 4720, 4722, 4732, 4768, 4769, and 1102 |
| Windows PowerShell | Microsoft-Windows-PowerShell/Operational, Event ID 4104 |
| Windows System | System channel, Event ID 7045 |
| Sysmon | Microsoft-Windows-Sysmon/Operational, unfiltered in this collector |
| Other Windows channels | Setup, Windows PowerShell, and Application through the base Windows event input |
| Windows file/process events | JSONL FIM and process inputs |
| Windows firewall | Windows Firewall W3C log input |
| Linux authentication | `/var/log/auth.log` and `/var/log/secure` |
| Linux audit | `/var/log/audit/audit.log` |
| Web server | No web-server collector input found |

Collector presence does not prove that the event fields required by every
potential technique are normalized, enabled at the endpoint, or available in
production. In particular, 559 techniques have no technique-specific
telemetry assessment in this baseline.

## Ranked gaps

Priority is a triage aid based on existing rule/test state and ATT&CK tactic
impact, **not prevalence**. P0 means a claimed detection can be tested without
first creating a new technique mapping. P2/P3 rank uncovered techniques by
impact category; their telemetry suitability still needs assessment.

| Priority | Count | Interpretation |
|---|---:|---|
| P0 | 18 | Existing rule claims without a valid named test reference |
| P1 | 0 | No high-impact telemetry-only gap met the current ranking criteria |
| P2 | 252 | Uncovered techniques ranked high impact |
| P3 | 310 | Uncovered techniques ranked medium, low, or unknown impact |

P0 examples include T1552.001 (Credentials In Files), T1134 (Access Token
Manipulation), T1548.002 (Bypass User Account Control), T1486 (Data Encrypted
for Impact), and T1560 (Archive Collected Data). The complete, sorted list,
with reason, source-readiness, and priority, is in
`backend/attack_coverage.json` and is also computed by
`compute_coverage()["gaps"]`.

Selected tactic observations (claimed / test-referenced) are:

| Tactic | Claimed | Test-referenced | Gap observation |
|---|---:|---:|---|
| Exfiltration | 0 | 0 | No current technique mappings |
| Collection | 1 | 0 | A claimed rule lacks a valid test reference |
| Reconnaissance | 9 | 0 | Claims exist, but none meet the test-reference criterion |
| Resource development | 0 | 0 | No current technique mappings |
| Initial access | 1 | 1 | Sparse relative to the tactic's technique set |

These are coverage observations, not statements about attack prevalence or
business risk. MITRE tactic totals can include a technique under more than one
tactic; do not sum tactic totals as if they were mutually exclusive.

## Prioritized roadmap proposal

1. **Phase 2 — Rule format and lifecycle:** adopt Sigma as canonical format,
   maintain Git YAML plus PostgreSQL environment state, define tuning and
   suppression controls, and add schema/parse/field-availability/positive-
   negative validation in CI. Preserve the Phase 1 catalog baseline.
2. **Close the 18 P0 test-reference gaps:** add positive and negative tests
   where the existing behavior supports a precise detection. Record executed
   results separately; do not label a technique validated from a test name
   alone.
3. **Phase 3 — New detections:** prioritize gaps only after assessing source
   and normalized-field feasibility. Start with high-impact gaps and tactics
   with no test-referenced mappings; do not infer that a collector input alone
   is adequate telemetry.
4. **Phase 4 — Correlation and incidents:** add bounded state, late-event
   handling, deduplication, and entity/sequence correlation with explicit
   windows and state limits.
5. **Phase 5 — Threat intelligence:** enrich locally from cached public
   indicators, audit feed use, rate-limit external lookups, and require
   approval before any SOAR action.
6. **Phase 6 — Independent validation:** use benign isolated simulations and
   public datasets; record per-rule/per-technique TP/FP/FN and time-to-detect
   evidence. Exclude synthetic events from production metrics and prevent
   synthetic alerts from triggering destructive SOAR.
7. **Phase 7 — Operations and quality:** expose claimed vs tested coverage,
   source health, noisy/zero-hit rules, alert volume, MTTD, and measured
   performance against the stated SLOs.

Production prevalence cannot be used to prioritize gaps until representative,
labeled production data is available. The first operational follow-up should
also assess telemetry and field normalization for the 559 unassessed
techniques.

## Deliverables and regeneration

| Deliverable | Location |
|---|---|
| Pinned v14.1 technique reference | `backend/app/data/attack_v14_techniques.json` |
| Coverage computation and gap ranking | `backend/app/services/mitre_coverage.py` |
| Rule-to-technique matrix and source inventory | `backend/attack_coverage.json` |
| ATT&CK Navigator layer | `backend/attack_navigator_layer.json` |
| Generator | `backend/tools/generate_coverage.py` |

From `backend`, regenerate both JSON artifacts with:

```powershell
.venv\Scripts\python.exe tools/generate_coverage.py
```

## Phase 1 completion and approval

- [x] Matrix generated from the committed rules and actual collector inputs
- [x] Navigator layer generated for ATT&CK v14
- [x] Mappings checked against the pinned v14.1 technique universe
- [x] Gaps ranked, with unassessed telemetry and unmeasured prevalence called out
- [x] Prioritized roadmap documented
- [x] Phase 1 baseline and roadmap approved by the user

The approved Phase 1 catalog baseline remains historical; subsequent rule and
test changes are reported separately. Current operational coverage and
performance limitations are documented in
[PHASE7_OPERATIONS.md](../PHASE7_OPERATIONS.md).
