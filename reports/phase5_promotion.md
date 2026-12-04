# Phase 5 quarantined promotions and fixture gaps

This phase promotes the remaining quarantined sources without altering detection conditions, rule IDs, or numeric severities. The 9301 threat-intel rule keeps its runtime confidence thresholds and alert text while moving from a hardcoded Python definition to a Sigma-backed YAML definition. The 2001 and 3002 audit rules gain explicit ATT&CK mappings consistent with their sibling rules. 5211 and 5212 gain synthetic positive/negative fixtures.

## Summary

| Metric | Value |
| --- | ---: |
| Rules in scope | 5 |
| Promoted to migrated | 5 |
| Merged | 0 |
| Quarantined | 0 |
| Curated Sigma rules | 473 |
| Converted rule identities | 525 |
| Runtime rule identities (unchanged) | 524 |
| Fixture match snapshot sha256 | `8affc502fc8631a2ee6513c5b0f45c417ac8cc864ff45b96d655e9a49b6541ef` |

## Reconciliation

- in = migrated + merged + quarantined
- in = 5
- migrated = 5
- merged = 0
- quarantined = 0

## Promotions

| Rule | Previous state | New state | Technique | Tactic | Sigma path |
| ---: | --- | --- | --- | --- | --- |
| 9301 | quarantined (hardcoded) | migrated (converted) | none | none | `backend/app/rules/sigma_converted/threat_intel/9301_local_threat_intelligence_indicator_match.yml` |
| 2001 | quarantined | migrated | T1548.003 | defense_evasion | `backend/app/rules/sigma/defense_evasion/2001_linux_sudo_command.yml` |
| 3002 | quarantined | migrated | T1098 | persistence | `backend/app/rules/sigma/persistence/3002_linux_critical_system_file_changed.yml` |

## Threat-intel runtime preservation

- `desc` and rule state listing remain `Local threat-intelligence indicator match` / `threat-intel`.
- Alert title remains `Threat-intelligence indicator matched`.
- Alert evidence remains `Local indicator match; ATT&CK=not-applicable`.
- Default confidence floor remains 50; thresholds remain 80/high/10, 50/medium/6, and 0/low/3.
- ATT&CK mapping remains empty because indicator matching infers no behavior.

## Fixture and field additions

| Rule | Positive fixture | Negative fixture |
| ---: | --- | --- |
| 5211 | `phase3.5211.positive` | `phase3.5211.negative` |
| 5212 | `phase3.5212.positive` | `phase3.5212.negative` |

- `AlertSignature` and `AlertCategory` are now normalized for Suricata firewall records.
- The Phase 1 fixture snapshot remains frozen; this phase writes a separate `reports/phase5_fixture_match_baseline.json`.

## Verification

- Phase 2 check with `--post-promotion` verifies promoted paths and fingerprints.
- Phase 3 check with `--post-conversion` verifies the archived inventory against the post-promotion Sigma baseline.
- Phase 4 check with `--post-promotion` verifies the frozen 51 conversions plus the new 9301 converted rule.
- Existing fixture match results are unchanged; only new fixture results are added.
- `test_api.py` 3002 assertion now expects the approved `T1098` mapping instead of `unmapped`.
- Full pytest and validator results are recorded in the batch summary.

## Open decisions

- 5009 and YARA mirrors 5922-5926 stay merged pending export de-duplication review.
- The remaining curated rules without `test_events` are unchanged from Phase 2.
- Redis/fakeredis and exported coverage artifacts remain out of scope for this batch.
