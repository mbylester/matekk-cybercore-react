# Phase 6 closure of remaining migration decisions

This phase closes the three decisions left open after Phase 5 without changing detection logic, rule IDs, or numeric severities.

## Summary

| Metric | Value |
| --- | ---: |
| Rules in scope | 16 |
| Metadata/fixture gaps closed | 16 |
| Merged | 0 |
| Quarantined | 0 |
| Exported coverage rules | 523 |

## Reconciliation

- in = migrated + merged + quarantined
- in = 16
- migrated = 16
- merged = 0
- quarantined = 0

## Merged-rule export reconciliation

- 5009 and YARA mirrors 5922-5926 remain the single canonical Sigma rules from Phase 1; no legacy duplicates were restored.
- The coverage export is regenerated from the current collector profiles and contains 551 rule/technique rows for 523 unique rules.
- Promoted rules 2001, 3002, 5211, 5212 are present; 5009 uses the current curated field list.

## Test-event gap closure

| Rule | Positive fixture | Negative fixture |
| ---: | --- | --- |
| 1001 | `phase3.1001.positive` | `phase3.1001.negative` |
| 1002 | `phase3.1002.positive` | `phase3.1002.negative` |
| 1003 | `phase3.1003.positive` | `phase3.1003.negative` |
| 2002 | `phase3.2002.positive` | `phase3.2002.negative` |
| 4001 | `phase3.4001.positive` | `phase3.4001.negative` |
| 4002 | `phase3.4002.positive` | `phase3.4002.negative` |
| 4003 | `phase3.4003.positive` | `phase3.4003.negative` |
| 4004 | `phase3.4004.positive` | `phase3.4004.negative` |
| 4101 | `phase3.4101.positive` | `phase3.4101.negative` |
| 4201 | `phase3.4201.positive` | `phase3.4201.negative` |
| 4202 | `phase3.4202.positive` | `phase3.4202.negative` |
| 4302 | `phase3.4302.positive` | `phase3.4302.negative` |
| 4303 | `phase3.4303.positive` | `phase3.4303.negative` |
| 4304 | `phase3.4304.positive` | `phase3.4304.negative` |
| 4305 | `phase3.4305.positive` | `phase3.4305.negative` |
| 4306 | `phase3.4306.positive` | `phase3.4306.negative` |

- Fixture match snapshot: `b79921585b94551e161bc0a0eaeef63841ae2f12ad8e6afa7e75986151712860`.

## Redis and collector-profile coverage

- Test-time fakeredis closure inspection is neutralized for Python 3.14.
- Collector inventory reads literal `record.source_type` assignments from Lua filters as well as `record_modifier` entries.
- Exported artifacts are regenerated from the current profiles so the checked-in exports match the runtime coverage calculation.
- Frontend coverage views consume `/detection/coverage` live and build their CSV/Navigator downloads from that response, so no frontend source change is required for the regenerated static exports.

## Verification

- Phase 6 `--check` verifies frozen exports, fixtures, and metadata.
- Phase 5 `--post-phase6` and Phase 2/3/4 `--post-phase6` checks accept the Phase 6 fixture baseline while preserving earlier frozen reports.
- Full pytest and validator results are recorded in the batch summary.

## Open decisions

- None. The three prior decisions are closed by this phase.
