# Phase 1 reconciliation

in = migrated + merged + quarantined

- in = 473
- migrated = 444
- merged = 27
- quarantined = 2

## Scope

- Tracked baseline rules included: 471
- Untracked WIP rules included by user decision: 2
- ATT&CK reference: Enterprise v14.1 (`backend/app/data/attack_v14_techniques.json`)
- Tactic selection: authoritative `tactic` field for `mitre.id`; ATT&CK `tactics` alternatives recorded in `reports/tactic_review.md`

## Migration result

- Rules loaded after migration: 473
- Files moved with `git mv`: 449
- `attack.<tactic>` tags added: 470
- Detection logic, `rule_id`, and severity fingerprints unchanged for every rule
- Fixture match snapshot: identical (sha256 2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00)

## State definitions

- `migrated`: root-level or `phase3/` rule relocated into the single tactic tree
- `merged`: rule from the split `collection/`, `execution/`, or `reconnaissance/` folders now part of the single tactic tree
- `quarantined`: rule has no usable `mitre.id` tactic mapping and remains under `_quarantine/` pending review

<!-- phase2:start -->

## Phase 2 schema normalization

- Files rewritten: 46
- Key order normalized: 26
- `severity_rationale` wrapped as list: 21
- Tag lists normalized: 2
- MITRE names aligned to ATT&CK: 4
- Line endings normalized to LF: 46
- Detection logic, rule IDs, severity, required fields, and MITRE IDs unchanged
- Fixture match snapshot unchanged: `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00`
- Details: `reports/schema_normalization.md`
<!-- phase2:end -->

<!-- phase3:start -->

## Phase 3 non-Sigma source inventory

- in = 58
- migrated = 51
- merged = 6
- quarantined = 1
- Mode: inventory and reconciliation only; no source or runtime files changed
- Curated Sigma baseline unchanged: in=473, migrated=444, merged=27, quarantined=2
- Fixture match snapshot unchanged: `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00`
- Details: `reports/source_inventory.md`
- Baseline: `backend/tools/migrate/phase3_source_inventory.json`
<!-- phase3:end -->

<!-- phase4:start -->

## Phase 4 non-Sigma source conversion

- in = 51
- migrated = 51
- merged = 0
- quarantined = 0
- Mode: approved conversion; Sigma-backed runtime rules replace legacy sources
- Curated Sigma baseline unchanged: in=473, migrated=444, merged=27, quarantined=2
- Fixture match snapshot unchanged: `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00`
- Details: `reports/source_conversion.md`
- Baseline: `backend/tools/migrate/phase4_conversion.json`
<!-- phase4:end -->

<!-- phase5:start -->

## Phase 5 quarantined promotions and fixture gaps

- in = 5
- migrated = 5
- merged = 0
- quarantined = 0
- Mode: approved promotion; 9301 becomes an active threat-intel runtime rule
- 2001 -> T1548.003 / defense_evasion; 3002 -> T1098 / persistence
- 5211/5212 positive and negative synthetic fixtures added
- Fixture match snapshot (post-promotion): `8affc502fc8631a2ee6513c5b0f45c417ac8cc864ff45b96d655e9a49b6541ef`
- Details: `reports/phase5_promotion.md`
- Baseline: `backend/tools/migrate/phase5_promotion.json`
<!-- phase5:end -->

<!-- phase6:start -->

## Phase 6 remaining decision closure

- in = 16
- migrated = 16
- merged = 0
- quarantined = 0
- Mode: no rule-state change; 16 curated rules gain test references and fixtures
- 5009 and YARA mirrors 5922-5926 remain merged with de-duplicated exports
- Redis/fakeredis and Lua source-type profile gaps closed
- Fixture match snapshot: `b79921585b94551e161bc0a0eaeef63841ae2f12ad8e6afa7e75986151712860`
- Details: `reports/phase6_closure.md`
- Baseline: `backend/tools/migrate/phase6_closure.json`
<!-- phase6:end -->
