# Phase 3 — Prioritized Sigma detections

> **Correction (2026-11-27):** The counts and validation finding below are a
> historical Phase 3 snapshot. The current validator catalog has 525 YAML files
> (473 curated and 52 converted), zero validation errors, and runnable counts
> of 436 default, 248 Windows lab, and 55 Linux. The current exported coverage
> inventory has 523 unique, fully mapped rules. Current Windows/Linux Fluent
> Bit configuration shares `collector/fluent-bit-windows-filters.yaml` and
> `collector/fluent-bit-delivery.yaml`; Linux collection is configured in
> `collector/fluent-bit-linux.yaml`. Scan rules `5211` and `5212` are under
> `backend/app/rules/sigma/discovery/`, not `reconnaissance`. Collector
> environment precedence is `collector/.env`, then `backend/.env`, with
> existing process variables winning. EVE JSON is ignored runtime data, and
> Windows plus the optional Docker sensor tail `*eve.json`, including
> `collector/data/eve.json`. See
> [PHASE7_OPERATIONS.md](PHASE7_OPERATIONS.md) and
> [TELEMETRY_PROFILES.md](../TELEMETRY_PROFILES.md) for current status.

## Pack summary

The current working tree contains 451 Phase 3 Sigma rules (IDs 5001 and above)
across 373 unique ATT&CK Enterprise techniques. The catalog includes Windows
and Linux execution, credential access, persistence, defense evasion,
discovery, lateral movement, collection, impact, DNS, web and firewall
reconnaissance, and command-shell detections. Use the live catalog for the
complete rule inventory because rule IDs and coverage evolve.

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

Current collector-profile availability for the 451 Phase 3 rules:

| Profile | Runnable rules |
| --- | ---: |
| Default | 399 |
| Windows lab | 190 |
| Linux | 49 |

Counts overlap. Rules that lack a matching checked-in collector remain
explicitly unavailable rather than being counted as deployed coverage. The
Linux profile now supports auditd-backed Linux variants for cross-platform
account, discovery, execution, persistence, defense-evasion, and impact
behaviors. The coverage report tracks fixture references, configured
telemetry, and independent validation separately; none alone establishes
collector delivery or real-world detection. Windows-specific techniques are
not relabeled as Linux coverage. Linux systemd timers and XDG autostart use
their own ATT&CK sub-technique mappings rather than being mislabeled as Windows
scheduled tasks or registry startup.

Auditd captures process execution arguments to support the Linux command-based
rules. This adds substantial event volume and can record sensitive command
arguments, so it is intended only for the isolated lab. Account and group
management rules use dedicated audit watches. Both require the host rules in
`collector/audit/50-cybercore.rules` to be loaded and Fluent Bit to forward
`linux-auditd` records.

The credential-access additions include rules `5142`–`5159`. Their fixtures
use synthetic events; the password-spray correlation test additionally
verifies that five failures across distinct accounts are needed to alert.
Rule 5144 requires Directory Service Access auditing and directory-object
SACLs for Security event 4662. Rule 5145 is Linux-only; its telemetry is not
considered configured by the default Windows profile. WDigest registry-command
detection is mapped to T1112 (Modify Registry), not to the unrelated
T1556.001 sub-technique.

No rule in this pack has independent attack-simulation or public-dataset
validation yet. The 373 mapped techniques are rule/test/configuration claims;
unit fixture results do not establish precision, recall, false-positive rate,
or prevalence. Those metrics require an isolated benign emulation/replay
harness and representative baseline data.

## Phase 4 test workflow

From `backend`, run:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py
python -m pytest -p no:cacheprovider tests/test_mitre_coverage.py tests/test_telemetry_profiles.py tests/test_detections.py
```

Every loaded Sigma rule has a positive and a negative fixture registered in
`tests/rule_fixture_manifest.yml`; each 5000+ rule also references synthetic
events in `tests/fixtures/phase3_events.yml` and is exercised as a separately
named parameterized test. Correlation rules have additional sequence tests.
The current availability report contains 471 loaded rules and one validation
finding: the fixture manifest still references 19 IDs (`5001`–`5008` and
`5010`–`5020`) that are absent from the loaded catalog. Resolve that stale
manifest before treating catalog validation as clean. Runnable profile counts
are remeasured from the catalog; do not treat these snapshot counts as
production performance or analyst-outcome metrics.
