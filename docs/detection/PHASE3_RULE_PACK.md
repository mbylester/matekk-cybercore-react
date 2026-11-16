# Phase 3 — Prioritized Sigma detections

## Pack summary

The current 5000+ pack contains 70 Sigma rules across 61 unique ATT&CK
Enterprise v14 techniques:

- `5001`–`5020`: Linux persistence, Windows persistence and privilege escalation,
  credential access, discovery, lateral movement, collection, impact, and DNS.
- `5101`–`5156`: curated Windows and Linux execution, credential access,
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

Current collector-profile availability for these 70 rules:

| Profile | Runnable rules |
| --- | ---: |
| Default | 55 |
| Windows lab | 52 |
| Linux | 7 |

Counts overlap. Rules that lack a matching checked-in collector remain
explicitly unavailable rather than being counted as deployed coverage. The
Linux process rules and web-server reconnaissance rules need corresponding
collector inputs before they can run in those environments; the checked-in
Linux profile currently supports only a subset of the Linux and firewall pack.

The credential-access batch adds rule IDs `5142`–`5156`. Its fixtures use
synthetic events; the password-spray correlation test additionally verifies
that five failures across distinct accounts are needed to alert. Rule 5144
requires Directory Service Access auditing and directory-object SACLs for
Security event 4662. Rule 5145 is Linux-only; its telemetry is not considered
configured by the default Windows profile. WDigest registry-command detection
is mapped to T1112 (Modify Registry), not to the unrelated T1556.001
sub-technique.

No rule in this pack has independent attack-simulation or public-dataset
validation yet. The 61 mapped techniques are claimed rule/test/config coverage;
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
The catalog validator passes with 90 rules and no errors. Runnable profile
counts are remeasured from the catalog; do not treat these snapshot counts as
production performance or analyst-outcome metrics.
