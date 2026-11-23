# Phase 3 — Prioritized Sigma detections

## Pack summary

The current 5000+ pack contains 73 Sigma rules across 56 unique ATT&CK
Enterprise v14 techniques:

- `5001`–`5020`: Linux persistence, Windows persistence and privilege escalation,
  credential access, discovery, lateral movement, collection, impact, and DNS.
- `5101`–`5141`: curated Windows and Linux execution, credential access,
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

Current collector-profile availability for these 73 rules:

| Profile | Runnable rules |
| --- | ---: |
| Default | 54 |
| Windows lab | 52 |
| Linux | 7 |

Counts overlap. Rules that lack a matching checked-in collector remain
explicitly unavailable rather than being counted as deployed coverage. The
Linux process rules and web-server reconnaissance rules need corresponding
collector inputs before they can run in those environments; the checked-in
Linux profile currently supports only a subset of the Linux and firewall pack.

No rule in this pack has independent attack-simulation or public-dataset
validation yet. The 56 mapped techniques are claimed coverage; unit fixture
results are reported separately and do not establish precision, recall,
false-positive rate, or prevalence. Those metrics require an isolated benign
emulation/replay harness and representative baseline data.

## Validation

From `backend`, run:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py
```

The latest catalog validation reports 93 Sigma rules with zero validation
errors. Phase 3-specific test and telemetry totals are remeasured from the
catalog; do not treat these snapshot counts as production performance or
analyst-outcome metrics.
