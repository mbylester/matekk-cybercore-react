# Phase 2 — Sigma rule lifecycle

> **Correction (2026-11-27):** This document preserves the initial Phase 2
> rollout. Current lifecycle defaults are: `dev` enables experimental, testing,
> and stable rules; `test` enables testing and stable rules; `prod` enables only
> stable rules; deprecated and unknown/missing statuses default to disabled.
> Persisted per-environment state overrides those defaults. `GET
> /api/detection/rules/state` uses the machine API key; rule-state mutations
> require an OIDC administrator. Current catalog validation covers 525 YAML
> files with zero errors and reports 436/248/55 runnable rules in the
> default/Windows-lab/Linux profiles. Current Fluent Bit profiles share
> `collector/fluent-bit-windows-filters.yaml` and
> `collector/fluent-bit-delivery.yaml`, and Linux collection is configured in
> `collector/fluent-bit-linux.yaml`. Scan rules `5211` and `5212` are under
> `backend/app/rules/sigma/discovery/`. Collector environment precedence is
> `collector/.env`, then `backend/.env`, with existing process variables
> winning; EVE JSON is ignored runtime data, and Windows/Docker sensors tail
> `*eve.json`, including `collector/data/eve.json`. Use
> [the current rule lifecycle guide](../../backend/docs/rule_lifecycle.md) for
> operational behavior.

## Canonical rule source

Detection rules are maintained as YAML under `backend/app/rules/sigma/`.
Sigma `id` values remain stable UUIDs; `rule_id` is the internal numeric
identifier. IDs 1000–4999 remain reserved for the existing tactic ranges;
new rules use the next unused ID at or above 5000. ATT&CK tags and `mitre`
metadata use the Enterprise v14 technique IDs.

The loader validates Sigma rules with pySigma and compiles the supported
selection subset into Python predicates. It is not a general-purpose Sigma
backend: unsupported log sources, modifiers, conditions, and value types must
fail validation rather than be treated as non-matches. See
[`backend/app/rules/SIGMA_SUBSET.md`](../../backend/app/rules/SIGMA_SUBSET.md)
for the supported subset and normalized event-field mappings.

## Per-environment state and audit

Set `DETECTION_ENVIRONMENT` to `dev`, `test`, or `prod` for each service
deployment. It defaults to `dev`; invalid values fail configuration loading.
Rule state is stored in PostgreSQL, keyed by `(rule_id, environment)`.
Unconfigured rules use their lifecycle status default; unknown or missing status
defaults to disabled.

Rule 5023 (`Firewall dropped connection`) is disabled in `dev`, `test`, and
`prod` by an audited migration because one firewall `DROP` is not sufficient
evidence of an attack. Firewall telemetry continues to be retained for SIEM
search, and stronger detections can correlate those events. Existing alerts
are preserved; analysts may close or reclassify them after review.
Administrators can explicitly re-enable the rule through the audited
rule-state API if their environment requires per-drop alerts.

Rule 5203 (`High-volume DNS queries from one source`) is also disabled by an
audited migration in all three environments. Routine DNS query diversity
exceeded its low-confidence threshold in live traffic. DNS records remain
searchable, Suricata DNS responses are not alert-eligible, and existing alerts
are preserved. Explicit operator state is not overwritten; an administrator can
re-enable the rule with reviewed tuning through the rule-state API.

Apply the lifecycle migration before deploying code that reads the new tables:

```powershell
cd backend
alembic upgrade heads
```

The additive repair migration `d7a4c91f8e20` recreates missing rule lifecycle
tables if the database revision marker says they were already applied.
Migration `e8b5d2a7c913` aligns `alerts.confidence` with the runtime string
model. Migration `f1a6c8d93042` disables rule 5023 in all three environments
without overwriting an existing explicit state. Migration `a7f4c2d91e30` does the
same for noisy rule 5203 while retaining DNS telemetry. These migrations do not
delete existing alerts, raw events, or Redis dead-letter entries. Review any
dead-lettered batches after a processing failure; applying a schema repair
does not automatically replay them.

Legacy `default` overrides are copied into `dev`, `test`, and `prod`. Legacy
history is retained per environment; the previous JSON keys are removed only
after migration succeeds. State updates append to
`detection_rule_state_history` and remain auditable without a fixed history
cap.

The rule-state API accepts only the three configured environments. State
changes require an administrator and a reason. `GET
/api/detection/rules/{rule_id}/history` provides bounded pagination of
append-only changes. Environment-specific state can be listed with
`GET /api/detection/rules/state?environment=dev`.

Supported tuning is intentionally constrained:

- `allowlist`: normalized event field to a non-empty list of strings.
- `threshold` and `window_seconds`: only for rules that support aggregation.
- `min_confidence`: only for the threat-intelligence rule.

Allowlist field names must have a normalized mapping. Temporary suppressions
are separate from rule tuning and require a reason and expiry.

## Validation and explainability

Run catalog validation and focused tests from `backend`:

```powershell
python tools/validate_rules.py
python -m pytest -p no:cacheprovider tests/test_sigma_rules.py
```

Validation checks required lifecycle metadata, ATT&CK tags, pySigma parsing,
compiler support, field mappings, configured collector profiles, and
positive/negative fixture references. Rules without an available collector
remain explicitly non-runnable for that profile; a mapping alone does not
claim deployment coverage. The current catalog has 108 Sigma rules. The
availability report currently has 22 pre-existing metadata/fixture findings;
its runnable counts are 61 in the default profile, 58 in the Windows lab
profile, and 34 in the Linux profile.

Detection alerts persist `mitre_technique`, `matched_fields`,
`matched_events`, and `confidence` alongside the existing alert fields. These
are evidence summaries, not proof of malicious intent. Synthetic fixture
events remain marked synthetic and must not be used as production validation
results.

Repeated firings for the same rule, agent, host, user, source IP, and
synthetic/production class are stored as one alert aggregate per fixed
five-minute UTC bucket. The record carries `occurrence_count`, `first_seen`,
and `last_seen`; its event evidence fields represent only the latest firing.
Full ingested event records remain in `ingested_events` under their existing
retention policy, so aggregation reduces duplicated alert rows without
discarding the source telemetry.
