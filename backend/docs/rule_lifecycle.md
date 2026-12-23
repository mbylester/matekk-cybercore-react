# Rule authoring and lifecycle

## Canonical source and runtime

Curated rule source lives in `backend/app/rules/sigma/**/*.yml`. Author portable
Sigma detection syntax and the project metadata together. At load and in CI,
pySigma parses each standard Sigma document and applies the field mapping
pipeline. The custom backend then compiles the supported subset in
`app/rules/sigma_loader.py` into Python predicates for the existing event
engine. This evaluator is deliberately limited and rejects unsupported
operators or conditions; it does not claim that every SigmaHQ rule can run
here.

The source-to-normalized field mapping is declared in
`app/rules/field_mapping.yml` and is shared by the runtime evaluator and
availability validator. The validator checks syntax, required metadata,
normalized field mappings, and source/event-ID presence in the default Windows,
Windows lab, and Linux collector profiles. A rule with no runnable profile
remains visible in the report as unavailable; it must not be described as
active coverage.

The default Windows profile collects the selected Security, PowerShell
Operational, and System event IDs from the lab profile. The separate Linux
profile tails auth/syslog and auditd logs. Deployment still requires validating
the host's audit policy, file paths, permissions, and source health; a checked-in
profile is not evidence that a deployed host is sending those events.

## Required rule metadata

Each curated rule records: stable numeric `rule_id`, Sigma `id`, title,
description, ATT&CK tag and mapping, severity (`level`), confidence, lifecycle
status (`experimental`, `testing`, `stable`, or `deprecated`), author, rule
version, references, data source (`logsource`), required normalized fields,
false-positive explanations, severity and confidence rationales, tuning notes,
and known evasion notes. Phase 3 rules also reference one positive and one benign
negative event in the synthetic fixture catalog. Converted rules do the same with
`tests/fixtures/converted_events.yml`, whose samples are lists of records, and
`tests/test_converted_rule_fixtures.py` replays them through the engine. Two
active rules may not share the same logic: only the first could fire, so merge
them or mark one `deprecated`. Sigma's
canonical spelling `test` is accepted as an alias for the project status
`testing` during validation.

The migrated catalog uses a canonical top-level key order, list-valued
`severity_rationale`, unique lowercase tags, tactic tags spelled with
underscores, and MITRE technique names aligned to the bundled Enterprise v14.1
reference. Parent-technique tags such as `attack.t1056` are retained alongside
sub-technique and tactic tags. These conventions are enforced by the idempotent
migrations in `backend/tools/migrate/`; details are recorded in
`reports/schema_normalization.md`.

Do not import community rules wholesale. Review the SigmaHQ rule's source,
license, attribution, required product/service/category, field semantics,
false positives, and operational fit before adapting it. Preserve original
author and reference attribution for imported rules; keep license notices with
the imported pack. The adapted account-creation rule and its upstream
attribution are documented in `backend/app/rules/SIGMAHQ_ATTRIBUTION.md`.

## Status transitions

- `experimental`: authored; syntax and basic fixtures may still change.
- `testing`: reviewed and under labeled positive/benign evaluation.
- `stable`: passed the project's declared telemetry, fixture, and evaluation
  gates for its intended deployment profile. This status alone is not a promise
  of universal precision or recall.
- `deprecated`: retained for history/compatibility but disabled by default in
  every environment.

Default enablement is explicit and environment-aware:

| Status | dev | test | prod |
| --- | --- | --- | --- |
| `experimental` | enabled | disabled | disabled |
| `testing` | enabled | enabled | disabled |
| `stable` | enabled | enabled | enabled |
| `deprecated` | disabled | disabled | disabled |
| unknown/missing | disabled | disabled | disabled |

A persisted per-environment `enabled` value always overrides the lifecycle
default, including an administrator's explicit decision to enable a deprecated
rule. The rules-state API reports `status`, `default_enabled`, `overridden`, and
the effective `enabled` value so the reason for activation is visible.

### Rules enabled by default in production

The stable rules run in production by default. Besides 9301, they are:

- Login failures and brute force: 1001, 1002, 1003, 1100, 1201, 2002, 5148, 6025
- Account and log tampering: 4201, 4202, 4306, 5170, 5611, 5678, 5682, 5741, 6001, 6018
- Credential theft and compromise: 5613, 5614, 5637, 5671, 5672, 5673, 6024

`backend/tests/test_prod_rule_promotion.py` runs each one through the engine with
an attack and a benign record in the shape the collectors send. To promote a rule,
add both records there, then set its status to `stable`. The records are synthetic,
so check alert volume on real hosts after deployment. Rules 5611, 5613, 5614, 5637,
5671, 5672, 5673 and 5682 need Sysmon, because Security 4688 process details are not
read from the rendered message.

### Default noise controls

Rule 5203 (`High-volume DNS queries from one source`) is disabled in `dev`, `test`,
and `prod` by the audited migration `a7f4c2d91e30`. Ordinary clients and resolvers
can exceed its low-confidence threshold of 12 distinct names in five minutes, so
query diversity alone is not used as a default alert. DNS requests and responses
remain retained and searchable, and Suricata DNS responses are explicitly marked
not alert-eligible so resolver replies cannot be counted as client queries.
Existing alerts are preserved. An administrator can explicitly re-enable rule
5203 through the audited rule-state API after tuning the threshold/window and
validating the environment's traffic. The migration preserves any existing
explicit state and is idempotent.

Every rule needs at least one positive and one benign negative fixture, indexed
in `backend/tests/rule_fixture_manifest.yml`; Phase 3 also stores the
referenced normalized records in `backend/tests/fixtures/phase3_events.yml`.
Fixture tests only show that the implementation behaves as expected for those
events; independent attack and benign replay results are reported separately.

## Phase 3 rule pack

The 40 additional experimental rules use IDs 5101-5140 and are grouped with all
other curated rules under `backend/app/rules/sigma/<tactic>/` by ATT&CK tactic.
They target collected Windows
Security, PowerShell Operational, and System records plus Linux auth and auditd
records. The collection profile does not include DNS/network flow, Windows
registry telemetry, email, identity-provider, or Linux process/FIM streams, so
the pack does not claim coverage for those sources.

The Phase 3 fixture cases are deterministic, synthetic matcher tests—not attack
emulation or labeled-dataset validation. A passing fixture demonstrates only
that the predicate distinguishes its authored positive and benign look-alike.
The generated availability report's runnable counts indicate configured
source, event-ID, and field availability only; they do not prove deployment,
source health, precision, recall, or validated ATT&CK coverage. Keep the rules
experimental until Phase 6 evaluation supplies that evidence.

## Validation

Run the following from the repository root in an environment with backend
dependencies installed:

```shell
python backend/tools/validate_rules.py --output backend/rule_availability_report.json
```

CI installs pySigma and
ruamel.yaml, parses every rule, applies the local compiler checks, and emits the
same machine-readable availability report. CI rejects schema/parse failures
and fields without a normalized mapping. It reports source/event-ID gaps
instead of silently marking such rules runnable. Existing positive and
negative fixture tests remain the behavior gate for each rule ID.

Enabled state, environment overrides, and tuning payloads are durably stored in
the existing PostgreSQL-backed `application_state` record and exposed through
`GET /api/detection/rules/state` (machine API key) and
`PUT /api/detection/rules/{rule_id}/state` (OIDC administrator). Runtime
enablement is cached for at most five seconds per environment: the engine builds
one set of enabled rules and reuses it for every event. A change applies at once
in the API process that made it, and within five seconds in other processes such
as the event worker. In production, `/ready` counts the enabled rules that can
fire, so a correlation whose source rules are all disabled is not counted. State
changes are also recorded in the existing audit log. Suppressions (including reason
and expiry) are stored in the same persistent state document. The evaluator
applies allowlists by normalized event field and `threshold` / `window_seconds`
overrides to correlation rules. Allowlists map a field name to string values;
a matching value suppresses that rule for the event. Threshold and window
settings are validated as integers and apply only where the rule has
correlation state.

## Alert explainability

Sigma rule evidence includes its rule title, ATT&CK technique, event ID,
channel, available required/context fields, and source message. Missing fields
are omitted from event evidence and separately reported by rule availability
validation. The original normalized event is retained by ingestion for
investigation. Do not infer a missing field's value from the alert text.

## Dependency rationale

- `pySigma`: validates standard Sigma YAML and syntax; it does not execute rules
  in the service.
- `ruamel.yaml`: parses project-authored rule YAML while preserving safe,
  explicit configuration handling.
- `pytest`: existing fixture runner for positive/negative behavior checks.
