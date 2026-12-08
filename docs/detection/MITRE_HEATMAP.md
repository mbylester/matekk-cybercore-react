# ATT&CK rule-mapping heatmap

The `/mitre` page and the three read-only endpoints below report how the
currently loaded detection rules are mapped to ATT&CK Enterprise v14.1. They
are a rule-inventory view, not evidence that telemetry is arriving or that a
rule detects real activity.

## Pinned reference and attribution

The backend uses `backend/app/data/attack_v14_techniques.json`; it does not
download ATT&CK data at runtime.

| Property | Pinned value |
|---|---|
| Domain | Enterprise ATT&CK |
| ATT&CK version / release | 14 / 14.1 |
| Source | `https://github.com/mitre-attack/attack-stix-data/tree/v14.1/enterprise-attack` |
| Source revision | `a877bf5144c5188b102eb035a8959ff68feddd7b` |
| Collection modified | `2023-11-14T14:00:00.188Z` |
| Inventory | 625 techniques: 201 base techniques and 424 sub-techniques |
| Tactics | 14, in the Enterprise ATT&CK matrix order |

MITRE's v14.1 `LICENSE.txt` grants the following license and requires the
copyright designation to be reproduced:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
> royalty-free license to use ATT&CK® for research, development, and commercial
> purposes. Any copy you make for such purposes is authorized provided that
> you reproduce MITRE's copyright designation and this license in any such
> copy.
>
> "© 2021 The MITRE Corporation. This work is reproduced and distributed with
> the permission of The MITRE Corporation."
>
> MITRE does not claim ATT&CK enumerates all possibilities for the types of
> actions and behaviors documented as part of its adversary model and framework
> of techniques. Using the information contained within ATT&CK to address or
> cover full categories of techniques will not guarantee full defensive
> coverage as there may be undisclosed techniques or variations on existing
> techniques not documented by ATT&CK.
>
> ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS
> IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS
> SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES,
> OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE
> INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES
> OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

Source: [upstream v14.1 license](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v14.1/LICENSE.txt).

### Updating the snapshot

Treat an ATT&CK refresh as a reviewed data change; do not make runtime network
access part of the service.

1. Select the intended ATT&CK release and obtain its Enterprise STIX collection
   from the matching `attack-stix-data` tag. Record the exact source commit and
   collection `modified` timestamp.
2. Regenerate the technique entries in the existing JSON shape from active
   `attack-pattern` objects and their MITRE external IDs, tactic phases,
   sub-technique flag, parent ID, and platforms. Keep only the Enterprise
   technique universe; do not carry deprecated/revoked patterns forward.
3. Update the version, release, source URL, revision, and collection timestamp
   fields in the snapshot. Update `ATTACK_VERSION`/`ATTACK_RELEASE`, the ordered
   tactic list in `backend/app/services/mitre_heatmap.py`, and the documented
   license notice when the release changes.
4. Verify unique technique IDs, valid parent references, tactic memberships,
   and expected base/sub-technique totals. Then run `python
   tools/validate_rules.py` and the focused MITRE tests from `backend/`.
   Review the resulting mapping and unknown-ID lists before merging.

The existing gap-register generator reads the same snapshot but is not an
ATT&CK snapshot importer. Snapshot refreshes therefore require an explicit
review of the generated JSON, source revision, and license notice.

## Rule categories and coverage semantics

The existing rule-state API's `source` field describes input/engine values such
as `log`, `process`, `fim`, and `correlation`; it is not the three source
categories used by this matrix. The matrix classifies rules as follows:

* **Sigma**: rules with Sigma metadata (including their original log, process,
  or FIM input source).
* **Correlation**: rules identified by the static or runtime correlation
  registries, including two legacy correlation rules whose input `source`
  remains `log`.
* **Threat intel**: the dedicated `threat-intel` rule. It currently makes no
  ATT&CK behavior claim and is listed as unmapped.

The current registry contains 587 Sigma rules, 32 correlation rules, and one
threat-intel rule, for 620 total loaded rules. The 620th entry is rule 9215,
“Heartbeat-gated telemetry silence (possible ETW/Sysmon blinding)”: the
converted heartbeat runtime is implemented in the correlation engine but was
missing from the heatmap's combined rule inventory. It is now normalized as a
correlation rule and mapped from its converted runtime ATT&CK metadata.
Per-source counts are emitted with `summary.total_rules`; the selected source
counts add up to that total. These are rule-source counts, not counts of
distinct techniques or proof of runtime activity.

* **Covered**: at least one enabled rule maps to the technique. For a parent
  technique, every sub-technique listed in the pinned snapshot must also have
  an enabled, unsuppressed mapped rule.
* **Partial**: mapped rules exist, but all are disabled, at least one mapped
  rule has an active scope-specific suppression, or the parent has an
  incomplete sub-technique mapping.
* **None**: no rule maps to the technique in the selected source filter.
* Parent entries roll up both rules mapped directly to the parent and rules
  mapped to its listed sub-techniques. The API separates `direct_rule_ids` and
  `rollup_rule_ids`; a rule is not silently assigned to an ATT&CK ID.
* Unknown technique IDs are returned under `unknown_mappings` and are never
  inserted into the pinned technique universe. The older evidence-coverage
  service remains separate; this matrix reads the raw pinned snapshot.
* Tuning is summarized without exposing allowlist values. Suppressions are
  counted by rule only; hostname and username scopes are not returned.
* `last_fired_at` and `hit_count` are `null`, with `activity_available: false`.
  The alert table has no rule-ID index, so these endpoints intentionally do not
  scan alerts or the large event table to calculate activity.

## API

All endpoints are analyst-authenticated using the application bearer-token
authorization. They are read-only and have no request body. `source` is a
repeatable query parameter; omit it to include all three categories.

### `GET /api/detection/mitre/matrix`

Query parameters:

* `source`: `sigma`, `correlation`, or `threat-intel`; repeat to combine.
* `environment`: `dev`, `test`, or `prod` (default `dev`).
* `include_subtechniques`: boolean (default `true`).

Returns snapshot metadata, selected filters, tactic-ordered technique entries,
summary counts, source-rule counts, unmapped rules, and unknown mappings.
Each technique includes its direct and parent-roll-up rule IDs, enabled,
disabled and suppressed-rule counts, platforms, and coverage state.

Example:

```text
GET http://localhost:8001/api/detection/mitre/matrix?source=sigma&source=correlation&environment=dev&include_subtechniques=true
Authorization: Bearer <analyst access token>
```

### `GET /api/detection/mitre/techniques/{technique_id}`

Accepts an ATT&CK ID in `T1234` or `T1234.001` form, plus the same filters as
the matrix endpoint. Returns the technique, direct/roll-up rule IDs, and
matched rule details including source, platform, enabled state, a
privacy-preserving tuning summary, and scoped suppression count.

Malformed IDs return `422`; syntactically valid IDs absent from the pinned
snapshot return `404`.

### `GET /api/detection/mitre/navigator`

Accepts the same filters and returns a Navigator layer using the repository's
existing Navigator `5.1.0` / layer `4.5` example shape. Scores are `100`
(covered), `50` (partial), and `0` (none). The `enabled` property indicates
whether any mapped rule is enabled. Technique comments include mapped,
enabled, disabled, and scope-suppressed rule IDs plus the selected source
filters.
Optional `state` (`all`, `covered`, `partial`, or `none`) and `q` (up to 200
characters) filters are applied to the export, including parent roll-ups just
like the matrix search. The description includes the source revision, unknown
IDs, unmapped rule IDs, attribution, and this document's update procedure.

The repository does not include an official Navigator schema validator. The
layer deliberately uses fields present in the existing example; manually
import a downloaded layer in the matching Navigator version before relying on
it in an operational workflow.

### Limits, caching, and errors

Matrix results are cached in-process for 15 seconds by analyst identity,
environment, source filter, and sub-technique setting. Configure the TTL with
`MITRE_COVERAGE_CACHE_TTL_SECONDS` (1–300 seconds); rule-state and suppression
writes invalidate the local cache. The cache keeps at most 64 entries. In a
multi-worker deployment each worker has its own cache.

The three endpoints share a per-process sliding-window limit of 120 requests
per minute per analyst and client address. This is not a distributed rate
limit; each worker enforces its own window.

The two small backing reads use a 10-second PostgreSQL statement timeout. A
statement cancellation is returned as HTTP 504 with
`{"error":{"code":"mitre_coverage_timeout","detail":"The MITRE coverage state query timed out."}}`.
No activity aggregate or event-table scan is performed.

## Frontend behavior

The `/mitre` page keeps source, environment, state, search, sub-technique, and
selected-technique drawer state in the URL. Cells open a detail drawer. CSV export
quotes values, neutralizes formula-like content, and includes selected-source
unmapped rules and unknown IDs when state/search filters allow. Navigator and
CSV exports use the same source, environment, state, search, and
sub-technique filters as the visible matrix.

Demo data is used only when the backend request fails transiently (network
failure, timeout, or 5xx) and demo fallback is enabled. Authentication and
not-found responses are not replaced with demo content. Demo matrix examples
are visibly labeled in the page and in downloaded CSV/Navigator filenames and
contents; they are not assertions about the deployment.

## Verification

From `backend/`:

```text
pytest -q tests/test_mitre_heatmap.py tests/test_mitre_coverage.py
python tools/validate_rules.py
```

From `frontend/`:

```text
node --test src/pages/mitreHeatmapHelpers.test.js
npm run build
```

For a disposable API check, create a separate SQLite database, start the API
with analyst authentication configured for that test environment, and request
the matrix, one technique detail, and a Navigator layer. Do not point the
check at the development database.
