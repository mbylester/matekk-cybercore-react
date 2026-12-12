# Phase 6 — Benign simulation and evaluation

## Safety and lab boundaries

`docker-compose.phase6.yml` starts only the detection API and a dedicated
PostgreSQL database on an isolated Docker network. No ports are published and
the container network has no external route. Replay runs inside the API
container against its own `127.0.0.1` listener; the replay tool rejects
non-loopback API URLs and forces every submitted event to `synthetic=true`.

Use disposable credentials and data. In PowerShell, set local-only values and
start the stack:

```powershell
$env:PHASE6_DB_PASSWORD = "disposable_alphanumeric_value"
$env:CYBERCORE_REPLAY_API_KEY = "disposable_replay_key"
docker compose -p uigaps-phase6 -f docker-compose.phase6.yml up --build -d
```

Demo authentication is disabled unless `DEMO_AUTH=true` is explicitly set.
For local read-only UI/API checks, opt in only on this disposable stack by
setting the flag and including the separate override file:

```powershell
$env:DEMO_AUTH = "true"
$env:DEMO_AUTH_ROLES = "analyst,admin"
docker compose -p uigaps-phase6 `
  -f docker-compose.phase6.yml `
  -f docker-compose.phase6.demo-auth.yml up --build -d
```

Do not set demo authentication in production; the API refuses to start when
`DEMO_AUTH=true` and `DETECTION_ENVIRONMENT=prod`. The override is not included
by the base command and contains no credentials, token, or key.

The Compose stack is an ingestion/evaluation lab, not a Windows or Linux
endpoint VM. For host telemetry, collect benign events from separately
isolated Windows/Sysmon and Linux/auditd VMs, normalize them offline to the
event schema, and replay only the resulting JSONL to the loopback API. Do not
run unreviewed Atomic Red Team/Caldera tests or execute malware/exploit
payloads. Public dataset use must record its dataset name, version, provenance,
and transformation; no third-party dataset is bundled or claimed as replayed.

Stop and remove only the named lab project and its volume after preserving any
reports you need:

```powershell
docker compose -p uigaps-phase6 -f docker-compose.phase6.yml down -v
```

## Replay format

`backend/tools/replay_jsonl.py` accepts one JSON object per line:

```json
{
  "agent_id": "lab-agent",
  "hostname": "lab-host",
  "label": "attack",
  "test_case_id": "T1059.001-benign-fixture",
  "expected_rule_ids": [4301],
  "technique_ids": ["T1059.001"],
  "expected_fields": ["EventID", "Image", "CommandLine", "User"],
  "event": {
    "source": "process",
    "source_type": "process",
    "platform": "windows",
    "channel": "Security",
    "event_id": "4688",
    "event_time": 1800000000,
    "user": "LAB\\test-user",
    "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell.exe -EncodedCommand VABFAFMAVA=="
  }
}
```

Allowed labels are `attack` and `benign`; they describe the expected analytic
outcome, not a real attack. Every event is marked synthetic during replay even
if the input says otherwise. Inputs are bounded to 50 MiB, 100,000 records,
256 KiB per record, and 500 events per request. Redirects and hostnames are
rejected for the ingestion URL.

Run the normal ingestion path against the bundled benign telemetry fixture:

```powershell
docker compose -p cybercore-phase6 -f docker-compose.phase6.yml exec -T phase6-api `
  python tools/replay_jsonl.py `
  --events /lab/phase6_replay_samples.jsonl `
  --url http://127.0.0.1:8000/api/events `
  --manifest-output /tmp/phase6-manifest.jsonl
```

For a custom normalized dataset, copy it into the running container first:

```powershell
docker compose -p cybercore-phase6 -f docker-compose.phase6.yml cp `
  .\validation-events.jsonl phase6-api:/lab/validation-events.jsonl
docker compose -p cybercore-phase6 -f docker-compose.phase6.yml exec -T phase6-api `
  python tools/replay_jsonl.py `
  --events /lab/validation-events.jsonl `
  --url http://127.0.0.1:8000/api/events
```

The existing positive/negative rule catalog is
`backend/tests/rule_fixture_manifest.yml` plus
`backend/tests/fixtures/phase3_events.yml`. Those unit fixtures verify
predicate behavior; they are not independent ATT&CK emulation evidence.

## Evaluation and regression gate

`backend/tools/detection_metrics.py` compares labeled events with exported
alerts using one-to-one host + event-ID matching within a configurable
timestamp tolerance (default 300 seconds). It reports global TP/FP/FN,
per-rule and per-technique precision/recall, false-positive rate,
mean time-to-detect, early alerts, alerts per host/day, and false positives
per host/day.

Synthetic records are excluded by default. `--include-synthetic` is required
for an explicitly synthetic lab run. Rates are withheld unless the configured
attack and benign sample minimums are met; per-rule/per-technique rates also
require that item to meet its own sample threshold. These counts do not make a
synthetic fixture representative production data.

An evaluation run with a prior report can fail on absolute floors and
regressions:

```powershell
python tools/detection_metrics.py `
  --events .\labeled-events.jsonl `
  --alerts .\alerts.jsonl `
  --rule-map .\attack_coverage.json `
  --baseline .\baseline-report.json `
  --max-regression 0.05 `
  --min-precision 0.80 `
  --min-recall 0.70
```

`--max-regression` compares measured per-rule/per-technique precision, recall,
and detection rate with the baseline; missing previously measured rates fail
the gate. The backend CI suite runs the replay/evaluator tests and all
positive/negative rule fixtures. No representative non-synthetic baseline is
checked in, so no production efficacy regression or precision/recall claim is
made until a reviewed dataset is supplied.

## Current validation status

The harness and safety boundaries are unit-tested. Provider datasets, VM
telemetry, independent attack emulation, and production benign baselines have
not been run in this workspace. The current scope establishes reproducible
ingestion and metric/reporting tools, not attack-validated coverage.

## Review evaluations in the SOC console

Analysts can open **Detection Validation** in the console to review recorded
runs, their dataset provenance, labeled sample counts, global metrics, and
per-rule/per-technique results. To add a run, generate a JSON report with
`detection_metrics.py` and record it with the dataset name and positive/benign
test IDs. Reports are submitted evidence; the console does not generate or
independently attest to their contents.

An administrator can record technique verification only after reviewing the
dataset, report, and test evidence. The API enforces the report sample minimums,
per-technique thresholds, and supported dataset kinds. Synthetic fixture runs
and reports that include synthetic records cannot verify techniques. A
successful review is an auditable reviewer attestation scoped to the submitted
evidence; it is not proof of production efficacy or representative performance.
