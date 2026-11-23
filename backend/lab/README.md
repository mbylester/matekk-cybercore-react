# Isolated detection validation lab

This lab is for authorized, isolated validation only. It is not connected to
production, external SOAR providers, threat-intelligence feeds, or any
non-loopback replay endpoint. Do not attach a bridged/NAT adapter or mount
production credentials, host filesystems, the Docker socket, or production
volumes into a test VM/container.

## What is and is not included

- `docker-compose.yml` runs a disposable CyberCore API and PostgreSQL on an
  internal Docker network, with no published ports or external network route.
  Use `docker compose exec` to interact with the lab API.
- `fixtures/replay_examples.jsonl` demonstrates one synthetic positive and one
  benign look-alike. It validates software behavior only.
- `fixtures/ssh_bruteforce_synthetic.jsonl` replays five synthetic Linux auth
  failures to check the SSH correlation threshold; it does not run SSH or guess
  passwords.
- `test_case_catalog.json` maps selected ATT&CK techniques to expected sources,
  event IDs, rule IDs, and required fields. All cases remain planned or
  fixture-only; none is marked attack-validated.
- `tools/replay_jsonl.py` submits normalized, labeled events through the
  standard `/api/events` ingestion endpoint, forces `synthetic=true`, and
  refuses non-loopback URLs. It contains no attack commands and does not run
  Atomic Red Team.
- `tools/detection_metrics.py` evaluates exported alert data against labeled
  events. Synthetic rows are excluded unless the operator explicitly opts in.

This repository does not include Windows or Linux VM images, an EVTX parser,
or a converter for third-party dataset formats. Run approved test cases only
after reviewing the exact test definition from the upstream test framework.
Convert/replay their collected telemetry as normalized JSONL; keep source
licenses and dataset attribution with the downloaded dataset. The utility does
not download datasets or execute tests.

Potential public replay sources include EVTX-ATTACK-SAMPLES,
OTRF Security-Datasets (Mordor), and Splunk Attack Data for host telemetry.
CICIDS and UNSW-NB15 are network datasets and are not directly representative
of the host-event rules in this repository; they require a separate documented
network-event adapter and matching network detections before contributing to
these rule metrics. Verify each dataset's current terms and preserve
provenance/labels. No data from these sources is bundled here.

## Isolated VM layout

Use disposable Windows and Linux VMs on a host-only network with no route to
production or the public internet. Take snapshots before every run. Do not
bridge these VMs to an enterprise network. Configure the Windows VM with the
approved Sysmon policy and Windows lab collector profile; configure the Linux
VM with auditd and the Linux auth/syslog collector profile. Confirm the
expected channels and fields are actually emitted before running a case.

Export only the selected, labeled events from the VM into a lab-local JSONL
file. Replay through the lab API from inside its container; do not configure a
test VM to send directly to production or to a routable ingestion service.
Never use a production API key in the lab.

## Start the Docker lab

Use a separate Compose project on the internal lab network. The following
creates two independent lab-only secrets in the Git-ignored
`backend/lab/.env`; do not reuse production credentials:

```powershell
if (-not (Test-Path "backend\lab\.env")) {
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $postgresPassword = ([BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    $rng.GetBytes($bytes)
    $siemKey = ([BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    $rng.Dispose()
    Set-Content -Path "backend\lab\.env" -Value @(
        "LAB_POSTGRES_PASSWORD=$postgresPassword"
        "LAB_SIEM_KEY=$siemKey"
    ) -Encoding ascii
}
docker compose --project-name cybercore-detection-lab `
  --env-file backend/lab/.env `
  -f backend/lab/docker-compose.yml up --build -d
```

The password is interpolated into the PostgreSQL URL, so keep it alphanumeric.
The first build may need approved package/image access; after images and Python
dependencies are available, runtime containers have no external network route.
The service network is marked `internal`, PostgreSQL has no published port,
and the API has no published port. Feed URLs and provider credentials are
disabled.

Check readiness from inside the API container:

```powershell
docker compose --project-name cybercore-detection-lab `
  --env-file backend/lab/.env `
  -f backend/lab/docker-compose.yml exec -T api `
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').read().decode())"
```

The test database uses a named Docker volume. Preserve results before cleanup.
To discard the lab database, review the selected Compose project and then run
`docker compose --project-name cybercore-detection-lab --env-file backend/lab/.env -f backend/lab/docker-compose.yml down -v`;
this deletes that project's lab database volume.

## Replay labeled events

Each line has metadata separate from the normalized event. `label` is
`attack` or `benign`; `expected_rule_ids` and `technique_ids` describe the
ground truth. The label is not sent as an event field. The tool writes a
manifest suitable for metrics and forces the submitted event's synthetic flag
to true regardless of the input. Copy the fixture into the API container, then
run the replayer against the API's loopback interface:

```powershell
docker cp backend/lab/fixtures/replay_examples.jsonl `
  cybercore-detection-lab-api-1:/tmp/replay_examples.jsonl
docker compose --project-name cybercore-detection-lab `
  --env-file backend/lab/.env `
  -f backend/lab/docker-compose.yml exec -T api sh -c `
  'CYBERCORE_REPLAY_API_KEY="$SIEM_KEY" python tools/replay_jsonl.py --events /tmp/replay_examples.jsonl --url http://127.0.0.1:8000/api/events --manifest-output /tmp/lab-events.jsonl'
New-Item -ItemType Directory -Force backend\lab\results | Out-Null
docker cp cybercore-detection-lab-api-1:/tmp/lab-events.jsonl `
  backend/lab/results/events.jsonl
```

The API persists test alerts as synthetic. Synthetic SOAR executions remain
dry-run and cannot authorize destructive actions. Keep the synthetic flag on
every export and do not merge these events into production dashboards or
production metrics.

### SSH brute-force correlation

The lab has no SSH daemon and does not send password guesses. This fixture
replays synthetic Linux `linux-auth` records from the documentation-only IP
`192.0.2.20`: the first four should not trigger correlation rule 1100, though
each may trigger the single-event rule 1001. The fifth within 60 seconds should
produce rule 1100 (T1110.001). Start the isolated Docker lab first, then run
these commands from the repository root:

```powershell
docker cp backend/lab/fixtures/ssh_bruteforce_synthetic.jsonl `
  cybercore-detection-lab-api-1:/tmp/ssh_bruteforce_synthetic.jsonl
docker compose --project-name cybercore-detection-lab `
  --env-file backend/lab/.env `
  -f backend/lab/docker-compose.yml exec -T api sh -c `
  'CYBERCORE_REPLAY_API_KEY="$SIEM_KEY" python tools/replay_jsonl.py --events /tmp/ssh_bruteforce_synthetic.jsonl --url http://127.0.0.1:8000/api/events --manifest-output /tmp/ssh-bruteforce-events.jsonl'
New-Item -ItemType Directory -Force backend\lab\results | Out-Null
docker cp cybercore-detection-lab-api-1:/tmp/ssh-bruteforce-events.jsonl `
  backend/lab/results/ssh-bruteforce-events.jsonl
```

The response should report six alerts: five individual rule 1001 events and
one rule 1100 correlation alert for T1110.001. The replay utility marks all
submitted events synthetic; this validates correlation logic, not SSH service
behavior or real-world brute-force efficacy.

## Evaluate a replay

Export only the lab agent's synthetic alerts from the disposable lab container.
The exporter refuses to run unless the container has the explicit lab-mode
setting, and the repository API itself is not given a new unauthenticated
export endpoint:

```powershell
New-Item -ItemType Directory -Force backend\lab\results | Out-Null
docker compose --project-name cybercore-detection-lab `
  --env-file backend/lab/.env `
  -f backend/lab/docker-compose.yml exec -T api `
  python tools/export_synthetic_alerts.py --agent-id lab-replay-agent |
  Set-Content -Encoding utf8 backend\lab\results\alerts.json

Set-Location backend
.\.venv\Scripts\python.exe tools\detection_metrics.py `
  --events lab\results\events.jsonl `
  --alerts lab\results\alerts.json `
  --rule-map phase1_coverage_baseline.json `
  --include-synthetic `
  --minimum-attack-events 1 `
  --minimum-benign-events 1
```

The low minimums above are appropriate only for the tiny fixture demonstration;
they are not a quality threshold. Defaults require 10 labeled attacks and 10
benign examples overall; per-rule/per-technique precision and recall are also
withheld until that rule or technique has the configured minimum number of
attempted positives (10 by default). For a curated labeled dataset, save the
report as a baseline and configure CI gates, for example:

```powershell
.\.venv\Scripts\python.exe tools\detection_metrics.py `
  --events lab\results\events.jsonl `
  --alerts lab\results\alerts.json `
  --rule-map phase1_coverage_baseline.json `
  --include-synthetic `
  --baseline lab\results\previous-report.json `
  --min-precision 0.90 `
  --min-recall 0.80
```

The command fails if the sample minimums are unmet or any measurable
per-rule/per-technique precision or recall is below its configured threshold.
Regression deltas are descriptive; a CI threshold is the explicit pass/fail
gate. The report includes TP/FP/FN, precision/recall, attempted versus
detected techniques, mean time to detect, alerts per host-day, and synthetic
inclusion status. Techniques with no labeled attempts are absent, not
implicitly passed.

## Phase 7 operations and review controls

Apply the database migration before enabling these endpoints:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m alembic upgrade head
```

The analyst-authenticated `GET /api/detection/operations` endpoint backs the
dashboard with production-only alert counts, enabled rules with zero alerts in
the selected period, analyst false-positive feedback, source health, claimed
versus reviewed ATT&CK validation, latest evaluation MTTD, and runtime metrics.
Synthetic alerts and events are excluded from these operational calculations.
`GET /api/detection/coverage` also exposes reviewed evaluation evidence while
keeping fixture tests separate from attack validation.

Configure `DETECTION_EXPECTED_SOURCES` to the sources actually deployed (the
`.env.example` value is only a starting point). Supported source IDs are
`windows-events`, `windows-security`, `windows-sysmon`, `windows-powershell`,
`windows-system`, `linux-auth`, and `linux-auditd`.
`DETECTION_SOURCE_STALE_MINUTES` defaults to 15 and accepts 1–1440. Health counts and field completeness use at most the
most recent 10,000 non-synthetic events from 24 hours; when truncated, a source
missing from the sample is reported as unverified, not silent. Windows records
require host, event time, event ID, and channel; Linux records require host,
event time, and log. Field completeness is a sampled health signal, not proof
that a source emits every field needed by every rule.
The default source set also includes `windows-events` for Setup, the legacy
Windows PowerShell channel, and Application events; optional FIM/process JSONL
inputs are not included unless separately configured.
The scheduled source-health monitor defaults to a 60-second interval and raises
persisted Operations-page alerts for stale/silent sources or required-field
completeness below 95% after at least 10 sampled events. Configure
`DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS`,
`DETECTION_SOURCE_MIN_FIELD_COMPLETENESS`, and
`DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT` to tune these thresholds. Unknown
sources in a truncated sample do not open or resolve alerts; transition history
is retained for 90 days.

Runtime evaluation latency and throughput are bounded, process-local rolling
metrics and do not aggregate across API workers. Correlation-state memory is a
shallow Python-object estimate, not process RSS. Use an external metrics system
for fleet-wide performance and capacity decisions.

Analysts can submit true/false-positive feedback with a reason from an alert's
detail view. Synthetic alerts are rejected. False positives enter a review
queue; feedback never disables or tunes a rule automatically. Feedback reviews
and evaluation verification retain the authenticated actor and reason in the
audit log. Rule-state changes now require an OIDC admin identity rather than
an API key so the audit trail identifies the person making each change.

To submit an evaluation report, POST the output of `detection_metrics.py` and
its dataset kind/name plus positive and negative test identifiers to
`/api/detection/evaluations`. Only `atomic_lab`, `public_labeled`, or
`mixed_labeled` runs can be verified; synthetic fixture and benign-only runs
cannot establish attack validation. An OIDC admin must review the source
dataset, labels, positive/negative case provenance, and report before calling
`POST /api/detection/evaluations/{run_id}/verify` with explicit precision,
recall, and sample thresholds (minimum 10; precision and recall floors are
0.80, defaulting to 0.90 and 0.80). The report and provenance identifiers are
available from `GET /api/detection/evaluations/{run_id}`. Verification requires each named
technique to meet those thresholds and records the reviewer and reason. The
API does not authenticate external dataset provenance; reviewer verification
is a deliberate human control, not automatic proof of dataset integrity.

## Validation protocol and limits

Before any real test-framework run:

1. Select the corresponding case in `test_case_catalog.json`; review and pin
   the exact upstream test identifier and test definition locally.
2. Verify the VM is on the isolated host-only network, snapshot it, and confirm
   source logging and required fields.
3. Use only tests approved for that disposable lab. Do not execute a test that
   changes or deletes valuable data, contacts an external system, or could
   affect another host.
4. Record the test identifier, exact event capture, expected rule IDs,
   timestamps, environment, and negative controls. Label the data and replay
   only via the loopback tool.
5. Mark a technique attack-validated only after the positive case fires the
   expected rule and the benign control stays quiet, with sufficient repeated
   labeled data for the stated metric threshold.

As delivered, the repository contains no real Atomic Red Team runs or public
dataset replay. Therefore the number of attack-validated techniques remains
**zero** until a qualifying evaluation is reviewed and verified. Synthetic
fixture results demonstrate only that the local ingestion, rule, labeling,
and evaluation path works.
