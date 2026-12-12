# Collector verification record

Verification completed on 2026-12-08 on Windows 11 Pro for Workstations
(`10.0.26300`) using Fluent Bit 3.2.10. All Docker API and PostgreSQL tests
used disposable `uigaps-*` projects, fresh project volumes, and dummy
credentials. Synthetic collector fixtures lived under
`C:\Users\Bryan\AppData\Local\Temp\Matekk Collector Verify 20261208`; poison
record retests used a separate `Matekk Poison Record Verify 20261208` temp
directory. The Linux/Windows collector checks used `uigaps-linux-verify` and
`uigaps-windows-verify`; the later ingestion and Windows-profile retests used
`uigaps-verify`.

No main-project container was restarted. However, the first full backend-suite
command in the follow-up pass did not override `DATABASE_URL`; backend config
loaded the ignored `backend/.env`, which points to the main-project PostgreSQL.
`tests/conftest.py` ran `Base.metadata.create_all(bind=engine)` and
database-backed tests ran. The 9.6 GB database was therefore accessed and may
have been modified by that test run. I did not inspect or attempt to roll back
its contents. The suite was then rerun against a new temp SQLite database.
No main-project container, volume, or service was restarted or reconfigured.
No system-wide install, elevation, service creation, real event-log read, or
real-host-log collection was performed. The disposable `uigaps-verify`
project and its temp working directory were removed after testing.

## Linux profile: Part 3 accounting

| # | Check | Result | Evidence |
|---|---|---|---|
| 1 | Toggle an input | PASS | `PUT /api/collector/inputs/events.process/toggle` returned 200 and set `enabled=true`; the failed-config rollback restored the prior disabled state. |
| 2 | Add a valid input | PASS | `POST /api/collector/inputs` returned 200 for `uigaps.auditcheck`, a JSON tail input under `/collector/data`; its target file did not exist. |
| 3 | Reject invalid input and audit it | PASS | `POST /api/collector/inputs` with `/collector/data/../../etc/passwd` returned 422 `invalid_input`; `GET /api/audit?limit=100&action=collector_input` showed a failed `collector_input_added` entry. |
| 4 | Roll back an invalid managed config | PASS after fix | The old API accepted Fluent Bit's HTTP 200 response to invalid YAML and left the temp include malformed. The API now validates the managed YAML before reload. The updated live API returned 422 `collector_config_invalid`; the managed YAML and state SHA256 values exactly matched their saved pre-test values, and the audit recorded failure. The invalid file was not sent to Fluent Bit after the fix. |
| 5 | Successful reload and cooldown | PASS | `POST /api/collector/restart` returned 200 with `status=reloaded`; an immediate second request returned 429. |
| 6 | Concurrent restart guard | PASS | Two simultaneous requests to the disposable Linux API returned 200 and 409 `collector_restart_in_progress`. `python -m pytest tests\test_collector_management.py::test_restart_rejects_concurrent_requests -q` also passed. |
| 7 | Analyst denial vs. admin access | PASS in unit test; live role split NOT POSSIBLE | `python -m pytest tests\test_collector_management.py::test_collector_writes_require_admin_and_denial_is_audited -q` passed. The disposable API uses `DEMO_AUTH=true`; demo credentials resolve to the local demo user, for whom the demo-auth path bypasses the role distinction, so it cannot produce a genuine analyst-only live request. |
| 8 | Health panel source states | PASS, with an observed mismatch | `/api/collector/status` reported `collector.state=connected` and `agent.state=offline` while Fluent Bit metrics were reachable. The agent's last-seen time remained stale after synthetic ingestion; this is reported, not changed here. |
| 9 | Per-input counter reset | PASS | Before a valid reload, the synthetic input showed 1 record; after reload it showed 0 and `lastRecordTime` was cleared. The marker was still found in PostgreSQL search, so the counter reset did not lose that event. |
| 10 | Fluent Bit ingestion endpoint and agent identity | PASS | The sidecar posted the appended synthetic line to `/api/events/fluent-bit`; normalized search output contained `agent_id=uigaps-linux-synthetic`, `hostname=uigaps-linux-synthetic`, and `source_type=web_server`. Input/output counters reached 1/1 for the completed probe. |
| 11 | Search lookup | PASS | `POST /api/search` for `uigaps-linux-part3w-20261208T2300Z` returned `total=1`. |
| 12 | Entity timeline and host graphs | PASS | `GET /api/entities/host/uigaps-linux-synthetic/events?limit=50` returned 3 events; `/api/hosts/uigaps-linux-synthetic/graphs?range=24h` returned `hostKnown=true`, `hasTelemetry=true`, `totalEvents=3`. |
| 13 | Config, data, and log hygiene | PASS | Recent API/Fluent Bit logs and committed/temp Windows config/state files contained none of the disposable SIEM, PostgreSQL, or metrics credentials. The sidecar read only the synthetic temp data directory; repository `collector/data` and `collector/managed-linux` were not modified. |

### Linux commands and request shapes

The project was inspected with:

```powershell
docker compose --env-file "$temp\compose.env" -p uigaps-linux-verify `
  -f docker-compose.uigaps-collector.yml ps
```

The live API calls used `http://127.0.0.1:18080/api`:

```text
GET  /collector/status
GET  /collector/inputs
GET  /collector/metrics
PUT  /collector/inputs/events.process/toggle
     {"enabled":true}
POST /collector/inputs
     {"type":"tail","path":"/collector/data/uigaps-added-never-existing.jsonl",
      "parser":"json","source_type":"web_server","tag":"uigaps.auditcheck"}
POST /collector/inputs
     {"type":"tail","path":"/collector/data/../../etc/passwd",
      "parser":"json","tag":"uigaps.badpath"}
POST /collector/restart
     {}
GET  /audit?limit=100&action=collector_input
POST /search
     {"text":"uigaps-linux-part3w-20261208T2300Z","time_range":"1h","limit":20}
GET  /entities/host/uigaps-linux-synthetic/events?limit=50
GET  /hosts/uigaps-linux-synthetic/graphs?range=24h
```

The restart preflight regression is covered by
`python -m pytest tests\test_collector_management.py::test_restart_rejects_invalid_managed_yaml_and_restores_backup -q`.
The full focused module command was
`python -m pytest tests\test_collector_management.py -q` (44 passed, 2 warnings).

Fluent Bit 3.2.10 returned `HTTP 200 {"reload":"done","status":0}` for an
immediately submitted malformed include while also logging a YAML parse error.
Therefore an HTTP success alone does not prove that Fluent Bit accepted the
config. The API now validates the generated YAML/structure before requesting
reload and treats non-success reload response bodies as failures. Runtime
plugin-start failures that pass YAML/structural validation remain dependent on
Fluent Bit's own reload behavior and are not proven safe by this check.

## Windows profile: Part 3W accounting

| # | Check | Result | Evidence |
|---|---|---|---|
| 1 | Prerequisites | PASS | Windows 11 Pro for Workstations `10.0.26300`; PowerShell `5.1.26100.9818`; shell not elevated. Portable Fluent Bit 3.2.10 existed at `C:\Users\Bryan\AppData\Local\Matekk\fluent-bit-3.2.10\fluent-bit-3.2.10-win64`; SHA256 `325CB280891F0F8918D2C271BD5DC443F51F2313488B1449B608155336C7E326` (unsigned). Sysmon 15.22 exists at `C:\Windows\Sysmon64.exe`, signature valid; its service was already running. No download or install occurred. |
| 2 | Config validation and launcher paths | PASS | `fluent-bit.exe --dry-run -c <temp>\repo with spaces\collector\fluent-bit.yaml` printed `configuration test is successful` and exited 0. `Resolve-FluentBitConfigPath` and `Resolve-FluentBitPath` resolved paths containing spaces; a missing config produced a clear path-specific error. The launcher was inspected but not run. `-ExecutionPolicy Bypass` is only in its elevation branch; arguments are passed as an array and the script path is quoted. |
| 3 | Input inventory and Windows path rules | PASS | The managed include has 10 channel names across 8 Winlog/winevtlog inputs and 8 tail inputs (FIM, process, network inventory, Suricata, web, email, M365, firewall). The allowlist has 11 channels; `Microsoft-Windows-CodeIntegrity/Operational` is allowed but not configured. `collector-inputs-windows.json` has `inputs: null`, so the managed include is authoritative. The Windows path tests cover drive-case/mixed separators, UNC containment, traversal, ADS, device names, short names, extended paths, and trailing dots/spaces; the focused test module passed. |
| 4 | Synthetic Windows tail inputs | PASS for tested UTF-8 paths | FIM, process, web, email, M365, and firewall synthetic records reached the disposable API with their expected tags/source types and HTTP 200. Rename/recreate rotation and truncation were observed; CRLF was accepted. |
| 5 | Windows metrics and Docker reachability | PASS while Fluent Bit ran | Fluent Bit listened on `127.0.0.1:2020` and returned 200 locally. The disposable API reached it through `host.docker.internal`; `/api/collector/metrics` returned 200. After the foreground process was stopped, the API correctly reported the collector unreachable. Production topology must provide an explicit host/container route; the loopback bind was not changed. |
| 6 | Hot reload and invalid config | PASS for API preflight; native Fluent Bit reload remains unreliable | Fluent Bit 3.2.10 logged a YAML parse error while the prior pipeline continued, yet returned HTTP 200 for one invalid reload; later reload calls remained `{"reload":"in progress","status":-2}` / HTTP 400. The rebuilt Windows-profile API was retested against temp config/state copies: malformed YAML returned 422 `collector_config_invalid`, the prior managed YAML and state hashes were restored, and `collector_restarted` was audited as failed. The API validates before sending the invalid candidate; the rollback reload is attempted only after restoring the backup. Runtime/plugin failures after YAML validation remain unverified. |
| 7 | Managed-config writes, auth, audit, and file locks | PASS for exercised writes; live analyst denial NOT POSSIBLE with demo auth | Windows-profile API toggle, valid Add Input, path rejections (422), audit entries, valid reload, cooldown (429), and simultaneous 200/409 restart results were observed. Holding the managed YAML open with a read-only sharing lock made toggle return 503 with both YAML and state unchanged; after unlocking, toggle returned 200 and the `.bak` matched the pre-write YAML. Holding the state JSON open also returned 503; both files matched saved snapshots after release. In the later live role test, `DEMO_AUTH_ROLES=analyst` still received 200 for toggle, Add Input, and restart; the admin overlay also received 200 for all three. The demo `local-demo-user` bypass in `require_admin()` ignores the configured demo role, so this overlay cannot represent an analyst-only identity or prove a 403. The non-demo analyst-denial/audit unit test passes. Antivirus delay was not simulated. |
| 8 | Winlog/Sysmon channels | NOT POSSIBLE; real-channel test declined | No event channel was read, no event was written, and no Sysmon collection was enabled. Sysmon was only inventoried and the config dry-run was performed. The user declined the elevated `eventcreate`/Application-channel test; no `eventcreate` command was run. Keep the synthetic-only manual checklist below. |
| 9 | Encoding and normalized fields | PASS for safe rejection; UTF-16 collection unsupported | UTF-8 and CRLF worked. The original UTF-16LE-with-BOM repro caused a PostgreSQL `DataError` and HTTP 500. After the API fix, the same synthetic tail fixture produced HTTP 422 `all_records_rejected`; Fluent Bit logged that the 4xx chunk would not be retried. A synthetic Windows event now maps `Computer` to `hostname` only as fallback, `Provider` to `provider`, and `UserSid` to `user_sid`; original values remain in `raw_event`. The trusted API hostname header wins over record `hostname`, then `host`, then `Computer`. Entity timeline matching remains covered by the Computer-fallback regression test. |
| 10 | Synthetic end-to-end API/database/search/timeline/graphs | PASS with graph limitation | Synthetic tail events reached the disposable API/PostgreSQL and were found by search and the host entity timeline. The host graph returned the host as known with telemetry; records explicitly marked synthetic are excluded from its event totals. |
| 11 | Config hygiene, ACLs, and real-host references | PASS with ACL note | No dummy credentials appeared in recent API/Fluent Bit logs or in the scanned configs/state files. Literal IPs in the test configs were loopback `127.0.0.1`; no real host/IP was configured. Temp copies inherited `CodexSandboxUsers:(M)` plus SYSTEM/Administrators/Bryan full control. The committed `collector-inputs-windows.json` grants the sandbox identity read/execute and SYSTEM/Administrators/Bryan full control. A test-generated path `C:\Windows\System32\LogFiles\Firewall\uigaps-synthetic-firewall.log` was present in a stopped temp config; `Test-Path` confirmed that exact file did not exist. No Fluent Bit process remained. |
| 12 | Cleanup | PASS after follow-up retest | The original Linux/Windows verification projects were removed with their matching profiles. The later `uigaps-verify` project and its project-scoped resources were removed after the poison-record and role tests. Container/volume/network inventories and main-project container IDs/start times were compared before and after cleanup; no non-target resource changed. The copied Fluent Bit process was stopped by its verified PID, and only the exact disposable temp directory was removed. |

### Windows commands and test boundary

The copied Windows config was validated without starting collection:

```powershell
$temp = 'C:\Users\Bryan\AppData\Local\Temp\Matekk Collector Verify 20261208'
$repo = Join-Path $temp 'repo with spaces'
$exe = Join-Path $temp 'fluent-bit\bin\fluent-bit.exe'
$env:MATEKK_ROOT = $repo
$env:SIEM_HOST = '127.0.0.1'
$env:SIEM_PORT = '18082'
$env:SIEM_KEY = 'uGapsDummyKey'
$env:GELF_HOST = 'disabled.invalid'
$env:GELF_PORT = '12201'
& $exe --dry-run -c (Join-Path $repo 'collector\fluent-bit.yaml')
```

Windows API tests used `http://127.0.0.1:18082/api` and temporary copies of
`fluent-bit-managed-windows.yaml` and `collector-inputs-windows.json`. ACLs were
checked with `icacls`; process absence was checked with
`Get-CimInstance Win32_Process | Where-Object {$_.Name -like '*fluent-bit*'}`.
The portable executable was run only as a foreground process and stopped by
PID. No committed collector config/state file was edited.

The API's no-HTTP-reload fallback invokes `Restart-FluentBit.ps1`. The script
still requires Administrator and was not run. It now matches both the
configured executable path and managed config path, refuses unless exactly one
process matches, stops that PID only, and quotes the config argument when
starting the replacement. It contains no execution-policy bypass flag. Abrupt
termination can still lose in-flight buffers; validate the managed install
path and recovery behavior in an approved Windows maintenance test.

The disposable projects were removed with these project-scoped commands:

```powershell
docker compose --profile windows-verification --env-file "$temp\windows-compose.env" `
  -p uigaps-windows-verify -f docker-compose.uigaps-collector.yml `
  down --volumes --remove-orphans --timeout 15
docker compose --profile linux-verification --env-file "$temp\compose.env" `
  -p uigaps-linux-verify -f docker-compose.uigaps-collector.yml `
  down --volumes --remove-orphans --timeout 15
Get-CimInstance Win32_Process | Where-Object {$_.Name -match 'fluent-bit'}
docker ps -a
docker volume ls
docker network ls
```

## Local environment files and limitations

No pre-swap backup or checksum was captured for the Linux collector test, so
restoration to the original pre-swap content cannot be proven. The files found
were `.env`, `.env.keycloak`, `backend/.env`, and `collector/.env`; none was
edited in this verification segment. Their current SHA-256 values are:

| File | Current SHA-256 |
|---|---|
| `.env` | `39875237C12BC16D10F21E5567412BBBE265F20A742EBA5D1F827C1384DA81AE` |
| `.env.keycloak` | `7C1FFA57E9DBFD04999947342AC40F80E16AF5CEC03FBE0251441827271FA0E5` |
| `backend/.env` | `357FC29053D50570333E5494F048B4FAF479951585F1A2B8A97E115C72930E1C` |
| `collector/.env` | `833935DB9D3AC4C39862702620E2045A767451435D587D2E5116E16F792C7A99` |

The current root `.env` has `API_BIND_ADDRESS=0.0.0.0`. Its other setting names
include API, metrics, Grafana, Vite, and Keycloak configuration; `.env.keycloak`
contains bootstrap-admin settings; `backend/.env` contains database,
authentication, integration, detection, evidence, and telemetry settings; and
`collector/.env` contains SIEM, host, and GELF settings. Secret values are not
reprinted here. Since there is no pre-swap baseline, unchanged contents cannot
be confirmed. The saved Docker inventory before and after the disposable
`uigaps-verify` teardown matched for main container IDs/status/start times/
restart counts and for non-`uigaps` volume/network names. No main container was
restarted or reconfigured, and no main volume was directly mounted by the
verification projects. The first backend test run did, however, connect to the
main PostgreSQL service through the `DATABASE_URL` in `backend/.env`; its data
may have been modified by the test setup and database-backed tests.

Manual follow-up checklist:

- The user declined the real Application-channel test. Do not run `eventcreate`
  unless the user separately changes that decision and approves the exact
  elevated command.
- Do not enable Security, Sysmon, or other real channels until an approved
  maintenance test plan exists. Sysmon service installation/configuration was
  not part of this test.
- Validate Windows service installation/startup only in an approved disposable
  Windows environment.
- Exercise rotation under sustained load and with the production antivirus
  policy; neither load nor antivirus delays were simulated.
- Convert UTF-16 inputs to UTF-8 upstream before Fluent Bit JSON parsing.
- Real Windows service installation/startup, Application/Sysmon event channels,
  antivirus delays, and rotation under sustained load remain unverified.

## Follow-up hardening: poison records and Windows field mapping

The original UTF-16LE-with-BOM tail repro contained NUL characters after UTF-8
decoding. PostgreSQL rejected the normalized JSON value with
`psycopg.errors.UntranslatableCharacter: unsupported Unicode escape sequence;
\u0000 cannot be converted to text`; the route returned HTTP 500 and Fluent
Bit retried the batch. The API now validates each record before normalization
or persistence, rejecting NUL, disallowed control characters, invalid
surrogates, non-finite numbers, and invalid record shapes. It keeps valid
records in a mixed batch, returns `accepted` and `rejected` counts, and returns
422 only when no record can be accepted. A database `DataError` fallback uses
per-record savepoints as a final isolation layer. Rejection totals increment
`matekk_fluent_bit_rejected_events_total`; warning logs are limited to one per
minute and never include raw record contents.

Live checks against the rebuilt API in the disposable Windows-profile project
`uigaps-verify`:

```powershell
# POST /api/events/fluent-bit with one valid synthetic record and one NUL record
# returned HTTP 200: accepted=1, rejected=1. A PostgreSQL query found the valid
# marker once. The rejected-record metric increased, and API logs contained
# the fixed rejection warning but not either record's marker.
# A one-record NUL-only request returned HTTP 422.

# Fluent Bit v3.2.10, foreground, with a fresh temp tail-state database:
& "$temp\fluent-bit\bin\fluent-bit.exe" -c "$temp\fluent-bit-poison.yaml"
# Output: HTTP status=422; {"code":"all_records_rejected","accepted":0,"rejected":1}
# Fluent Bit reported "chunk will not be retried"; no HTTP 500 or DB DataError.
```

The committed `collector/fluent-bit-delivery.yaml` configures the HTTP output
with `retry_limit: false` (unlimited retries for retryable failures); the GELF
output uses `retry_limit: 1`. Fluent Bit 3.2.10 did not retry this HTTP 422
response. Production retry settings were not changed.

The Tail plugin in pinned Fluent Bit 3.2.10 has no supported `Encoding` option
for converting UTF-16 input. PowerShell 5.1 redirection (`>`) and `Out-File`
write UTF-16LE by default. Log writers must emit UTF-8 (preferably BOM-free),
or the collector version/configuration must be changed only after separately
validating supported encoding behavior. No production config was changed.

Normalization now maps `Computer` to `hostname` only when the trusted HTTP
header and event `hostname`/`host` are absent; `Provider` becomes `provider`
and `UserSid` becomes `user_sid`. Original values remain in `raw_event`.
Windows/Sysmon fields without dedicated normalized columns—including
`EventRecordID`, `Level`, `Keywords`, `Task`, `Opcode`, `ProcessGuid`,
`ParentProcessGuid`, `Hashes`, `Signed`, `Signature`, and
`IntegrityLevel`—remain in the structured `fields` and `raw_event` payloads.
Event timeline matching by the Computer fallback is covered by
`backend/tests/test_entity_timeline.py`.

The Collector page now labels Fluent Bit metrics reachability as
“Collector (Fluent Bit)” and agent inventory freshness as “Agent last seen”;
tooltips explicitly distinguish these signals. A successful metrics request
does not imply an endpoint-agent heartbeat or fresh last-seen timestamp.

Focused regression tests cover mixed valid/invalid batches, NUL/control/
surrogate rejection, rate-limited log content, unparseable JSON 4xx responses,
Windows field mapping, and timeline matching. The full backend suite passed
with `DATABASE_URL` explicitly set to a fresh temp SQLite file:
`1255 passed, 2 skipped, 50 warnings`. All 76 frontend Node tests passed using
`node --test` over the 21 `*.test.js` files. `npm run build` passed with the
existing large-chunk warning. The frontend package has no `test` script, so
`npm test` is not a valid runner here.

The initial backend command without the explicit SQLite override reported
`1254 passed, 1 failed, 2 skipped`; the unrelated failure was
`test_key_frontend_read_shapes_with_analyst_and_admin`, whose `/api/hosts`
request timed out with HTTP 504 against the main database. No database
inspection or cleanup was attempted after identifying the incorrect target.

## Follow-up: authorized main event reset and host-list timeout

On 2026-12-09, after explicit authorization to clear event and derived
detection data without a backup, I inspected only database identity, table
metadata, foreign-key dependencies, and planner estimates. The confirmed target
was `cybercore` in `matekk-cybercore-react-postgres-1`, initially about 9.7 GB.
Before reset, planner estimates were approximately 3,401,679 ingested events,
59,815 alerts, 120 incidents, and 70 entity-risk rows. The event table occupied
about 9.6 GB. These were estimates, not exact pre-reset row counts.

The bounded transaction truncated only `detection_feedback`,
`detection_incidents`, `entity_risk_states`, `alerts`, and `ingested_events`,
with identity sequences restarted. Agents, cases, audit history, rules,
evaluation history, and other application data were not included. No backup
was made, as requested. After reset, exact counts for all five cleared tables
were zero and the database size was about 27 MB.

The historical `/api/hosts` 504 was a statement-timeout path in the host-list
aggregates. The pre-fix PostgreSQL plan scanned `alerts` sequentially and used
only the event-time index while filtering event host and synthetic status. I
added partial host-stat indexes for both queries in migration
`8d4e2a6f1c90`; the post-migration plans use index-only scans for both. The
migration ran successfully against the main DB, whose head is now
`8d4e2a6f1c90`. A read-only TestClient request to `/api/hosts?limit=10`
returned 200 in 0.765 seconds after the reset, with six retained agents.
`/api/ready` also returned 200. This verifies recovery after the reset and
index deployment; it is not a benchmark with the former 3.4-million-row data.

The test bootstrap now assigns a temporary SQLite database when no
`DATABASE_URL` is provided and rejects non-SQLite URLs unless the explicit
`CYBERCORE_ALLOW_NON_SQLITE_TEST_DATABASE=1` opt-in is set. The guard was
verified to reject a PostgreSQL URL before test collection; the full backend
suite passed against the isolated default. No claim is made that the earlier
unisolated test run caused the entire 9.6 GB table; it did access the main
database, and its exact writes cannot be determined from the available
pre-run evidence.
