# Atomic and detection test run

**Date:** 2026-11-27  
**Environment:** local workstation declared by the operator to be an authorized,
isolated lab. No production credentials, external SOAR providers, or
non-loopback replay endpoints were used.

This record covers three activities:

1. Python detection/API route tests executed in batches of 10.
2. A broader Python detection-focused suite executed in batches of 10.
3. Atomic Red Team tests executed in batches 01–09 (1 + 8 × 10 tests), using
   33 pinned local YAML definitions.

These are regression checks. They do **not** establish attack-validated
coverage. See [the isolated detection validation lab](../backend/lab/README.md)
for the evidence required before a technique may be marked attack-validated.

| Activity | Batches | Tests | Result |
|---|---:|---:|---|
| Detection/API route tests | 8 | 71 | 71 passed |
| Broader detection suite | 76 | 757 | 756 passed, 1 stale-artifact failure |
| Atomic Red Team | 11 | 97 | 70 exited 0; 27 nonzero (environment/utility issues) |

---

## 1. Detection route tests (batches of 10)

### Scope

The route set is the 71 collected API/route tests in these files:

- `backend/tests/test_api.py`
- `backend/tests/test_dashboard_api.py`
- `backend/tests/test_attacker_detection.py`
- `backend/tests/test_auth_rate_limit.py`

They exercise detection ingestion (`/api/events`, `/api/events/fluent-bit`),
detection reads (`/api/detection/alerts`, `/api/detection/agents`,
`/api/detection/coverage`, `/api/detection/operations`), rule state,
suppressions, feedback, evaluations, and the supporting analyst/dashboard
routes. The complete node-ID list is in
[`route-test-batches/test-ids.txt`](validation/route-test-batches/test-ids.txt).

### Command shape

From the repository root:

```powershell
$ids = Get-Content docs/validation/route-test-batches/test-ids.txt
& .\.venv\Scripts\python.exe -m pytest -q $ids[0..9]
```

The same command was repeated with each successive 10-test slice; the final
batch contained the remaining single test.

### Results

| Batch | Tests | Result | Log |
|---:|---:|---|---|
| 01 | 10 | 10 passed | [batch-01.txt](validation/route-test-batches/batch-01.txt) |
| 02 | 10 | 10 passed | [batch-02.txt](validation/route-test-batches/batch-02.txt) |
| 03 | 10 | 10 passed | [batch-03.txt](validation/route-test-batches/batch-03.txt) |
| 04 | 10 | 10 passed | [batch-04.txt](validation/route-test-batches/batch-04.txt) |
| 05 | 10 | 10 passed | [batch-05.txt](validation/route-test-batches/batch-05.txt) |
| 06 | 10 | 10 passed | [batch-06.txt](validation/route-test-batches/batch-06.txt) |
| 07 | 10 | 10 passed | [batch-07.txt](validation/route-test-batches/batch-07.txt) |
| 08 | 1 | 1 passed | [batch-08.txt](validation/route-test-batches/batch-08.txt) |
| **Total** | **71** | **71 passed, 0 failed** | [summary.txt](validation/route-test-batches/summary.txt) |

All 71 route tests passed. Warnings are dependency deprecation notices from
`sigma`, `starlette`/`httpx`, and are unrelated to the test outcomes.

---

## 2. Broader detection suite (batches of 10)

To cover more than the route layer, the detection-focused unit suite was also
run in 10-test batches. Its 757 node IDs are in
[`detection-test-batches/test-ids.txt`](validation/detection-test-batches/test-ids.txt)
and cover detection matching, Sigma rules, correlation, telemetry profiles,
collection rules, phase-6 replay tooling, phase-7 operations, MITRE coverage,
and the route tests above.

| Metric | Value |
|---|---:|
| Batches | 76 (75 × 10 tests, final batch 7 tests) |
| Tests | 757 |
| Passed | 756 |
| Failed | 1 |
| Skipped | 0 |

The single failure is:

- `backend/tests/test_mitre_coverage.py::test_exported_attack_coverage_artifacts_match_live_coverage`
  ([batch-072.txt](validation/detection-test-batches/batch-072.txt)):
  the checked-in `generated_at` value is `2026-11-26`, while the generator
  produces `2026-11-27` on this date. This is a stale generated-artifact
  mismatch, not a detection-rule failure.

A summary of every batch is in
[`detection-test-batches/summary.txt`](validation/detection-test-batches/summary.txt).

> An earlier unbatched full-suite probe also surfaced three simulator tests
> failing with `sqlite3.OperationalError: unknown function: now()` on the local
> SQLite fallback. Those simulator tests are outside the collected detection
> suite above and are not included in the 757-test totals. They remain a
> pre-existing local-environment issue and were not changed during this run.

---

## 3. Atomic Red Team execution

### Definitions reviewed

Batch 01 used the definition already present in the repository. Across batches
02–04, 07–10, thirty-two additional upstream definitions were fetched and pinned
under `atomics/<TECHNIQUE-ID>/<TECHNIQUE-ID>.yaml` (33 local YAML files after
batch 10). Batch 07 reused three already-pinned definitions and added five more;
batch 08 reused six already-pinned definitions and added four more (`T1025`,
`T1083`, `T1552.002`, `T1555`); batch 09 reused nine already-pinned definitions
and added one (`T1680`). Batch 09 also refreshed the pinned `T1057` definition
from upstream after verifying that the batch 01 tasklist definition and command
were unchanged. Batch 10 reused ten already-pinned definitions and added none;
it refreshed `T1018`, `T1069.002`, and `T1087.002` from upstream after verifying
that every previously pinned GUID and command in those files was unchanged.
Batch 11 reused five already-pinned definitions and added one (`T1555.004`), for
34 local YAML files in total; it refreshed `T1087.002` and `T1555` from upstream
after the same verification. Each selected test was reviewed before execution
and limited to read-only
discovery/enumeration commands with:

- no dependencies, downloads, or external payloads;
- no file writes or registry changes;
- no elevation requirement, service changes, or host shutdown;
- no active network scan of other hosts.

### Batch 01 — existing local definition

| Field | Value |
|---|---|
| Definition | `atomics/T1057/T1057.yaml` |
| Technique | T1057 — Process Discovery |
| Test / GUID | Process Discovery - tasklist / `c5806a4f-62b8-4900-980b-c7ec004e9908` |
| Command | `tasklist` |
| Exit code | 0 |
| Output | 319 process rows |
| Evidence | [`T1057-tasklist.txt`](validation/atomic-red-team/T1057-tasklist.txt) |

This was a one-test batch because only one definition was local at the time.

### Batch 02 — 10 read-only discovery tests

- Manifest: [`batch-02-manifest.json`](validation/atomic-red-team/batch-02-manifest.json)
- Structured results: [`batch-02-results.json`](validation/atomic-red-team/batch-02-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1049 | System Network Connections Discovery / `0940a971-809a-48f1-9c4d-b1d785e96ee5` | 0 | 172 | 0.04s |
| 02 | T1082 | System Information Discovery / `66703791-c902-4560-8770-42b8a91f7667` | 0 | 77 | 2.81s |
| 03 | T1016 | System Network Configuration Discovery on Windows / `970ab6a1-0157-4f3f-9a73-ec4166754b23` | 0 | 107 | 0.04s |
| 04 | T1007 | Get-Service Execution / `51f17016-d8fa-4360-888a-df4bf92c4a04` | 0 | 304 | 0.37s |
| 05 | T1124 | System Time Discovery - PowerShell / `1d5711d6-655c-4a47-ae9c-6503c74fa877` | 0 | 4 | 0.23s |
| 06 | T1018 | Remote System Discovery - arp / `2d5a61f5-0447-4be4-944a-1f8530ed6574` | 0 | 50 | 0.05s |
| 07 | T1012 | Inspect SystemStartOptions Value in Registry / `96257079-cdc1-4aba-8705-3146e94b6dce` | 0 | 4 | 0.03s |
| 08 | T1033 | User Discovery - whoami / `aab580c7-cc30-4a7c-b5a9-46a29066b022` | 0 | 41 | 0.06s |
| 09 | T1087.001 | Enumerate all accounts on Windows (Local) / `80887bec-5a9b-4efc-a81d-f83eb2eb32ab` | 0 | 8 | 0.05s |
| 10 | T1069.001 | Basic Permission Groups Discovery Windows (Local) / `1f454dd6-e134-44df-bebb-67de70fb6cd8` | 0 | 30 | 0.04s |

All 10 tests exited 0, produced no stderr, and completed within the 120-second
per-test timeout. Per-test output files are:
[01 T1049](validation/atomic-red-team/batch-02-01-T1049.txt),
[02 T1082](validation/atomic-red-team/batch-02-02-T1082.txt),
[03 T1016](validation/atomic-red-team/batch-02-03-T1016.txt),
[04 T1007](validation/atomic-red-team/batch-02-04-T1007.txt),
[05 T1124](validation/atomic-red-team/batch-02-05-T1124.txt),
[06 T1018](validation/atomic-red-team/batch-02-06-T1018.txt),
[07 T1012](validation/atomic-red-team/batch-02-07-T1012.txt),
[08 T1033](validation/atomic-red-team/batch-02-08-T1033.txt),
[09 T1087.001](validation/atomic-red-team/batch-02-09-T1087_001.txt), and
[10 T1069.001](validation/atomic-red-team/batch-02-10-T1069_001.txt).

The runner verified each manifest GUID and command against its pinned YAML
definition before execution, resolved input-argument defaults, and rejected any
command containing downloads, file writes, destructive verbs, or unresolved
placeholders.

### Batch 03 — 10 more read-only discovery tests

- Manifest: [`batch-03-manifest.json`](validation/atomic-red-team/batch-03-manifest.json)
- Structured results: [`batch-03-results.json`](validation/atomic-red-team/batch-03-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1047 | WMI Reconnaissance List Remote Services / `0fd48ef7-d890-4e93-a533-f7dedd5191d3` | 1 | 0 | 0.02s |
| 02 | T1217 | List Internet Explorer Bookmarks using the command prompt / `727dbcdb-e495-4ab1-a6c4-80c7f77aef85` | 0 | 2 | 0.02s |
| 03 | T1482 | Windows - Discover domain trusts with dsquery / `4700a710-c821-4e17-a3ec-9e4c81d6845f` | 1 | 0 | 0.02s |
| 04 | T1615 | Display group policy information via gpresult / `0976990f-53b1-4d3f-a185-6df5be429d3b` | 0 | 105 | 0.62s |
| 05 | T1497.001 | Detect Virtualization Environment via WMI Manufacturer/Model Listing / `4a41089a-48e0-47aa-82cb-5b81a463bc78` | 0 | 1 | 0.30s |
| 06 | T1087.002 | Enumerate logged on users via CMD (Domain) / `161dcd85-d014-4f5e-900c-d3eaae82a0f7` | 1 | 2 | 0.06s |
| 07 | T1518 | Applications Installed / `c49978f6-bd6e-4221-ad2c-9e3e30cc1e3b` | 0 | 121 | 0.50s |
| 08 | T1518.001 | Security Software Discovery - powershell / `7f566051-f033-49fb-89de-b6bacab730f0` | 0 | 7 | 1.47s |
| 09 | T1135 | View available share drives / `ab39a04f-0c93-4540-9ff2-83f862c385ae` | 0 | 10 | 0.04s |
| 10 | T1201 | Examine local password policy - Windows / `4588d243-f24e-4549-b2e3-e627acc089f6` | 0 | 11 | 0.04s |

Per-test output files:
[01 T1047](validation/atomic-red-team/batch-03-01-T1047.txt),
[02 T1217](validation/atomic-red-team/batch-03-02-T1217.txt),
[03 T1482](validation/atomic-red-team/batch-03-03-T1482.txt),
[04 T1615](validation/atomic-red-team/batch-03-04-T1615.txt),
[05 T1497.001](validation/atomic-red-team/batch-03-05-T1497_001.txt),
[06 T1087.002](validation/atomic-red-team/batch-03-06-T1087_002.txt),
[07 T1518](validation/atomic-red-team/batch-03-07-T1518.txt),
[08 T1518.001](validation/atomic-red-team/batch-03-08-T1518_001.txt),
[09 T1135](validation/atomic-red-team/batch-03-09-T1135.txt), and
[10 T1201](validation/atomic-red-team/batch-03-10-T1201.txt).

Seven tests exited 0 with no stderr. Three returned nonzero, all recorded rather
than hidden:

- **T1047** and **T1482**: `wmic` and `dsquery` are not installed on this
  Windows build (`'wmic' is not recognized...` / `'dsquery' is not recognized...`).
  No command body ran, and no telemetry was produced.
- **T1087.002**: `query user /SERVER:%COMPUTERNAME%` printed one active console
  session but returned exit code 1 with empty stderr. This is a utility exit-code
  quirk, not a detection result.

The first pass stopped at test 07 because the safety guard's standalone
`format` pattern also matched PowerShell's read-only `Format-Table` cmdlet. The
pattern was narrowed to a standalone `format` command and the full 10-test batch
was rerun; no command content changed.

### Batch 04 — 10 further discovery tests

- Manifest: [`batch-04-manifest.json`](validation/atomic-red-team/batch-04-manifest.json)
- Structured results: [`batch-04-results.json`](validation/atomic-red-team/batch-04-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1120 | Peripheral Device Discovery via fsutil / `424e18fd-48b8-4201-8d3a-bf591523a686` | 0 | 2 | 0.04s |
| 02 | T1120 | Get Printer Device List via PowerShell Command / `5c876daf-db1e-41cf-988d-139a7443ccd4` | 0 | 9 | 1.05s |
| 03 | T1069.002 | Enumerate Active Directory Groups with ADSISearcher / `9f4e344b-8434-41b3-85b1-d38f29d148d0` | 1 | 0 | 0.33s |
| 04 | T1518.001 | Security Software Discovery / `f92a380f-ced9-491f-b338-95a991418ce2` | 0 | 53 | 0.24s |
| 05 | T1007 | System Service Discovery - Windows Scheduled Tasks (schtasks) / `7cd7eaa3-9ccc-460d-96d2-c6fb13e6d58a` | 0 | 8519 | 2.26s |
| 06 | T1007 | System Service Discovery - Services Registry Enumeration / `d70d82bd-bb00-4837-b146-b40d025551b2` | 0 | 863 | 0.96s |
| 07 | T1135 | Network Share Discovery PowerShell / `1b0814d1-bb24-402d-9615-1b20c50733fb` | 0 | 9 | 1.10s |
| 08 | T1497.001 | Detect Virtualization Environment (Windows) / `502a7dc4-9d6f-4d28-abf2-f0e84692562d` | 0 | 1 | 0.31s |
| 09 | T1217 | List Google Chrome / Opera Bookmarks on Windows with powershell / `faab755e-4299-48ec-8202-fc7885eb6545` | 1 | 26 | 39.42s |
| 10 | T1087.002 | Enumerate Active Directory Users with ADSISearcher / `02e8be5a-3065-4e54-8cc8-a14d138834d3` | 1 | 0 | 0.33s |

Per-test output files:
[01 T1120](validation/atomic-red-team/batch-04-01-T1120.txt),
[02 T1120](validation/atomic-red-team/batch-04-02-T1120.txt),
[03 T1069.002](validation/atomic-red-team/batch-04-03-T1069_002.txt),
[04 T1518.001](validation/atomic-red-team/batch-04-04-T1518_001.txt),
[05 T1007](validation/atomic-red-team/batch-04-05-T1007.txt),
[06 T1007](validation/atomic-red-team/batch-04-06-T1007.txt),
[07 T1135](validation/atomic-red-team/batch-04-07-T1135.txt),
[08 T1497.001](validation/atomic-red-team/batch-04-08-T1497_001.txt),
[09 T1217](validation/atomic-red-team/batch-04-09-T1217.txt), and
[10 T1087.002](validation/atomic-red-team/batch-04-10-T1087_002.txt).

Seven tests exited 0. The three nonzero results are recorded as observed:

- **T1069.002** and **T1087.002**: the ADSISearcher queries returned
  `The specified domain either does not exist or could not be contacted`, which
  is expected on this standalone, non-domain-joined host. No directory data was
  returned.
- **T1217**: the recursive bookmark search found and listed 26 lines of
  `Bookmarks` files but returned exit 1 with empty stderr, most likely from
  non-terminating errors suppressed by `-ErrorAction SilentlyContinue` while
  walking `C:\Users`. It did produce output; no file was written.

### Batch 05 — 10 read-only host, account, and network discovery tests

- Manifest: [`batch-05-manifest.json`](validation/atomic-red-team/batch-05-manifest.json)
- Structured results: [`batch-05-results.json`](validation/atomic-red-team/batch-05-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1082 | Hostname Discovery (Windows) / `85cfbf23-4a1e-4342-8792-007e004b975f` | 0 | 1 | 0.04s |
| 02 | T1082 | Check OS version via "ver" command / `f6ecb109-df24-4303-8d85-1987dbae6160` | 0 | 2 | 0.02s |
| 03 | T1082 | Discover OS Product Name via Registry / `be3b5fe3-a575-4fb8-83f6-ad4a68dd5ce7` | 0 | 4 | 0.03s |
| 04 | T1087.001 | Enumerate all accounts via PowerShell (Local) / `ae4b6361-b5f8-46cb-a3f9-9cf108ccfe7b` | 0 | 495 | 0.42s |
| 05 | T1069.001 | Permission Groups Discovery PowerShell (Local) / `a580462d-2c19-4bc7-8b9a-57a41b7d3ba4` | 0 | 41 | 0.27s |
| 06 | T1049 | System Network Connections Discovery with PowerShell / `f069f0f1-baad-4831-aa2b-eddac4baac4a` | 0 | 127 | 0.84s |
| 07 | T1049 | System Network Connections Discovery via PowerShell (Process Mapping) / `b52c8233-8f71-4bd7-9928-49fec8215cf5` | 0 | 128 | 1.32s |
| 08 | T1016 | List Windows Firewall Rules / `038263cb-00f4-4b0a-98ae-0696c67e1752` | 0 | 8320 | 0.55s |
| 09 | T1124 | Discover System Time Zone via Registry / `25c5d1f1-a24b-494a-a6c5-5f50a1ae7f47` | 0 | 4 | 0.03s |
| 10 | T1135 | Network Share Discovery command prompt / `20f1097d-81c1-405c-8380-32174d493bbb` | 0 | 10 | 0.07s |

Per-test output files:
[01 T1082](validation/atomic-red-team/batch-05-01-T1082.txt),
[02 T1082](validation/atomic-red-team/batch-05-02-T1082.txt),
[03 T1082](validation/atomic-red-team/batch-05-03-T1082.txt),
[04 T1087.001](validation/atomic-red-team/batch-05-04-T1087_001.txt),
[05 T1069.001](validation/atomic-red-team/batch-05-05-T1069_001.txt),
[06 T1049](validation/atomic-red-team/batch-05-06-T1049.txt),
[07 T1049](validation/atomic-red-team/batch-05-07-T1049.txt),
[08 T1016](validation/atomic-red-team/batch-05-08-T1016.txt),
[09 T1124](validation/atomic-red-team/batch-05-09-T1124.txt), and
[10 T1135](validation/atomic-red-team/batch-05-10-T1135.txt).

All 10 exited 0 with no stderr and no timeouts. Batch 05 reused ten already
pinned definitions; no new YAML files were added.

**Runner correction.** The first pass reported `ERROR: Invalid syntax` for the
two `reg query` tests because Python's argv quoting escaped their embedded
double quotes before `cmd.exe` saw them. The pinned commands themselves were
verified to succeed verbatim, the runner was changed to pass `command_prompt`
commands verbatim to Windows (PowerShell execution was unchanged), and the full
batch was rerun. Earlier batches used the original argv form: results for
commands without embedded quotes are unaffected, but a few earlier
`command_prompt` tests did contain embedded quotes, so their individual
subcommands should be treated as less reliably verified than the recorded exit
codes suggest.

### Batch 06 — 10 more local-only discovery tests

- Manifest: [`batch-06-manifest.json`](validation/atomic-red-team/batch-06-manifest.json)
- Structured results: [`batch-06-results.json`](validation/atomic-red-team/batch-06-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1082 | Windows MachineGUID Discovery / `224b4daf-db44-404e-b6b2-f4d1f0126ef8` | 0 | 4 | 0.03s |
| 02 | T1082 | Environment variables discovery on windows / `f400d1c0-1804-4ff8-b069-ef5ddd2adbf3` | 0 | 74 | 0.02s |
| 03 | T1082 | Check computer location / `96be6002-9200-47db-94cb-c3e27de1cb36` | 0 | 5 | 0.03s |
| 04 | T1082 | operating system discovery / `70e13ef4-5a74-47e4-9d16-760b41b0e2db` | 0 | 0 | 0.51s |
| 05 | T1082 | Enumerate Available Drives via gdr / `c187c9bc-4511-40b3-aa10-487b2c70b6a5` | 0 | 7 | 0.58s |
| 06 | T1069.001 | WMIObject Group Discovery / `69119e58-96db-4110-ad27-954e48f3bb13` | 0 | 29 | 0.32s |
| 07 | T1124 | System Time Discovery / `20aba24b-e61f-4b26-b4ce-4784f763ca20` | 0 | 4 | 0.06s |
| 08 | T1124 | System Time Discovery W32tm as a Delay / `d5d5a6b0-0f92-42d8-985d-47aafa2dd4db` | 0 | 5 | 7.08s |
| 09 | T1082 | Discover OS Build Number via Registry / `acfcd709-0013-4f1e-b9ee-bc1e7bafaaec` | 0 | 4 | 0.03s |
| 10 | T1135 | Network Share Discovery via dir command / `13daa2cf-195a-43df-a8bd-7dd5ffb607b5` | 0 | 24 | 0.03s |

Per-test output files:
[01 T1082](validation/atomic-red-team/batch-06-01-T1082.txt),
[02 T1082](validation/atomic-red-team/batch-06-02-T1082.txt),
[03 T1082](validation/atomic-red-team/batch-06-03-T1082.txt),
[04 T1082](validation/atomic-red-team/batch-06-04-T1082.txt),
[05 T1082](validation/atomic-red-team/batch-06-05-T1082.txt),
[06 T1069.001](validation/atomic-red-team/batch-06-06-T1069_001.txt),
[07 T1124](validation/atomic-red-team/batch-06-07-T1124.txt),
[08 T1124](validation/atomic-red-team/batch-06-08-T1124.txt),
[09 T1082](validation/atomic-red-team/batch-06-09-T1082.txt), and
[10 T1135](validation/atomic-red-team/batch-06-10-T1135.txt).

All 10 exited 0 with no stderr and no timeouts. Batch 06 reused ten already
pinned definitions and the corrected runner from batch 05; no new YAML files
were added. Test 04 intentionally emits no stdout because its command ends in
`Out-null`; the exit code confirms it ran. One candidate (`time` with no
argument) was replaced before execution with a non-interactive registry query to
avoid a command that can prompt for input.

### Batch 07 — 10 local enumeration and configuration tests

- Manifest: [`batch-07-manifest.json`](validation/atomic-red-team/batch-07-manifest.json)
- Structured results: [`batch-07-results.json`](validation/atomic-red-team/batch-07-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1003.005 | Cached Credential Dump via Cmdkey / `56506854-89d6-46a3-9804-b7fde90791f9` | 0 | 33 | 0.03s |
| 02 | T1614.001 | Discover System Language by Registry Query / `631d4cf1-42c9-4209-8fe9-6bd4de9421be` | 0 | 5 | 0.03s |
| 03 | T1614.001 | Discover System Language with chcp / `d91473ca-944e-477a-b484-0e80217cd789` | 0 | 1 | 0.03s |
| 04 | T1614.001 | Discover System Language with Powershell / `1f23bfe8-36d4-49ce-903a-19a1e8c6631b` | 0 | 6 | 0.37s |
| 05 | T1652 | Device Driver Discovery / `235b30a2-e5b1-441f-9705-be6231c88ddd` | 0 | 8000 | 9.99s |
| 06 | T1654 | Enumerate Windows Security Log via WevtUtil / `fef0ace1-3550-4bf1-a075-9fea55a778dd` | 0 | 1234 | 0.05s |
| 07 | T1574.011 | Service Registry Permissions Weakness / `f7536d63-7fd4-466f-89da-7e48d550752a` | 1 | 12625 | 5.79s |
| 08 | T1082 | BIOS Information Discovery through Registry / `f2f91612-d904-49d7-87c2-6c165d23bead` | 0 | 4 | 0.03s |
| 09 | T1518 | Find and Display Internet Explorer Browser Version / `68981660-6670-47ee-a5fa-7e74806420a4` | 0 | 4 | 0.03s |
| 10 | T1217 | List Google Chrome / Edge Chromium Bookmarks on Windows with command prompt / `76f71e2f-480e-4bed-b61e-398fe17499d5` | 0 | 7 | 5.32s |

Per-test output files:
[01 T1003.005](validation/atomic-red-team/batch-07-01-T1003_005.txt),
[02 T1614.001](validation/atomic-red-team/batch-07-02-T1614_001.txt),
[03 T1614.001](validation/atomic-red-team/batch-07-03-T1614_001.txt),
[04 T1614.001](validation/atomic-red-team/batch-07-04-T1614_001.txt),
[05 T1652](validation/atomic-red-team/batch-07-05-T1652.txt),
[06 T1654](validation/atomic-red-team/batch-07-06-T1654.txt),
[07 T1574.011](validation/atomic-red-team/batch-07-07-T1574_011.txt),
[08 T1082](validation/atomic-red-team/batch-07-08-T1082.txt),
[09 T1518](validation/atomic-red-team/batch-07-09-T1518.txt), and
[10 T1217](validation/atomic-red-team/batch-07-10-T1217.txt).

Nine tests exited 0. The one nonzero result is recorded as observed:

- **T1574.011**: the first `get-acl` over all service keys returned 12,625
  lines of ACL data. The second command targeted the upstream default
  `weakservicename` value, which does not exist on this host, so PowerShell
  emitted a path-not-found error and the process exited 1. Nothing was changed;
  this is a missing lab artifact, not a detection result.

Five new definitions were pinned for this batch (`T1003.005`, `T1614.001`,
`T1652`, `T1654`, and `T1574.011`). One unused `T1018` WMI domain-controller
candidate was rejected during preparation because its `ds_computer` WMI class
query is invalid on this host; it was replaced by the unused command-prompt
bookmark search from the already-pinned `T1217` definition.

### Batch 08 — 10 non-elevated local enumeration tests

- Manifest: [`batch-08-manifest.json`](validation/atomic-red-team/batch-08-manifest.json)
- Structured results: [`batch-08-results.json`](validation/atomic-red-team/batch-08-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1025 | Identify Documents on USB and Removable Media via PowerShell / `0b29f7e3-a050-44b7-bf05-9fb86af1ec2e` | 0 | 1 | 2.60s |
| 02 | T1083 | File and Directory Discovery (PowerShell) / `2158908e-b7ef-4c21-8a83-3ce4dd05a924` | -1 | 227837 | 120.06s |
| 03 | T1555 | Warzone/AveMaria RAT Style Credential Theft via Outlook Registry / `4a16a770-c1fc-494a-8131-022a0b147b3a` | 0 | 0 | 0.39s |
| 04 | T1552.002 | Enumeration for Credentials in Registry / `b6ec082c-7384-46b3-a111-9a9b8b14e5e7` | 0 | 7891 | 18.97s |
| 05 | T1552.002 | Enumeration for PuTTY Credentials in Registry / `af197fd7-e868-448e-9bd5-05d1bcd9d9e5` | 0 | 300 | 0.10s |
| 06 | T1087.001 | Enumerate logged on users via CMD (Local) / `a138085e-bfe5-46ba-a242-74a6fb884af3` | 1 | 2 | 0.05s |
| 07 | T1217 | List Mozilla Firefox bookmarks on Windows with command prompt / `4312cdbc-79fc-4a9c-becc-53d49c734bc5` | 0 | 2 | 5.64s |
| 08 | T1018 | Remote System Discovery - net / `85321a9c-897f-4a60-9f20-29788e50bccd` | 2 | 0 | 53.17s |
| 09 | T1201 | Examine domain password policy - Windows / `46c2c362-2679-4ef5-aec9-0e958e135be4` | 2 | 2 | 0.05s |
| 10 | T1016 | System Network Configuration Discovery (TrickBot Style) / `dafaf052-5508-402d-bf77-51e0700c02e2` | 0 | 107 | 0.04s |

Per-test output files:
[01 T1025](validation/atomic-red-team/batch-08-01-T1025.txt),
[02 T1083](validation/atomic-red-team/batch-08-02-T1083.txt),
[03 T1555](validation/atomic-red-team/batch-08-03-T1555.txt),
[04 T1552.002](validation/atomic-red-team/batch-08-04-T1552_002.txt),
[05 T1552.002](validation/atomic-red-team/batch-08-05-T1552_002.txt),
[06 T1087.001](validation/atomic-red-team/batch-08-06-T1087_001.txt),
[07 T1217](validation/atomic-red-team/batch-08-07-T1217.txt),
[08 T1018](validation/atomic-red-team/batch-08-08-T1018.txt),
[09 T1201](validation/atomic-red-team/batch-08-09-T1201.txt), and
[10 T1016](validation/atomic-red-team/batch-08-10-T1016.txt).

Six tests exited 0. The four nonzero results are recorded as observed:

- **T1083**: the test runs three recursive directory listings (`ls -recurse`,
  `get-childitem -recurse`, `gci -recurse`) from the repository root. It emitted
  227,837 stdout lines but did not finish within the runner's 120-second limit,
  so the harness recorded `exit_code: -1` / `timed_out: true`. The partial output
  contains normal directory listings only. This is a timeout from an
  overly broad upstream command, not a detection result.
- **T1087.001**: `query user` printed the active console session but returned
  exit code 1, matching the already-documented behavior of this utility on the
  host. No error text was emitted.
- **T1018**: `net view /domain` and `net view` returned `System error 6118 has
  occurred. The list of servers for this workgroup is not currently available`
  because the host is not joined to a domain/workgroup with visible peers.
- **T1201**: `net accounts /domain` returned `System error 1355 has occurred.
  The specified domain either does not exist or could not be contacted.` because
  the host is in `WORKGROUP` with no reachable domain controller.

Four new definitions were pinned for this batch (`T1025`, `T1083`,
`T1552.002`, `T1555`). All ten selected tests were non-elevated and
dependency-free; candidates requiring `wmic`, `vaultcmd`, domain-joined state,
external DNS/HTTP calls, file writes, or `Add-Type` compilation were rejected
during preparation.

### Batch 09 — 10 non-elevated discovery and enumeration tests

- Manifest: [`batch-09-manifest.json`](validation/atomic-red-team/batch-09-manifest.json)
- Structured results: [`batch-09-results.json`](validation/atomic-red-team/batch-09-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1057 | Process Discovery - Get-Process / `3b3809b6-a54b-4f5b-8aff-cb51f2e97b34` | 0 | 319 | 0.57s |
| 02 | T1057 | Process Discovery - get-wmiObject / `b51239b4-0129-474f-a2b4-70f855b9f2c2` | 0 | 20237 | 3.60s |
| 03 | T1057 | Discover Specific Process - tasklist / `11ba69ee-902e-4a0f-b3b6-418aed7d7ddb` | 0 | 1 | 0.30s |
| 04 | T1680 | Local Storage Discovery via PSDrive / `3a4d51bd-b0f5-4249-821c-ba8997c42c00` | 0 | 53 | 2.06s |
| 05 | T1069.002 | Basic Permission Groups Discovery Windows (Domain) / `dd66d77d-8998-48c0-8024-df263dc2ce5d` | 0 | 30 | 0.05s |
| 06 | T1087.002 | Enumerate all accounts (Domain) / `6fbc9e68-5ad7-444a-bd11-8bf3136c477e` | 2 | 2 | 0.04s |
| 07 | T1087.002 | Enumerate Default Domain Admin Details (Domain) / `c70ab9fd-19e2-4e02-a83c-9cfa8eaa8fef` | 2 | 2 | 0.04s |
| 08 | T1201 | Enumerate Active Directory Password Policy with get-addefaultdomainpasswordpolicy / `b2698b33-984c-4a1c-93bb-e4ba72a0babb` | 1 | 0 | 0.33s |
| 09 | T1018 | Remote System Discovery - net group Domain Computers / `f1bf6c8f-9016-4edf-aff9-80b65f5d711f` | 2 | 2 | 0.04s |
| 10 | T1018 | Remote System Discovery - net group Domain Controller / `5843529a-5056-4bc1-9c13-a311e2af4ca0` | 2 | 2 | 0.04s |

Per-test output files:
[01 T1057](validation/atomic-red-team/batch-09-01-T1057.txt),
[02 T1057](validation/atomic-red-team/batch-09-02-T1057.txt),
[03 T1057](validation/atomic-red-team/batch-09-03-T1057.txt),
[04 T1680](validation/atomic-red-team/batch-09-04-T1680.txt),
[05 T1069.002](validation/atomic-red-team/batch-09-05-T1069_002.txt),
[06 T1087.002](validation/atomic-red-team/batch-09-06-T1087_002.txt),
[07 T1087.002](validation/atomic-red-team/batch-09-07-T1087_002.txt),
[08 T1201](validation/atomic-red-team/batch-09-08-T1201.txt),
[09 T1018](validation/atomic-red-team/batch-09-09-T1018.txt), and
[10 T1018](validation/atomic-red-team/batch-09-10-T1018.txt).

Five tests exited 0. The five nonzero results are recorded as observed:

- **T1087.002 (both tests)** and **T1018 (both tests)**: the four `net ... /domain`
  commands each printed `The request will be processed at a domain controller for
  domain WORKGROUP.` and returned `System error 1355 has occurred. The specified
  domain either does not exist or could not be contacted.` This host has no
  reachable domain controller. Test 05 (`net localgroup` plus the same style of
  domain queries) exited 0 and emitted the local group list, so the failure is
  specific to the `/domain` lookups rather than to `net.exe` itself.
- **T1201**: `get-addefaultdomainpasswordpolicy` was not recognized as a cmdlet
  because the Active Directory PowerShell module is not installed. This is a
  missing-utility condition, not a detection result.

The `tasklist | findstr #{process_to_enumerate}` placeholder was resolved from
the YAML default (`lsass`) by the runner; the raw manifest command still matches
the pinned definition exactly. One new definition was pinned for this batch
(`T1680`), and the `T1057` pinned definition was refreshed from upstream after
confirming the batch 01 `tasklist` definition was unchanged. All ten tests were
non-elevated and dependency-free; candidates that write files, download payloads,
compile code with `Add-Type`, retrieve Wi-Fi/credential material, scan ports, or
contact external DNS/HTTP endpoints were rejected during preparation.

### Batch 10 — 10 non-elevated domain and group enumeration tests

- Manifest: [`batch-10-manifest.json`](validation/atomic-red-team/batch-10-manifest.json)
- Structured results: [`batch-10-results.json`](validation/atomic-red-team/batch-10-results.json)

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1018 | Remote System Discovery - nltest / `52ab5108-3f6f-42fb-8ba3-73bc054f22c8` | 0 | 1 | 0.05s |
| 02 | T1018 | Enumerate Active Directory Computers with Get-AdComputer / `97e89d9e-e3f5-41b5-a90f-1e0825df0fdf` | 1 | 0 | 0.28s |
| 03 | T1018 | Enumerate Active Directory Computers with ADSISearcher / `64ede6ac-b57a-41c2-a7d1-32c6cd35397d` | 1 | 0 | 0.26s |
| 04 | T1018 | Get-WmiObject to Enumerate Domain Controllers / `e3cf5123-f6c9-4375-bdf2-1bb3ba43a1ad` | 2148734209 | 7 | 0.33s |
| 05 | T1069.002 | Permission Groups Discovery PowerShell (Domain) / `6d5d8c96-3d2a-4da9-9d6d-9a9d341899a7` | 1 | 0 | 0.26s |
| 06 | T1069.002 | Elevated group enumeration using net group (Domain) / `0afb5163-8181-432e-9405-4322710c0c37` | 2 | 2 | 0.04s |
| 07 | T1069.002 | Enumerate Active Directory Groups with Get-AdGroup / `3d1fcd2a-e51c-4cbe-8d84-9a843bad8dc8` | 1 | 0 | 0.27s |
| 08 | T1087.002 | Enumerate all accounts via PowerShell (Domain) / `8b8a6449-be98-4f42-afd2-dedddc7453b2` | 1 | 9 | 0.37s |
| 09 | T1087.002 | Enumerate Linked Policies In ADSISearcher Discovery / `7ab0205a-34e4-4a44-9b04-e1541d1a57be` | 1 | 0 | 2.29s |
| 10 | T1087.002 | Enumerate Root Domain linked policies Discovery / `00c652e2-0750-4ca6-82ff-0204684a6fe4` | 0 | 0 | 2.23s |

Per-test output files:
[01 T1018](validation/atomic-red-team/batch-10-01-T1018.txt),
[02 T1018](validation/atomic-red-team/batch-10-02-T1018.txt),
[03 T1018](validation/atomic-red-team/batch-10-03-T1018.txt),
[04 T1018](validation/atomic-red-team/batch-10-04-T1018.txt),
[05 T1069.002](validation/atomic-red-team/batch-10-05-T1069_002.txt),
[06 T1069.002](validation/atomic-red-team/batch-10-06-T1069_002.txt),
[07 T1069.002](validation/atomic-red-team/batch-10-07-T1069_002.txt),
[08 T1087.002](validation/atomic-red-team/batch-10-08-T1087_002.txt),
[09 T1087.002](validation/atomic-red-team/batch-10-09-T1087_002.txt), and
[10 T1087.002](validation/atomic-red-team/batch-10-10-T1087_002.txt).

Two tests exited 0; eight nonzero results are recorded as observed:

- **01 T1018**: `nltest.exe /dclist:%userdnsdomain%` printed `The command
  completed successfully` and exited 0, but stderr reported
  `Cannot find DC to get DC list from.Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN`.
  The zero is a mechanical exit-code result, not evidence that a domain
  controller was found. The YAML `#{target_domain}` placeholder was resolved
  from its `%userdnsdomain%` default; the raw manifest command still matches the
  pinned definition.
- **02, 05, 07 T1018/T1069.002**: `Get-AdComputer`,
  `get-ADPrincipalGroupMembership`, and `Get-AdGroup` are not recognized because
  the Active Directory PowerShell module is not installed.
- **03, 09 T1018/T1087.002**: the `[adsisearcher]` calls raised COM exceptions
  stating `The specified domain either does not exist or could not be contacted.`
- **04 T1018**: `Get-WmiObject -class ds_computer -namespace root\directory\ldap`
  failed with `Invalid query "select * from ds_computer"`. The upstream `catch`
  exits with `$_.Exception.HResult`, which Windows reports as the unsigned exit
  code 2148734209; the output was captured in stdout and no host change occurred.
- **06 T1069.002**: the `net ... /domain` commands printed `The request will be
  processed at a domain controller for domain WORKGROUP.` and returned
  `System error 1355 has occurred. The specified domain either does not exist or
  could not be contacted.` The upstream definition uses `net groups` for its
  first two commands and `net group` for its last two; both spellings were
  executed verbatim.
- **08 T1087.002**: `net user /domain` returned the same error 1355,
  `get-localgroupmember -group Users` printed two group rows, and
  `get-aduser -filter *` was not recognized because the Active Directory module
  is absent.
- **10 T1087.002**: the root-DSE ADSI query exited 0 with no output; no group
  policy links were enumerated on this non-domain-joined host.

All ten tests were non-elevated and dependency-free. No new definition was
pinned; the three refreshed definitions were verified against every previously
pinned GUID and command. Candidates that query explicit LAPS password
attributes, brute-force or password-spray credentials, change firewall rules,
execute code through COM, scan ports, contact external DNS/HTTP endpoints, write
files, or download PowerView were rejected during preparation.

### Batch 11 — 6 non-elevated AD attribute and credential-vault listing tests

- Manifest: [`batch-11-manifest.json`](validation/atomic-red-team/batch-11-manifest.json)
- Structured results: [`batch-11-results.json`](validation/atomic-red-team/batch-11-results.json)

This batch was reduced from ten tests because no further safe unused definitions
were found without downloads, writes, elevation, dependencies, destructive
commands, code execution, external scans, or credential-dump payloads. The six
selected tests are read-only attribute and vault listings; no secret values were
decrypted, changed, or exported.

| # | Technique | Test / GUID | Exit | Stdout lines | Duration |
|---:|---|---|---:|---:|---:|
| 01 | T1087.002 | Suspicious LAPS Attributes Query with Get-ADComputer all properties / `394012d9-2164-4d4f-b9e5-acf30ba933fe` | 1 | 0 | 0.26s |
| 02 | T1087.002 | Suspicious LAPS Attributes Query with Get-ADComputer ms-Mcs-AdmPwd property / `6e85bdf9-7bc4-4259-ac0f-f0cb39964443` | 1 | 0 | 0.27s |
| 03 | T1087.002 | Suspicious LAPS Attributes Query with Get-ADComputer all properties and SearchScope / `ffbcfd62-15d6-4989-a21a-80bfc8e58bb5` | 1 | 0 | 0.31s |
| 04 | T1555 | Enumerate credentials from Windows Credential Manager using vaultcmd.exe [Windows Credentials] / `36753ded-e5c4-4eb5-bc3c-e8fba236878d` | 0 | 2 | 0.20s |
| 05 | T1555 | Enumerate credentials from Windows Credential Manager using vaultcmd.exe [Web Credentials] / `bc071188-459f-44d5-901a-f8f2625b2d2e` | 0 | 18 | 0.19s |
| 06 | T1555.004 | Access Saved Credentials via VaultCmd / `9c2dd36d-5c8b-4b29-8d72-a11b0d5d7439` | 0 | 2 | 0.03s |

Per-test output files:
[01 T1087.002](validation/atomic-red-team/batch-11-01-T1087_002.txt),
[02 T1087.002](validation/atomic-red-team/batch-11-02-T1087_002.txt),
[03 T1087.002](validation/atomic-red-team/batch-11-03-T1087_002.txt),
[04 T1555](validation/atomic-red-team/batch-11-04-T1555.txt),
[05 T1555](validation/atomic-red-team/batch-11-05-T1555.txt), and
[06 T1555.004](validation/atomic-red-team/batch-11-06-T1555_004.txt).

Three tests exited 0; three nonzero results are recorded as observed:

- **01–03 T1087.002**: `Get-ADComputer` / `Get-adcomputer` is not recognized
  because the Active Directory PowerShell module is not installed. Tests 02 and
  03 named LAPS-related properties in the command, but no AD attributes or
  password values were returned.
- **04 and 06 T1555/T1555.004**: `vaultcmd /listcreds:"Windows Credentials"`
  reported `No credentials`; test 04 used the YAML's `/all` argument and test 06
  used the shorter upstream command verbatim.
- **05 T1555**: `vaultcmd /listcreds:"Web Credentials" /all` listed metadata for
  two `SnapshotEncryptionKey` / `SnapshotEncryptionIV` web credentials
  (resource, identity, and package SID). No secret values were printed.

All six tests were non-elevated and dependency-free. One new definition was
pinned (`T1555.004`); `T1087.002` and `T1555` were refreshed from upstream after
verifying every previously pinned GUID and command was unchanged. Candidates
that write files or registry values, download payloads, execute code through
COM or `Add-Type`, brute-force or password-spray credentials, scan ports, contact
external DNS/HTTP endpoints, or perform destructive actions were rejected during
preparation.

### Batch 12 — screening only, no tests executed

A full re-screen after batch 11 found no remaining unused Windows test that was
non-elevated, dependency-free, and safe under the established constraints.
Details: [`batch-12-screening.json`](validation/atomic-red-team/batch-12-screening.json).

- 389 unused catalog candidates were pre-filtered as Windows, non-elevated,
  dependency-free, and command-prompt/PowerShell.
- 11 heuristic candidates and 6 broader read-only candidates were manually
  reviewed and rejected: COM/code execution, obfuscation, port scan, external
  DNS volume, brute force/password spray, CPU load, credential-file writes or
  password searches, and firewall changes.
- 138 unused tests remained in the pinned local YAMLs; 67 were non-elevated and
  dependency-free, but all wrote files/registry values, downloaded or executed
  payloads, used `wmic`, contacted external targets, dumped credentials, or
  launched processes.

No commands were executed for batch 12, and no results are claimed. Per review,
ART batching is concluded at batch 11 rather than relaxing the safety
constraints.

### Rule mapping for the executed discoveries

Rule IDs below come from the generated
[MITRE technique gap register](detection/MITRE_TECHNIQUE_GAP_REGISTER.md)
snapshot. They indicate candidate local rules for the technique, not observed
alerts from these runs.

| Technique | Rule ID(s) | Expected telemetry if the Windows collector is active |
|---|---|---|
| T1049 | 5605 | Sysmon Event ID 1 process creation |
| T1082 | 5601 | Sysmon Event ID 1 process creation |
| T1016 | 5603 | Sysmon Event ID 1 process creation |
| T1007 | 5891 | Sysmon Event ID 1 process creation |
| T1124 | 5880 | Sysmon Event ID 1 process creation |
| T1018 | 5136, 6006 | Security 4688 / Sysmon 1 where configured |
| T1012 | 5875 | Sysmon Event ID 1 process creation |
| T1033 | 5604 | Sysmon Event ID 1 process creation |
| T1087.001 | 5608 | Sysmon Event ID 1 process creation |
| T1069.001 | 5607 | Sysmon Event ID 1 process creation |
| T1057 | 5606 | Sysmon Event ID 1 process creation |
| T1047 | 5109, 5723, 9206 | Security 4688 process creation |
| T1217 | 5851 | Sysmon Event ID 1 process creation |
| T1482 | 5668, 9206 | Sysmon Event ID 1 process creation |
| T1615 | 5853, 9223 | Sysmon Event ID 1 process creation |
| T1497.001 | 5897 | Sysmon Event ID 1 process creation |
| T1087.002 | 5609 | Sysmon Event ID 1 process creation |
| T1518 | 5844 | Sysmon Event ID 1 process creation |
| T1518.001 | 5669 | PowerShell Operational 4104 (configured) |
| T1135 | 5878 | Sysmon Event ID 1 process creation |
| T1201 | 5681, 9207 | Sysmon Event ID 1 process creation |
| T1120 | 5882 | Sysmon Event ID 1 process creation |
| T1069.002 | 5137, 6005 | Security 4688 process creation |
| T1003.005 | 5143, 5614 | Sysmon Event ID 1 process creation |
| T1614.001 | 5900 | Sysmon Event ID 1 process creation |
| T1652 | 5881 | Sysmon Event ID 1 process creation |
| T1654 | 5879 | Sysmon Event ID 1 process creation |
| T1574.011 | 5755, 9211 | Sysmon Event ID 1 process creation |
| T1025 | 5502, 9225 | Security 4663 / 6416 (configured) |
| T1083 | 5602 | Sysmon Event ID 1 process creation |
| T1555 | 5812 | Sysmon Event ID 1 process creation |
| T1555.004 | 5131 | Security 4688 (configured) |
| T1552.002 | 5150, 5615 | Sysmon Event ID 1 process creation |
| T1680 | not present in this generated snapshot | no candidate rule recorded; Sysmon Event ID 1 process creation where configured |

### Detection interpretation

- The commands that ran produced normal host output. They are benign local
  discovery/enumeration and vault-listing simulations with no persistence,
  deletion, external network call, or privilege change. Nonzero results were
  caused by missing utilities/modules or WMI classes, unreachable or non-domain
  state, an overly broad recursive-listing timeout, utility exit-code quirks,
  and a missing upstream lab artifact. Batches 05 and 06 ran cleanly after the
  runner correction; batch 07 was clean apart from that documented
  missing-artifact case; batch 08 had six clean exits and four documented
  nonzero/timeout cases; batch 09 had five clean exits and five documented
  environment failures; batch 10 had two clean exits and eight documented
  environment failures; batch 11 had three clean exits and three documented
  missing-AD-module failures. In batch 10, one nominally clean `nltest` exit
  still emitted an error on stderr, so the exit-code count is mechanical only.
- No live collector/API correlation was verified during these runs, so they are
  recorded only as atomic command executions, **not** as detection hits, true
  positives, or attack-validated techniques.
- Before claiming validation, capture the corresponding labeled telemetry,
  replay it through the loopback tool, evaluate precision/recall, and obtain
  administrator verification as described in `backend/lab/README.md`.

---

## 4. Limits and next steps

- Passing route and rule tests show that the software behavior still matches
  its fixtures. They are not independent evidence of detection efficacy.
- Ninety-seven atomic tests have now been attempted across eleven batches
  (1 + 9 × 10 + 6), with 70 exiting 0. They establish only that benign commands
  ran; the twenty-seven nonzero results are environment/utility/timeout/
  missing-artifact issues, not detection evidence. Batch 11 was capped at six
  tests because safe unused definitions were nearly exhausted; the batch 12
  screen found none and executed no tests. The batch 05 runner correction also
  means some quoted subcommands in earlier batches were not verified as
  thoroughly as their overall exit codes imply.
- ART batching is now complete under the current constraints. If it is resumed
  under revised approvals, continue to pin reviewed definitions, prefer
  read-only/non-destructive tests, and add expected rule IDs, captured event
  IDs, benign controls, and replay evidence for each technique.
