# SOAR test runbook

## Automated checks

Run from the repository root:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -o cache_dir=soar-pytest-cache --basetemp=soar-pytest-tmp --tb=short
```

The tests use an isolated SQLite database and mocked provider boundaries. They
cover workflow creation and queue execution, alert-created triggers, native
dry-run suppression, approval separation, condition evaluation, step output
mapping, forward branches, loop rejection, Shuffle dry-run suppression, and
signed callback replay protection. They do not call real Shuffle or response
connectors.

## Local service check

Check `http://127.0.0.1:8000/health`. Readiness should report the database and
Redis worker as available. In the SOAR page, confirm **Global dry-run** is on
before creating test workflows.

## Native engine smoke test

1. Open the SOAR page and create a **Native workflow** with a manual trigger or
   an alert-created trigger.
2. Add actions, an optional condition, and forward routing. Use the live JSON
   preview to check the saved definition. Configure and test connector
   instances in the **Native connectors** panel; connector-backed actions must
   select an enabled instance for live execution. Connector setup requires an
   admin account.
3. Leave global dry-run enabled. Run the manual workflow or submit a synthetic
   test alert to exercise the alert-created trigger.
4. In **Recent executions**, confirm the status is `dry_run` and every action
   is marked `dry_run`; no provider call should be made.

## Approval safety

Automated tests verify that a destructive native action with live policy enters
`waiting_approval`, and that a different user can approve it. Approval queues
the configured response connector, so do not approve a live response in a
shared environment unless the connector points to a dedicated test target or a
provider sandbox.

## Shuffle boundary

Shuffle dry-run tests assert that no network client is created. A live Shuffle
smoke test needs a reviewed, non-destructive remote workflow, the callback
secret and reachable callback URL configured, and a second CyberCore approver.
Use a dedicated test webhook/workflow; a live webhook can start remote actions.
Confirm the workflow remains dry-run until all of those preconditions are met.

## Current local environment

The visual builder supports manual, alert-created, and signed webhook triggers.
Scheduled triggers are not available yet. Conditions support the comparison
operators documented in the engine schema; branch targets must point forward.

At the time this runbook was added, `/health` reported the API, database, and
Redis worker ready. The local configuration has a Shuffle webhook URL, but no
Shuffle API key/URL, callback secret, or public callback URL. Therefore the
Shuffle live path cannot complete its configuration checks and was not called.
