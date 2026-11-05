# Shuffle interoperability

Shuffle workflows are selected per CyberCore SOAR workflow with one of three
modes: `native`, `shuffle_webhook`, or `shuffle_api`. Native remains the default.
External modes are dispatched by the existing PostgreSQL outbox worker, so
transient delivery failures are retried with the outbox backoff and idempotency
key.

## Safety boundary

- Dry-run is the default at the workflow and global levels. Synthetic executions
  are always dry-run. In those cases CyberCore records `dry_run` and does not
  send data to Shuffle.
- A live Shuffle run requires an explicit reason and `EXECUTE` confirmation,
  then waits for a different CyberCore approver before forwarding. The approval
  is bound to the local definition, remote workflow ID, and execution input.
- A workflow configured for Shuffle mode is rejected if its local definition
  declares `block_ip` or `isolate_host`. Use native mode for those steps, where
  CyberCore owns target validation and the response-action approval lifecycle.
- CyberCore cannot inspect Shuffle's remote apps or subflows. Keep remote
  workflows non-destructive and restrict editing of approved Shuffle workflows;
  approval cannot protect against a remote graph being changed afterward.
- A provider HTTP 2xx is `accepted`, never `completed`. Mode B briefly polls the
  execution result; longer runs need the signed callback to report their final
  status.

## Mode A: Shuffle webhook

Set these server-only values in `backend/.env`:

```dotenv
SHUFFLE_WEBHOOK_URL=https://shuffle.example.org/api/v1/hooks/your-hook-id
SHUFFLE_WEBHOOK_TOKEN=optional-webhook-bearer-token
SOAR_CALLBACK_SECRET=<at-least-32-random-bytes>
SOAR_PUBLIC_API_BASE_URL=https://soc.example.org
```

Create a CyberCore workflow and choose **Forward to Shuffle webhook**. When
global dry-run and the workflow's dry-run default are both disabled, CyberCore
posts a `soar.event.v1` JSON payload with `Authorization: Bearer ...` (when a
token is configured) and an `Idempotency-Key`. The payload includes the local
request/execution/workflow IDs, trigger and alert data, authenticated actor,
synthetic and dry-run flags, and callback URL. It omits connector credentials
and the Shuffle API key.

The event is delivered to the configured URL. Make the Shuffle workflow accept
the payload as its trigger input. On completion, have the Shuffle workflow post
to the `callback_url` with a unique `X-SOAR-Delivery-ID` and
`X-SOAR-Signature: sha256=<hex HMAC-SHA256>`. The signature is calculated over
the exact UTF-8 JSON request body using `SOAR_CALLBACK_SECRET`. The callback
body is:

```json
{
  "request_id": "the-request-id-from-the-trigger",
  "status": "completed",
  "external_execution_id": "the-shuffle-execution-id"
}
```

Allowed callback statuses are `accepted`, `running`, `completed`, `failed`,
`denied`, `rejected`, and `expired`. Each delivery ID is replay-protected and
callbacks are hash-audited. Do not put the shared secret in browser code or the
event payload.

## Mode B: Shuffle REST API

Set the API base URL, API key, optional tenant ID, and callback values in
`backend/.env`:

```dotenv
SHUFFLE_API_URL=https://shuffle.example.org
SHUFFLE_API_KEY=server-side-api-key
SHUFFLE_ORG_ID=optional-tenant-id
SOAR_CALLBACK_SECRET=<at-least-32-random-bytes>
SOAR_PUBLIC_API_BASE_URL=https://soc.example.org
```

When creating a workflow, choose **Run a Shuffle workflow by API** and enter the
remote workflow ID. The backend sends a bearer-authenticated request to
`POST /api/v1/workflows/{workflow_id}/execute` with the event in
`execution_argument`. It then makes up to three short checks of
`POST /api/v1/streams/results`. The short-lived authorization value returned by
Shuffle is used only in memory for those checks; it is never stored or logged.
The execution ID and normalized status are retained locally. Long-running
executions report their final result through the same signed callback as Mode A.

Shuffle documents the [workflow execute and result endpoints](https://github.com/Shuffle/shuffle-docs/blob/master/docs/API.md#execute-workflow)
and [Bearer API authentication](https://shuffler.io/docs/API).

## Signed inbound webhook trigger

For a CyberCore workflow whose trigger type is `webhook`, send JSON to
`POST /api/soar/webhooks/{workflow_id}`. Include a unique
`X-SOAR-Delivery-ID` (maximum 48 characters) and the same HMAC signature header
over the exact raw request body. Payloads are limited to 64 KiB. Reusing a
delivery ID is idempotent. A signed body with `"synthetic": true` is always
recorded as dry-run.

## Status and retries

The outbox retries failed deliveries up to its configured attempt count with
bounded exponential delay. A dead-lettered execution is marked failed. Inspect
`GET /api/soar/executions/{id}` for local status and
`GET /api/soar/executions` for recent requests. `accepted` means the remote
system accepted the event; only a poll or valid signed callback can advance it
to a final result.
