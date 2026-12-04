# Vercel log ingestion

`collector/ingest_vercel_logs.py` normalizes Vercel Drain logs into
`web_server` events. Fluent Bit already tails
`collector/data/web-access-*.jsonl`, so records written to
`collector/data/web-access-vercel.jsonl` flow into CyberCore without a
collector config change.

## Transport options

| Option | Works when | Isolation | Notes |
| --- | --- | --- | --- |
| **S3 Log Drain** (recommended) | Vercel Pro/Enterprise | Best - no inbound exposure | Vercel writes objects; this host polls the bucket |
| **HTTP Log Drain** | Vercel Pro/Enterprise | Needs a public HTTPS endpoint | Put a TLS terminator/tunnel in front of `--serve`; verify the signature |
| **Runtime Logs API** | All plans | Good, but live-only | `GET /v1/projects/{projectId}/deployments/{deploymentId}/runtime-logs` streams while connected and has no history |

Drains are not available on Hobby or Pro Trial plans. Check the current Vercel
plan before choosing an option.

## Local checks

```powershell
# Normalize a built-in sample and write it to the JSONL path
python collector\ingest_vercel_logs.py --sample

# Preview without writing
python collector\ingest_vercel_logs.py --sample --dry-run

# Normalize a saved Drain payload (JSON array or NDJSON)
python collector\ingest_vercel_logs.py --file .\vercel-drain.json

# Also push straight to the ingest API instead of relying on Fluent Bit
python collector\ingest_vercel_logs.py --file .\vercel-drain.json --post
```

## S3 drain poller

```powershell
$env:AWS_REGION = "us-east-1"
$env:VERCEL_DRAIN_BUCKET = "my-vercel-logs"
$env:VERCEL_DRAIN_PREFIX = "vercel/"
python collector\ingest_vercel_logs.py --s3 --interval 60
```

Use an IAM principal with `s3:ListBucket` on the bucket and `s3:GetObject` on
`arn:aws:s3:::my-vercel-logs/vercel/*`. Give Vercel a separate principal that
can only `s3:PutObject`. The checkpoint lives in
`collector/data/vercel-drain-state.json`.

## HTTP drain receiver

```powershell
$env:VERCEL_DRAIN_SECRET = "<drain signature secret>"
python collector\ingest_vercel_logs.py --serve --host 127.0.0.1 --port 8099
```

Vercel signs each delivery with `x-vercel-signature`, an HMAC-SHA1 hex digest of
the raw body using the drain secret. The receiver rejects unsigned or mismatched
requests. Vercel custom endpoints must be HTTPS, so terminate TLS in front of
the listener (for example a tunnel or reverse proxy). Never expose the listener
directly.

For a local test only:

```powershell
python collector\ingest_vercel_logs.py --serve --allow-unsigned
```

## Field mapping

| CyberCore field | Vercel field |
| --- | --- |
| `src_ip` | `proxy.clientIp` |
| `http_method` | `proxy.method` |
| `url` | `proxy.path` |
| `http_status` | `proxy.statusCode` |
| `user_agent` | `proxy.userAgent[0]` |
| `referer` | `proxy.referer` |
| `bytes_out` | `proxy.responseByteSize` |
| `vercel.waf_action` | `proxy.wafAction` |
| `vercel.waf_rule_id` | `proxy.wafRuleId` |
| `vercel.project_id` / `deployment_id` / `environment` | `projectId` / `deploymentId` / `environment` |

## Detection notes

- Include the `static` and `lambda` sources in the drain so ordinary requests
  are visible, not only firewall denials.
- Keep Vercel IP visibility enabled
  (Team Settings > Security & Privacy) or `proxy.clientIp` will be absent.
- Use sampling only if volume is a problem; sampling hides low-and-slow scans.
- Retention: these logs contain client IPs and user agents. Keep the existing
  lab retention policy and do not publish the JSONL outside the host.
