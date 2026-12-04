# Email / phishing detection lab

This lab has two modes:

1. **Real SMTP mode** — a local SMTP receiver accepts real network mail from the
   VMware VM networks and writes real gateway telemetry.
2. **Synthetic generator mode** — appends a fixed JSONL batch for endpoint and
   M365-shaped rules that cannot be produced by the local SMTP server.

All domains, users, IPs, subjects, and attachments are fictional. Use only on
the isolated lab host/network.

---

## Real SMTP mode

### What it does

`smtp_gateway.py` is a small lab-only SMTP receiver. It:

- listens on `192.168.4.1:2525` and `192.168.62.1:2525`,
- accepts real SMTP connections from the VM networks,
- parses subject, body, recipients, URLs, and attachment filenames,
- records the **actual TCP peer IP** as `SourceIp`,
- appends one event per message to `collector/data/email-gateway-lab.jsonl`.

Fluent Bit already tails `email-gateway-*.jsonl`, so the Sigma pipeline sees the
messages as if they came from an email gateway.

It does **not** relay mail, authenticate users, store mailboxes, or contact
external DNS/MX servers.

### 1. Restrict the SMTP port to VM networks

Run from an elevated PowerShell prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File lab\email-phishing\Configure-SmtpLabFirewall.ps1
```

That creates:

- `Lab SMTP 2525 (VM only)` — allows `192.168.62.0/24` and `192.168.4.0/24`
- `Lab SMTP 2525 (Block Wi-Fi)` — blocks `192.168.254.0/24`

If UAC blocks the direct call, launch it with `Start-Process -Verb RunAs`.

### 2. Start the SMTP gateway

From the repository root:

```powershell
python lab\email-phishing\smtp_gateway.py --host 192.168.4.1 --host 192.168.62.1 --port 2525
```

Leave this terminal running. You should see:

```text
smtplab: listening on 192.168.4.1:2525, 192.168.62.1:2525
smtplab: writing events to ...\collector\data\email-gateway-lab.jsonl
```

### 3. Send real lab mail

From a VM that can reach the lab host, run the client from the repo:

```powershell
python lab\email-phishing\send_test_mail.py --host 192.168.4.1 --scenario all
```

Or from Kali/Linux:

```bash
python3 /path/to/matekk-cybercore-react/lab/email-phishing/send_test_mail.py \
  --host 192.168.4.1 \
  --scenario all
```

The client prints a `lab_run_id`. Use it for verification.

Scenarios:

| Scenario | Real message | Expected email alert |
| --- | --- | --- |
| `attachment-iso` | message with dummy `Invoice_Q4_2026.iso` attachment | `5638`, `5811` |
| `attachment-docm` | message with dummy `Policy_Update.docm` attachment | `5638`, `5811` |
| `link-lure` | body contains `https://198.51.100.60/share/Payroll_Update.iso` | no email attachment alert |
| `benign` | message with dummy `agenda.pdf` attachment | no alert |

`--scenario all` sends all four.

You can also send manually with `swaks`:

```bash
swaks \
  --server 192.168.4.1 \
  --port 2525 \
  --from bob@adversary.test \
  --to alice@contoso.test \
  --header 'X-Lab-Run-Id: smtp-mail-manual' \
  --body 'Please review attached invoice: attachment=Invoice_Q4_2026.iso'
```

### 4. Verify the real gateway events

Wait 10–15 seconds, then:

```powershell
$run = "PASTE_RUN_ID_HERE"

docker compose exec -T postgres psql -U matekk -d cybercore -c "
SELECT event_time,
       source_type,
       normalized_event->>'src_ip' AS src_ip,
       left(normalized_event->>'log', 140) AS log
FROM ingested_events
WHERE normalized_event->'raw_event'->>'lab_run_id' = '$run'
ORDER BY event_time;
"
```

For `--scenario all`, expect 4 email events. The `src_ip` should be the real VM/client IP that connected to SMTP, not a made-up value.

### 5. Verify the alerts

```powershell
docker compose exec -T postgres psql -U matekk -d cybercore -c "
SELECT id, ts, rule_id, source_ip, left(description, 70) AS description
FROM alerts
WHERE ts > now() - interval '10 minutes'
  AND rule_id IN (5638, 5811)
ORDER BY rule_id, id;
"
```

For `--scenario all`, expect:

- `5638` twice — `.iso` and `.docm`
- `5811` twice — parent rollup

The benign PDF and link-only message should not create email attachment alerts.

---

## Synthetic generator mode

Use this for endpoint and M365-shaped rules that local SMTP cannot produce.

```powershell
python lab\email-phishing\generate_events.py
```

Use `--only process`, `--only email`, or `--only m365` for one stream. The
default emits all three.

It appends:

| File | Simulated source | Purpose |
| --- | --- | --- |
| `email-gateway-lab.jsonl` | inbound email gateway | attachment and link-lure events |
| `process-lab.jsonl` | Windows endpoint process feed | Outlook click-through and local `.pst` collection |
| `m365-audit-lab.jsonl` | M365 Unified Audit | forwarding, remote mailbox read, SharePoint bulk download, delegate grant |

Expected alerts from the synthetic batch:

| Rule | Expected result |
| --- | --- |
| `5638` | alert |
| `5811` | alert |
| `5639` | alert |
| `5837` | alert |
| `5856` | alert |
| `5902` | alert |
| `5903` | alert |
| `5904` | alert |
| `5905` | alert |
| negative fixtures | no alert |

True M365 forwarding/collection telemetry requires a real test tenant. Do not
connect this lab to a production tenant.

---

## Collector wiring

`collector/fluent-bit.yaml` tails:

- `email-gateway-*.jsonl` as tag `events.email`, labelled `source_type=email`
- `process-*.jsonl` as tag `events.process`, labelled `source=process`
- `m365-audit-*.jsonl` as tag `events.m365`, labelled `source_type=m365_audit`

All tags are delivered to `/api/events/fluent-bit` by `fluent-bit-delivery.yaml`.

Rules evaluate only new events. Sending or generating a batch after the rules
are loaded is enough; older events are not retroactively re-evaluated.

---

## Keep it contained

- The SMTP receiver binds only to VMware lab interface IPs.
- Windows Firewall allows SMTP only from `192.168.62.0/24` and
  `192.168.4.0/24`, and explicitly blocks `192.168.254.0/24`.
- No external relay, DNS lookup, mailbox storage, credentials, or real tenant
  data is used.
- Do not put real mailboxes, credentials, attachments, or tenant data in these
  files.
- Keep volume low: one client run produces 4 SMTP messages.
