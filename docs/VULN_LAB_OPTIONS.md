# Vulnerable Lab Options (besides OWASP Juice Shop)

This system (MATEKK CyberCore) can ingest telemetry from several source types. What "connects" depends on the signal you want to detect: web requests, network scans/IDS alerts, or host endpoint events.

## Built-in (already in this repo)

- `lab/vuln-web/` — a small deliberately vulnerable web target. It writes JSONL to `collector/data/web-access-lab.jsonl`, and Fluent Bit tails `collector/data/web-access-*.jsonl` as `source_type=web_server` (see `collector/fluent-bit*.yaml`). This is the easiest local web-lab path.
- `collector/data/web-access-juice.jsonl` already exists, showing the same file-tail pattern used for Juice Shop.

## Web app vuln labs (alternatives to Juice Shop)

Good for web detection rules (e.g. 5201 scanner/probe, 5202 404 burst, 5205 sensitive path burst, 5206 host info endpoints, 5208 organization pages, 5213 login failures, 5214 SQLi syntax).

Examples:

- DVWA (Damn Vulnerable Web Application) — ready-to-run setup in `lab/dvwa/` (Docker + log bridge to `collector/data/web-access-dvwa.jsonl`)
- OWASP Mutillidae II
- bWAPP
- WebGoat / WebWolf
- crAPI (API-focused)
- VAmPI (vulnerable API)
- DVGA (Damn Vulnerable GraphQL Application)
- Vulnerable WordPress/PHP app

**How to connect:** run the app in an isolated lab, then export/convert its HTTP access/request logs into the JSONL record shape used by `lab/vuln-web/app.py` and write them as `collector/data/web-access-<name>.jsonl`. Fluent Bit already tails `web-access-*.jsonl`, so no collector config change is needed. `collector/ingest_vercel_logs.py` is a small example of converting an external log source into `web_server` JSONL.

Minimum useful fields per JSONL line:

```json
{"timestamp":"2026-01-01T00:00:00Z","source":"web_server","source_type":"web_server","hostname":"DVWA-LAB","remote_addr":"10.0.0.5","request":"GET /login.php HTTP/1.1","url":"/login.php","http_status":200,"user_agent":"Mozilla/5.0","message":"dvwa GET /login.php returned 200"}
```

## Network / scan targets

Good for firewall/NDR rules (e.g. 5209/5210 firewall scan correlations, 5211 WFP blocked-port scan, 5212 Suricata network-scan alert) and recon telemetry.

Examples:

- Metasploitable 2 / 3
- Disposable vulnerable Windows or Linux VMs
- Any isolated target scanned from Kali

**How to connect:** feed the sensor/host telemetry, not the app itself.

- Suricata EVE or Zeek logs (`suricata_alert` / `suricata_flow` / `zeek`) via the collector's sensor inputs.
- Windows Firewall/WFP/Sysmon events through Fluent Bit.
- The sensor must see the traffic (mirrored/SPAN) or the target must emit firewall/WFP logs; scans against other unmonitored LAN devices will not be visible.

## Host / endpoint labs

Good for Sysmon, Windows Security, auditd, process, and file-integrity detections.

Examples:

- Disposable Windows VM with Sysmon + the Windows Fluent Bit collector.
- Disposable Linux VM with auditd/auth/syslog collection.

**How to connect:** use the repo's collector profiles (`collector/`) and the Windows setup guide (`docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md`). For controlled, labeled validation (not live exploitation), use `backend/lab/` to replay normalized events into `/api/events` and measure detections; follow `backend/lab/README.md`.

## Direct / custom integration

Any custom vulnerable app or script can send normalized events directly:

- `POST /api/events` with `X-API-Key` matching `SIEM_KEY` (agent batch format).
- `POST /api/events/fluent-bit` with `X-API-Key`, `agent-id`, and `hostname`.

See `backend-guide.md` for ingestion details.

## Safety notes

- Keep lab targets loopback/host-only or on an isolated host-only/private network.
- Do not expose vulnerable apps to the internet or an untrusted network.
- Do not mix synthetic/lab data into production dashboards or metrics without clear labeling.
- Use only authorized, disposable targets and snapshots for destructive tests.
