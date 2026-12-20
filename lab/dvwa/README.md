# DVWA lab target (authorized use only)

DVWA (Damn Vulnerable Web Application) as an isolated local web lab for MATEKK CyberCore. Use it to generate realistic vulnerable-web traffic (SQLi, login brute force, command injection, file inclusion, XSS, etc.) and verify detections in Alerts/Search.

- Do not expose this lab to the internet or an untrusted network.
- DVWA is intentionally vulnerable. Run it only on a trusted, isolated host/network.
- The Docker port is published on `127.0.0.1:8089` only.

## Prerequisites

- Docker Desktop / Docker Compose
- Python 3.10+ (for the log bridge)
- CyberCore backend + Fluent Bit collector running (see root `README.md` and `docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md`)

## Start DVWA

From the repository root:

```powershell
docker compose -f lab/dvwa/docker-compose.yml up -d
```

Open http://127.0.0.1:8089.

First-time setup:

1. Log in with the default DVWA credentials `admin` / `password`.
2. Open **Create / Reset Database** (`/setup.php`) and click **Create / Reset Database**.
3. Log in again if redirected.

The default security level is `low` (set in `lab/dvwa/docker-compose.yml`). You can change it in the DVWA UI (**DVWA Security**) to practice different detection difficulty.

## Connect DVWA to CyberCore

DVWA's Apache access log is converted into CyberCore `web_server` JSONL. Fluent Bit already tails `collector/data/web-access-*.jsonl`, so no collector config change is needed.

Run the bridge in a separate terminal (keep it running while testing):

```powershell
python lab/dvwa/ingest_apache_access.py --docker-container matekk-dvwa
```

Useful options:

```powershell
# Include existing access-log lines already in the container
python lab/dvwa/ingest_apache_access.py --docker-container matekk-dvwa --from-start

# Use a local Apache access.log file instead of docker exec
python lab/dvwa/ingest_apache_access.py --log lab/dvwa/logs/access.log

# Write to a custom output path
python lab/dvwa/ingest_apache_access.py --docker-container matekk-dvwa --output collector/data/web-access-dvwa.jsonl
```

The bridge writes `collector/data/web-access-dvwa.jsonl` (default). Each line contains the fields CyberCore normalizes for web detections (`source_type=web_server`, `remote_addr/src_ip`, `url`, `http_status`, `user_agent`, etc.).

## Verify ingestion

1. Confirm JSONL is being written:

   ```powershell
   Get-Content collector\data\web-access-dvwa.jsonl -Tail 5
   ```

2. Confirm events landed in CyberCore (requires backend running):

   ```powershell
   docker compose exec -T postgres psql -U matekk -d cybercore -c `
     "SELECT event_time, normalized_event->>'src_ip' AS src_ip, normalized_event->>'url' AS url, normalized_event->>'http_status' AS status FROM ingested_events WHERE source_type='web_server' ORDER BY event_time DESC LIMIT 10;"
   ```

3. In the UI, check **Alerts** and **Search (SIEM)**. Relevant web rules include 5201 (scanner/probe UA or sensitive path), 5202 (404 burst), 5205 (sensitive path burst), 5206 (host info endpoints), 5208 (organization pages), 5213 (login failures), and 5214 (SQL injection syntax in request data/URLs/cookies). Rules evaluate on newly ingested events.

## Example exercises (local only)

Point these at `http://127.0.0.1:8089` from the same host (or from an isolated lab VM only if you deliberately reconfigure exposure).

```powershell
# Basic crawl / sensitive paths (can trigger 5201/5202 depending on volume/pattern)
curl.exe -i http://127.0.0.1:8089/
curl.exe -i http://127.0.0.1:8089/login.php
curl.exe -i http://127.0.0.1:8089/phpinfo.php

# SQLi-style request pattern (can trigger 5214 when request is logged)
curl.exe -i "http://127.0.0.1:8089/vulnerabilities/sqli/?id=%27+OR+1%3D1+--+&Submit=Submit"
```

For DVWA pages that require a logged-in session (SQLi, XSS, command injection modules), use a browser session or an authenticated script. The Apache access log will still capture the requested URLs and status codes.

## Stop / cleanup

```powershell
# Stop log bridge: Ctrl+C in its terminal

# Stop DVWA containers
docker compose -f lab/dvwa/docker-compose.yml down

# Also remove the DVWA database volume (resets DVWA state)
docker compose -f lab/dvwa/docker-compose.yml down -v
```

## Notes

- The `ingest_apache_access.py` bridge uses `docker logs -f` in `--docker-container` mode, which works on Windows and with images that log Apache access to stdout (including `ghcr.io/digininja/dvwa`).
- If you run DVWA on a remote Linux host instead, you can use `--log /var/log/apache2/access.log` (or mount logs) and run the bridge there, then ship the resulting JSONL to the collector's `collector/data/` directory.
- Keep the DVWA container and CyberCore collector on the same trusted host/lab network boundary.
