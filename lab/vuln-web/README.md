# Lab web target (authorized use only)

A deliberately vulnerable, synthetic web app for local practice and watching
requests land in the MATEKK CyberCore detection pipeline.

- No real users, credentials, or data. All content is fake.
- Python 3 standard library only; no pip install required.
- Every request is appended as JSONL to `collector/data/web-access-lab.jsonl`.
- The running Fluent Bit Windows collector already tails `web-access-*.jsonl`,
  labels it `source_type=web_server`, and ships it to `/api/events/fluent-bit`.

Do not expose this app to the internet or an untrusted network. By default, it
is reachable only from the host; use an isolated host-only/private network only
if you deliberately reconfigure its exposure.

## Docker / local-only exposure

The Docker port is published on `127.0.0.1:8088` only, so the app is reachable
from the host at `http://127.0.0.1:8088` and is not published to the LAN or
internet. The container listens on its internal interface for Docker's port
forwarding. No firewall rule or tunnel is needed for local use.

## Start

On the Windows host, from the repository root:

```powershell
python lab/vuln-web/app.py --port 8088
```

By default it binds to `127.0.0.1` and is reachable only from this host. Do not
override `--host` or `LAB_WEB_HOST` to `0.0.0.0` unless you intentionally want
to expose the vulnerable app on every host interface.

```powershell
python lab/vuln-web/app.py --host 127.0.0.1 --port 8088
```

The host-side Docker binding is also loopback-only. A VM or other device
cannot connect through that published port; keep the target local unless you
deliberately change the exposure configuration.

Useful options: `--host`, `--port`, `--log`, `--hostname`,
`--trust-proxy-headers`. Environment equivalents: `LAB_WEB_HOST`,
`LAB_WEB_PORT`, `LAB_WEB_LOG`, `LAB_WEB_HOSTNAME`,
`LAB_WEB_TRUST_PROXY_HEADERS`.

Stop with `Ctrl+C`.

## What is intentionally weak

| Area | Behaviour |
| --- | --- |
| Login | Real SQLite query built by string concatenation (`SQL injection`). Form and JSON bodies, URLs, and cookies are logged and normalized so rule `5214` can detect injection payloads. |
| Credentials | Simple passwords: `admin` / `admin123`, `analyst` / `password123`, `guest` / `guest`. |
| `/admin` | Protected by a session cookie, but bypassable through the login flaw. |
| `/search?q=` | Reflects input without escaping (`reflected XSS`). |
| Sensitive paths | `/robots.txt`, `/.env`, `/wp-login.php`, `/server-status` return synthetic content. |
| Everything else | Generic 404 so wordlist/ffuf bursts generate realistic not-found telemetry. |

Example SQL injection payload: username `' OR 1=1 -- ` (with a trailing space),
any password. It comments out the password check and signs in as `admin`.

## Kali examples

Replace `<HOST_IP>` with the Windows host address on the lab network.

```bash
# Basic reachability and reconnaissance
curl -i http://<HOST_IP>:8088/
curl -i http://<HOST_IP>:8088/robots.txt
curl -i http://<HOST_IP>:8088/.env
curl -i http://<HOST_IP>:8088/server-status

# SQL injection login bypass
curl -i -X POST \
  --data-urlencode "username=' OR 1=1 -- " \
  --data-urlencode "password=anything" \
  http://<HOST_IP>:8088/login

# Reflected XSS
curl -i "http://<HOST_IP>:8088/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

# Encoded SQL injection payloads (rule 5214 decodes before matching)
curl -s -X POST -d "username=%2527%2520OR%25201%253D1&password=x" \
  http://<HOST_IP>:8088/login
curl -s "http://<HOST_IP>:8088/search?q=%27%20UNION%20SELECT%201%2C2%20--"

# JSON body, cookie, unicode escape, HTML entity, and embedded encodings
curl -s -X POST -H "Content-Type: application/json" \
  --data-raw '{"username":"admin'\'' --","password":"x"}' \
  http://<HOST_IP>:8088/api/login
curl -s -H 'Cookie: lab_session=admin%27%20--' http://<HOST_IP>:8088/admin
curl -s -H 'Cookie: lab_session=admin\u0027%20--' http://<HOST_IP>:8088/admin
curl -s -H 'Cookie: lab_session=admin&#39; --' http://<HOST_IP>:8088/admin
curl -s -X POST -H "Content-Type: application/json" \
  --data-raw '{"note":"YWRtaW4nIC0t"}' http://<HOST_IP>:8088/api/login
curl -s "http://<HOST_IP>:8088/search?q=61646d696e27202d2d"

# Scanner user agent (rule 5201)
curl -A "nikto/2.1.6" http://<HOST_IP>:8088/wp-login.php

# Wordlist burst (rule 5202)
ffuf -u http://<HOST_IP>:8088/FUZZ \
  -w /usr/share/wordlists/dirb/common.txt -mc all -t 5

# Sensitive/organization path burst (rules 5205, 5206, 5208)
for p in about team careers contact locations offices partners suppliers leadership; do
  curl -s -o /dev/null "http://<HOST_IP>:8088/$p"
done
for p in server-status server-info version phpinfo.php actuator/env api/v1/info; do
  curl -s -o /dev/null "http://<HOST_IP>:8088/$p"
done
```

`nikto -h http://<HOST_IP>:8088` and `sqlmap -u http://<HOST_IP>:8088/login
--data "username=admin&password=admin123"` also work against this target. Keep
them pointed only at the lab host.

## Verify detection wiring

1. Confirm the local log is being written:

   ```powershell
   Get-Content collector\data\web-access-lab.jsonl -Tail 5
   ```

2. Confirm the collector is still running and delivering (PID may differ):

   ```powershell
   Get-Process fluent-bit | Select-Object Id,StartTime
   Get-Content C:\Users\Bryan\AppData\Local\Temp\opencode\fluent-bit-elevated2.log -Tail 20
   ```

3. Check retained normalized events directly. The `/api/events/normalized`
   endpoint caps at 500 records and firewall traffic can crowd out web events,
   so this database query is the reliable check:

   ```powershell
   docker compose exec -T postgres psql -U matekk -d cybercore -c `
     "SELECT event_time, normalized_event->>'src_ip' AS src_ip, `
     normalized_event->>'url' AS url, `
     normalized_event->>'http_status' AS status `
     FROM ingested_events WHERE source_type='web_server' `
     ORDER BY event_time DESC LIMIT 5;"
   ```

   During this smoke test, all 12 requests were present as `web_server` events
   with the expected URLs and status codes. The `agent_id`/`hostname` shown is
   the collector host (`TAPSILOG`), while `remote_addr` in the raw log is the
   attacking client address.

4. In the UI, open **Alerts** and **Search (SIEM)**. Web rules to look for
   include `5201` (scanner user agent / sensitive path), `5202` (404 burst),
   `5205` (sensitive path burst), `5206` (host info endpoints), `5208`
   (organization pages), `5213` (10+ login failures from one client in
   five minutes), and `5214` (SQL injection syntax in request bodies, URLs, and
   cookies). Rule `5214` inspects `HttpRequestBodyNormalized`, `URLNormalized`,
   and `CookieNormalized`. Those fields combine raw values with decoded variants
   from repeated URL decoding, HTML entity unescaping, unicode escapes, and
   full or embedded base64/hex decoding. Rules evaluate as events arrive; older
   events are not retroactively re-evaluated after a rule is added.

5. Confirm the alert carries the attacking device's IP, not loopback:

   ```powershell
   docker compose exec -T postgres psql -U matekk -d cybercore -c `
     "SELECT id, ts, rule_id, source_ip FROM alerts WHERE rule_id IN (5213,5214) ORDER BY id DESC LIMIT 5;"
   ```

   When intentionally configured for an isolated VM, `source_ip` should be the
   Kali VM address, matching `remote_addr` in the raw log.

With the default loopback binding, requests from this host are logged as
`127.0.0.1`. Access from a VM is unavailable unless exposure is deliberately
reconfigured for an isolated lab network.

Fluent Bit uses a tail database, so events written before the collector starts
are still read from the head of a new file. If you rotate or rename the file,
restart the collector so it registers the new path.
