# CyberCore Web Lab

Loopback-only intentionally vulnerable web target connected to the CyberCore API.

## Start

```powershell
docker compose up -d --build api web-lab
```

Open `http://127.0.0.1:4180`.

## Authorized SQLi test

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:4180/search?q=%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--" -SkipHttpErrorCheck
```

An actual request matching the lab's SQLi checks sends a non-synthetic
ModSecurity-style event to `/api/events/fluent-bit`. Detection rule 6200 matches
OWASP CRS `942xxx` SQLi alerts. In this loopback-only lab, the matching query is
also executed against the local demo database and its rows are returned, so the
test demonstrates both alerting and reflected results. The response includes
`alert_forwarded`; if it is `false`, the query still runs but the API did not
accept its alert. Fixture events remain synthetic.
