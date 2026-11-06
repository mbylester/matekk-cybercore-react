# Phase 5 — Threat-intelligence enrichment

## Architecture and data flow

Event enrichment is local-first. The detection pipeline extracts canonical IP,
domain, URL, and file-hash indicators from structured fields and event text,
then matches only against active indicators stored in PostgreSQL. Event
processing never sends observed indicators to a provider. Exact indicator
matches are cached for up to 60 seconds (bounded to 100,000 cache entries and
shortened to the earliest matching expiry).

Feed synchronization upserts indicators with source, confidence, tags,
timestamps, and expiry. Expired indicators are removed by the daily retention
job. Feed refreshes do not block or otherwise modify endpoints. A local match
can create rule `9301` and enrich an existing alert; alert confidence is a
bounded `low`/`medium`/`high` label derived from the best source score.

## Feed configuration

Set `THREAT_INTEL_FEEDS` to a JSON array in the backend environment. Example:

```json
[
  {
    "id": "otx-community",
    "name": "OTX community pulses",
    "format": "otx_json",
    "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
    "token_env": "OTX_API_KEY",
    "confidence": 70,
    "expiry_hours": 720,
    "enabled": true
  },
  {
    "id": "urlhaus",
    "name": "URLhaus recent URLs",
    "format": "urlhaus_csv",
    "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
    "confidence": 80,
    "expiry_hours": 168
  }
]
```

Supported formats are `normalized_json`, `otx_json`, `urlhaus_csv`,
`feodo_csv`, `malwarebazaar_json`, `misp_json`, and operator-managed
`plain_text` files. MISP and MalwareBazaar use POST requests; OTX,
MalwareBazaar, and MISP credentials are read from named environment variables.
Feed URLs must use HTTPS and cannot embed credentials or directly target
localhost/non-public IP addresses. Redirects are disabled.

Configuration is bounded to 20 feeds, 10 MiB per response, and 10,000
indicators per sync. Indicator expiry must be no more than 365 days. Feed sync
is explicit via `POST /api/threat-intel/feeds/{feed_id}/sync`; the backend
rate-limits each feed to one attempt per minute and audits both success and
failure. `GET /api/threat-intel/feeds` exposes feed state without exposing feed
URLs or credentials. `GET`/`POST /api/threat-intel/indicators` lists and adds
local analyst-managed indicators.

## AbuseIPDB privacy and audit

The manual `POST /api/threat-intel/abuseipdb` endpoint accepts only public,
globally routable IP addresses. Private, reserved, loopback, link-local,
multicast, and documentation-range addresses are rejected before any provider
request. No domain, URL, hash, or event payload is sent to AbuseIPDB.

Successful results are cached for 24 hours and stored as local indicators when
the provider score is positive. Each uncached external request and result is
audited with the analyst identity; result evidence is restricted to selected
public reputation fields. Requests are limited to 10 per minute per analyst
within a backend process. In a multi-worker deployment, this in-memory limit
is per worker, not a fleet-wide quota.

## SOAR safety

Threat-intelligence feeds and matches never directly block an IP or isolate a
host. A match may create an alert and enter the existing alert-triggered SOAR
workflow path; destructive response steps remain behind the current explicit
approval and safety controls. Synthetic events can match the shared local
indicator store, but their alerts and SOAR executions remain marked synthetic
and are forced into dry-run behavior.

## Validation and limitations

`backend/tests/test_threat_intel.py` covers canonicalization, parsing,
PostgreSQL-backed matching behavior, local caching, feed sync/audit, public-IP
privacy gates, AbuseIPDB caching/rate limits, alert enrichment, and synthetic
isolation. Provider access is mocked in tests; no live feed lookup is required.

Run the focused checks from `backend`:

```powershell
python -m pytest -p no:cacheprovider tests/test_threat_intel.py tests/test_integrations.py tests/test_database.py
```

Feed sync is operator-triggered; scheduled refresh, provider-specific feed
health metrics, and deployment-wide request quotas are not claimed here.
