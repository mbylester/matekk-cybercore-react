"""Microsoft 365 & Entra ID audit log poller for MATEKK CyberCore.

Polls Office 365 Management Activity API (Exchange, SharePoint, AzureActiveDirectory)
and Microsoft Graph signIn/audit logs, then forwards normalized JSON events to
CyberCore's /api/events/fluent-bit ingestion endpoint.

Use --sample to replay built-in sample M365/Entra events without a live tenant.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from state_store import load_state, save_state

SAMPLE_EVENTS = [
    {
        "Operation": "New-InboxRule",
        "Workload": "Exchange",
        "UserId": "compromised.user@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "Parameters": [{"Name": "ForwardTo", "Value": "exfil@evil.example"}, {"Name": "DeleteMessage", "Value": "True"}],
    },
    {
        "Operation": "MailItemsAccessed",
        "Workload": "Exchange",
        "UserId": "compromised.user@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "AppId": "00000002-0000-0ff1-ce00-000000000000",
        "OperationProperties": [{"Name": "MailAccessType", "Value": "Bind"}, {"Name": "IsThrottled", "Value": "False"}],
    },
    {
        "Operation": "FileSyncDownloadedFull",
        "Workload": "SharePoint",
        "UserId": "compromised.user@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "ObjectId": "https://contoso.sharepoint.com/sites/Finance/Shared Documents/Q4_Payroll.xlsx",
    },
    {
        "Operation": "Add-MailboxPermission",
        "Workload": "Exchange",
        "UserId": "admin@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "Parameters": [{"Name": "AccessRights", "Value": "FullAccess"}, {"Name": "User", "Value": "attacker@contoso.onmicrosoft.com"}],
    },
    {
        "Operation": "Add registered owner to device",
        "Workload": "AzureActiveDirectory",
        "UserId": "compromised.user@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "Target": [{"ID": "rogue-device-01", "Type": 0}],
    },
    {
        "Operation": "Set-MsolDomainFederationSettings",
        "Workload": "AzureActiveDirectory",
        "UserId": "admin@contoso.onmicrosoft.com",
        "ClientIP": "198.51.100.24",
        "ModifiedProperties": [{"Name": "SigningCertificate", "NewValue": "MIIBIjANBgkqhki..."}],
    },
]


def _load_dotenv_into_env() -> None:
    env_path = Path(__file__).resolve().parents[1] / "backend" / ".env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _get_oauth_token(tenant_id: str, client_id: str, client_secret: str, scope: str) -> str:
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": scope,
        }
    ).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))["access_token"]


def _fetch_o365_content(
    tenant_id: str,
    token: str,
    content_type: str,
    start: str,
    end: str,
    seen_uris: list[str],
) -> tuple[list[dict], list[str]]:
    base = f"https://manage.office.com/api/v1.0/{tenant_id}/activity/feed/subscriptions/content"
    url = f"{base}?contentType={urllib.parse.quote(content_type)}&startTime={start}&endTime={end}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        blobs = json.loads(resp.read().decode("utf-8"))
    records: list[dict] = []
    seen = set(seen_uris)
    for blob in blobs:
        uri = blob.get("contentUri")
        if not isinstance(uri, str) or not uri:
            continue
        digest = hashlib.sha256(uri.encode("utf-8")).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        seen_uris.append(digest)
        breq = urllib.request.Request(uri, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(breq, timeout=20) as bresp:
            items = json.loads(bresp.read().decode("utf-8"))
            if isinstance(items, list):
                records.extend(items)
    return records, seen_uris


def _to_cybercore_event(record: dict) -> dict:
    op = record.get("Operation") or record.get("activityDisplayName") or "M365Audit"
    workload = record.get("Workload") or "AzureActiveDirectory"
    user = record.get("UserId") or record.get("userPrincipalName") or "unknown"
    src_ip = record.get("ClientIP") or record.get("ipAddress") or ""
    summary = f"m365 workload={workload} operation={op} user={user} src_ip={src_ip} raw={json.dumps(record, separators=(',', ':'))}"
    event_uid = record.get("Id")
    return {
        **({"matekk_event_uid": f"m365:{event_uid}"} if event_uid else {}),
        "timestamp": record.get("creationTime") or record.get("date") or time.time(),
        "source": "log",
        "source_type": "m365_audit",
        "platform": "generic",
        "channel": "m365-audit",
        "hostname": f"m365-{str(workload).lower()}",
        "user": str(user),
        "src_ip": str(src_ip),
        "log": summary,
    }


def _post_to_cybercore(events: list[dict], host: str, port: str, api_key: str) -> None:
    if not events:
        return
    url = f"http://{host}:{port}/api/events/fluent-bit"
    payload = json.dumps(events).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "agent-id": "m365-audit-poller",
            "hostname": "m365-tenant",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"Shipped {len(events)} M365/Entra events -> HTTP {resp.status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Poll M365/Entra audit logs into MATEKK CyberCore")
    parser.add_argument("--sample", action="store_true", help="Replay built-in sample M365/Entra events")
    parser.add_argument("--minutes", type=int, default=15, help="Lookback window in minutes for live polling")
    parser.add_argument("--state-file", type=Path, help="Durable content checkpoint path")
    args = parser.parse_args()

    _load_dotenv_into_env()
    siem_host = os.getenv("SIEM_HOST", "127.0.0.1")
    siem_port = os.getenv("SIEM_PORT", "8000")
    siem_key = os.getenv("SIEM_KEY", "")
    if not siem_key:
        raise SystemExit("SIEM_KEY is required (set in env or backend/.env)")

    if args.sample:
        events = [_to_cybercore_event(item) for item in SAMPLE_EVENTS]
        _post_to_cybercore(events, siem_host, siem_port, siem_key)
        return

    tenant_id = os.getenv("M365_TENANT_ID", "")
    client_id = os.getenv("M365_CLIENT_ID", "")
    client_secret = os.getenv("M365_CLIENT_SECRET", "")
    if not (tenant_id and client_id and client_secret):
        raise SystemExit("Set M365_TENANT_ID, M365_CLIENT_ID, and M365_CLIENT_SECRET in backend/.env (or run with --sample).")

    if args.minutes < 1:
        parser.error("--minutes must be positive")

    state_path = args.state_file or Path(
        os.getenv(
            "M365_STATE_FILE",
            Path(__file__).resolve().parent / "data" / "m365-audit-state.json",
        )
    )
    state = load_state(state_path)
    seen_uris = state.get("seen_content_uris", [])
    if not isinstance(seen_uris, list) or not all(
        isinstance(item, str) for item in seen_uris
    ):
        raise RuntimeError(f"{state_path}: seen_content_uris must be a string list")

    token = _get_oauth_token(tenant_id, client_id, client_secret, "https://manage.office.com/.default")
    now = datetime.now(timezone.utc)
    previous_end = state.get("window_end")
    if isinstance(previous_end, str):
        try:
            start = datetime.strptime(previous_end, "%Y-%m-%dT%H:%M:%S").replace(
                tzinfo=timezone.utc
            ) - timedelta(minutes=2)
        except ValueError:
            start = now - timedelta(minutes=args.minutes)
    else:
        start = now - timedelta(minutes=args.minutes)
    end = now
    start_text = start.strftime("%Y-%m-%dT%H:%M:%S")
    end_text = end.strftime("%Y-%m-%dT%H:%M:%S")

    records: list[dict] = []
    for ctype in ("Audit.Exchange", "Audit.SharePoint", "Audit.AzureActiveDirectory"):
        batch, seen_uris = _fetch_o365_content(
            tenant_id, token, ctype, start_text, end_text, seen_uris
        )
        records.extend(batch)
    _post_to_cybercore([_to_cybercore_event(r) for r in records], siem_host, siem_port, siem_key)
    save_state(state_path, {
        **state,
        "window_end": end_text,
        "seen_content_uris": seen_uris[-5000:],
    })


if __name__ == "__main__":
    main()
