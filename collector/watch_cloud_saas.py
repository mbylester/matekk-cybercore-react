#!/usr/bin/env python3
"""Cloud & SaaS Audit Log Forwarder for CyberCore.

Collects detections from:
  - AWS CloudTrail / Azure Activity / GCP Cloud Audit JSON logs (discovery, persistence, execution, lateral movement, defense evasion)
  - SaaS Audit logs (Confluence bulk export, GitHub repo clone bursts, forged SAML/OIDC web credentials)

Use ``--sample`` to emit deterministic offline test events covering all 19 Cloud & SaaS techniques.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")

CLOUD_ACTION_TAGS: dict[str, tuple[str, str]] = {
    "ListGroups": ("T1069.003", "action=ListGroups"),
    "ListUsers": ("T1087.004", "action=ListUsers"),
    "DescribeRegions": ("T1526", "action=DescribeRegions"),
    "DescribeInstances": ("T1580", "action=DescribeInstances"),
    "ListObjects": ("T1619", "action=ListObjects"),
    "CreateAccessKey": ("T1098.001", "action=CreateAccessKey"),
    "AttachUserPolicy": ("T1098.003", "action=AttachUserPolicy"),
    "CreateUser": ("T1136.003", "action=CreateUser"),
    "InvokeFunction": ("T1648", "action=InvokeFunction"),
    "SendCommand": ("T1651", "action=SendCommand"),
    "StartSession": ("T1021.007", "action=StartSession"),
    "SendSSHPublicKey": ("T1021.008", "action=SendSSHPublicKey"),
    "AssumeRole": ("T1548.005", "action=AssumeRole"),
    "CreateSnapshot": ("T1578.001", "action=CreateSnapshot"),
    "RunInstances": ("T1578.002", "action=RunInstances"),
    "TerminateInstances": ("T1578.003", "action=TerminateInstances"),
    "RestoreFromSnapshot": ("T1578.004", "action=RestoreFromSnapshot"),
    "ModifyInstanceAttribute": ("T1578.005", "action=ModifyInstanceAttribute"),
}


def parse_cloud_audit_line(line: str, hostname: str = "cloud-collector") -> dict[str, Any] | None:
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None

    event_name = str(obj.get("eventName") or obj.get("operationName") or obj.get("action") or "")
    actor = str(obj.get("userIdentity", {}).get("arn") or obj.get("actor") or "unknown")
    region = str(obj.get("awsRegion") or obj.get("region") or "us-east-1")
    src_ip = str(obj.get("sourceIPAddress") or obj.get("src_ip") or "198.51.100.10")

    if event_name in CLOUD_ACTION_TAGS:
        _, tag = CLOUD_ACTION_TAGS[event_name]
        msg = f"CLOUD_AUDIT_ALERT {tag} actor={actor} region={region} src_ip={src_ip}"
    elif obj.get("unused_region"):
        msg = f"CLOUD_AUDIT_ALERT unused_region=true actor={actor} region={region} src_ip={src_ip}"
    elif obj.get("console_dashboard_access"):
        msg = f"CLOUD_AUDIT_ALERT console_dashboard_access=true actor={actor} region={region} src_ip={src_ip}"
    elif obj.get("api_automation_burst"):
        msg = f"CLOUD_AUDIT_ALERT api_automation_burst=true actor={actor} region={region} src_ip={src_ip}"
    elif obj.get("app") == "confluence" and obj.get("bulk_export"):
        msg = f"SAAS_AUDIT_ALERT app=confluence bulk_export=true actor={actor} src_ip={src_ip}"
    elif obj.get("app") == "github" and obj.get("repo_clone_burst"):
        msg = f"SAAS_AUDIT_ALERT app=github repo_clone_burst=true actor={actor} src_ip={src_ip}"
    elif obj.get("forged_saml_assertion"):
        msg = f"SAAS_AUDIT_ALERT forged_saml_assertion=true actor={actor} src_ip={src_ip}"
    elif obj.get("modify_compute_infra"):
        msg = f"CLOUD_AUDIT_ALERT modify_compute_infra=true actor={actor} region={region} src_ip={src_ip}"
    elif obj.get("cookie_replay"):
        msg = f"SAAS_AUDIT_ALERT cookie_replay=true actor={actor} src_ip={src_ip}"
    elif obj.get("spoof_security_alert"):
        msg = f"CLOUD_AUDIT_ALERT spoof_security_alert=true actor={actor} region={region} src_ip={src_ip}"
    else:
        return None

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname,
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "src_ip": src_ip,
        "log": msg,
    }


def sample_events() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc).isoformat()
    host = socket.gethostname()
    messages = [
        "CLOUD_AUDIT_ALERT action=ListGroups actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.51",
        "CLOUD_AUDIT_ALERT action=ListUsers actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.51",
        "CLOUD_AUDIT_ALERT action=DescribeRegions actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.51",
        "CLOUD_AUDIT_ALERT console_dashboard_access=true actor=aad-user@corp.local src_ip=198.51.100.52",
        "CLOUD_AUDIT_ALERT action=DescribeInstances actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.51",
        "CLOUD_AUDIT_ALERT action=ListObjects bucket=finance-backups actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.51",
        "CLOUD_AUDIT_ALERT action=CreateAccessKey target_user=backup-svc src_ip=198.51.100.53",
        "CLOUD_AUDIT_ALERT action=AttachUserPolicy policy=AdministratorAccess src_ip=198.51.100.53",
        "CLOUD_AUDIT_ALERT action=CreateUser username=shadow-admin src_ip=198.51.100.53",
        "CLOUD_AUDIT_ALERT api_automation_burst=true calls_per_min=420 actor=automation-bot src_ip=198.51.100.54",
        "CLOUD_AUDIT_ALERT action=InvokeFunction function=billing-sync-lambda src_ip=198.51.100.54",
        "CLOUD_AUDIT_ALERT action=SendCommand document=AWS-RunShellScript instance=i-0a1b2c3d src_ip=198.51.100.53",
        "CLOUD_AUDIT_ALERT action=StartSession target=i-0a1b2c3d src_ip=198.51.100.55",
        "CLOUD_AUDIT_ALERT action=SendSSHPublicKey instance=i-0a1b2c3d os_user=ubuntu src_ip=198.51.100.55",
        "CLOUD_AUDIT_ALERT unused_region=true region=ap-southeast-4 actor=arn:aws:iam::123456789012:user/audit src_ip=198.51.100.56",
        "CLOUD_AUDIT_ALERT action=AssumeRole role=OrgAdminRole duration_sec=3600 src_ip=198.51.100.56",
        "SAAS_AUDIT_ALERT app=confluence bulk_export=true space=SECOPS actor=jdoe@corp.local src_ip=198.51.100.57",
        "SAAS_AUDIT_ALERT app=github repo_clone_burst=true count=34 actor=deploy-token src_ip=198.51.100.58",
        "SAAS_AUDIT_ALERT forged_saml_assertion=true issuer=sts.corp.local actor=admin@corp.local src_ip=198.51.100.59",
        "CLOUD_AUDIT_ALERT modify_compute_infra=true resource=ec2-prod actor=unknown-admin src_ip=198.51.100.60",
        "CLOUD_AUDIT_ALERT action=CreateSnapshot volume=vol-0123abcd src_ip=198.51.100.60",
        "CLOUD_AUDIT_ALERT action=RunInstances image=ami-rogue-01 count=4 src_ip=198.51.100.60",
        "CLOUD_AUDIT_ALERT action=TerminateInstances instance=i-prod-db01 src_ip=198.51.100.60",
        "CLOUD_AUDIT_ALERT action=RestoreFromSnapshot snapshot=snap-0999 src_ip=198.51.100.60",
        "CLOUD_AUDIT_ALERT action=ModifyInstanceAttribute disableApiTermination=false src_ip=198.51.100.60",
        "SAAS_AUDIT_ALERT cookie_replay=true session_id=sess-9981 src_ip=198.51.100.61",
        "CLOUD_AUDIT_ALERT spoof_security_alert=true detector=guardduty-suppressed src_ip=198.51.100.61",
    ]
    return [
        {
            "timestamp": now,
            "hostname": host,
            "source": "firewall",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "firewall",
            "src_ip": "198.51.100.51",
            "log": m,
        }
        for m in messages
    ]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 204
    body = json.dumps(events).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "agent-id": f"cloud-saas-watcher-{socket.gethostname()}",
        "hostname": socket.gethostname(),
    }
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status)


def poll_jsonl_file(path: Path, offset: int, hostname: str) -> tuple[list[dict[str, Any]], int]:
    if not path.exists():
        return [], offset
    size = path.stat().st_size
    if size < offset:
        offset = 0
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        f.seek(offset)
        for line in f:
            ev = parse_cloud_audit_line(line, hostname=hostname)
            if ev:
                events.append(ev)
        new_offset = f.tell()
    return events, new_offset


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward Cloud & SaaS audit alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--log-file", default="/var/log/cloud-audit.jsonl", help="JSONL file to tail.")
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample Cloud/SaaS events -> HTTP {status}")
        return 0

    host = socket.gethostname()
    log_path = Path(args.log_file)
    offset = 0
    while True:
        events, offset = poll_jsonl_file(log_path, offset, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} Cloud/SaaS alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(3, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
