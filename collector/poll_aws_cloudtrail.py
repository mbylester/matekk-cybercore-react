"""AWS CloudTrail audit log poller for MATEKK CyberCore.

Polls CloudTrail JSON.gz objects from an S3 bucket (when boto3 + AWS env vars
are configured) and forwards normalized events to CyberCore's
/api/events/fluent-bit ingestion endpoint.

Use --sample to replay built-in sample CloudTrail events without an AWS account.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import time
import urllib.request
from pathlib import Path

from state_store import load_state, save_state

SAMPLE_EVENTS = [
    {
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "userIdentity": {"type": "IAMUser", "userName": "compromised-dev"},
        "sourceIPAddress": "198.51.100.24",
        "requestParameters": {"name": "arn:aws:cloudtrail:us-east-1:111122223333:trail/prod"},
    },
    {
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucketPublicAccessBlock",
        "userIdentity": {"type": "IAMUser", "userName": "compromised-dev"},
        "sourceIPAddress": "198.51.100.24",
        "requestParameters": {"bucketName": "corp-finance-backups"},
    },
    {
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "userIdentity": {"type": "Root", "userName": "root"},
        "sourceIPAddress": "198.51.100.24",
        "additionalEventData": {"MFAUsed": "No"},
        "responseElements": {"ConsoleLogin": "Success"},
    },
    {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "ModifySnapshotAttribute",
        "userIdentity": {"type": "IAMUser", "userName": "compromised-dev"},
        "sourceIPAddress": "198.51.100.24",
        "requestParameters": {"createVolumePermission": {"add": {"items": [{"userId": "999988887777"}]}}},
    },
    {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "AuthorizeSecurityGroupIngress",
        "userIdentity": {"type": "IAMUser", "userName": "compromised-dev"},
        "sourceIPAddress": "198.51.100.24",
        "requestParameters": {"ipPermissions": {"items": [{"fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}},
    },
    {
        "eventSource": "secretsmanager.amazonaws.com",
        "eventName": "GetSecretValue",
        "userIdentity": {"type": "IAMUser", "userName": "compromised-dev"},
        "sourceIPAddress": "198.51.100.24",
        "requestParameters": {"secretId": "prod/db/master-password"},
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


def _to_cybercore_event(record: dict) -> dict:
    event_name = record.get("eventName") or "CloudTrailEvent"
    event_source = record.get("eventSource") or "aws"
    identity = record.get("userIdentity") or {}
    user_type = identity.get("type") or "Unknown"
    user_name = identity.get("userName") or identity.get("arn") or user_type
    src_ip = record.get("sourceIPAddress") or ""
    mfa = (record.get("additionalEventData") or {}).get("MFAUsed", "")
    summary = (
        f"aws cloudtrail eventSource={event_source} eventName={event_name} "
        f"userIdentity={user_type} user={user_name} MFAUsed={mfa} src_ip={src_ip} "
        f"raw={json.dumps(record, separators=(',', ':'))}"
    )
    event_uid = record.get("eventID")
    return {
        **({"matekk_event_uid": f"cloudtrail:{event_uid}"} if event_uid else {}),
        "timestamp": record.get("eventTime") or time.time(),
        "source": "log",
        "source_type": "aws_cloudtrail",
        "platform": "generic",
        "channel": "aws-cloudtrail",
        "hostname": "aws-cloudtrail",
        "user": str(user_name),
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
            "agent-id": "aws-cloudtrail-poller",
            "hostname": "aws-cloudtrail",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"Shipped {len(events)} AWS CloudTrail events -> HTTP {resp.status}")


def _fetch_s3_cloudtrail(
    bucket: str, prefix: str, max_objects: int, start_after: str = ""
) -> tuple[list[dict], str]:
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise SystemExit("boto3 is required for live S3 CloudTrail polling (or run with --sample).") from exc

    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION", "us-east-1"))
    records: list[dict] = []
    last_key = start_after
    continuation_token = None
    listed = 0
    while listed < max_objects:
        request = {
            "Bucket": bucket,
            "Prefix": prefix,
            "MaxKeys": max_objects - listed,
        }
        if continuation_token:
            request["ContinuationToken"] = continuation_token
        elif last_key:
            request["StartAfter"] = last_key
        resp = s3.list_objects_v2(**request)
        for obj in resp.get("Contents", []):
            key = obj["Key"]
            last_key = max(last_key, key)
            listed += 1
            if not key.endswith(".json.gz") and not key.endswith(".json"):
                continue
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            raw = gzip.decompress(body) if key.endswith(".gz") else body
            parsed = json.loads(raw.decode("utf-8"))
            records.extend(parsed.get("Records", []))
        if not resp.get("IsTruncated") or not resp.get("NextContinuationToken"):
            break
        continuation_token = resp["NextContinuationToken"]
    return records, last_key


def main() -> None:
    parser = argparse.ArgumentParser(description="Poll AWS CloudTrail logs into MATEKK CyberCore")
    parser.add_argument("--sample", action="store_true", help="Replay built-in sample CloudTrail events")
    parser.add_argument("--prefix", default="AWSLogs/", help="S3 key prefix for CloudTrail logs")
    parser.add_argument("--max-objects", type=int, default=20, help="Max S3 objects to read per poll")
    parser.add_argument("--state-file", type=Path, help="Durable S3 checkpoint path")
    args = parser.parse_args()

    if args.max_objects < 1:
        parser.error("--max-objects must be positive")

    _load_dotenv_into_env()
    siem_host = os.getenv("SIEM_HOST", "127.0.0.1")
    siem_port = os.getenv("SIEM_PORT", "8000")
    siem_key = os.getenv("SIEM_KEY", "")
    if not siem_key:
        raise SystemExit("SIEM_KEY is required (set in env or backend/.env)")

    if args.sample:
        _post_to_cybercore([_to_cybercore_event(r) for r in SAMPLE_EVENTS], siem_host, siem_port, siem_key)
        return

    bucket = os.getenv("AWS_CLOUDTRAIL_BUCKET", "")
    if not bucket:
        raise SystemExit("Set AWS_CLOUDTRAIL_BUCKET in backend/.env (or run with --sample).")

    state_path = args.state_file or Path(
        os.getenv(
            "AWS_CLOUDTRAIL_STATE_FILE",
            Path(__file__).resolve().parent / "data" / "aws-cloudtrail-state.json",
        )
    )
    state = load_state(state_path)
    last_key = state.get("last_key", "")
    if not isinstance(last_key, str):
        raise RuntimeError(f"{state_path}: last_key must be a string")

    records, last_key = _fetch_s3_cloudtrail(
        bucket, args.prefix, args.max_objects, start_after=last_key
    )
    _post_to_cybercore([_to_cybercore_event(r) for r in records], siem_host, siem_port, siem_key)
    save_state(state_path, {**state, "last_key": last_key})


if __name__ == "__main__":
    main()
