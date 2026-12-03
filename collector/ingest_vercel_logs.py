"""Bring Vercel deployment logs into MATEKK CyberCore.

Three ways to feed data:

1. ``--file`` / ``--stdin`` - normalize a Vercel Drain payload (JSON array or
   NDJSON) and append ``web_server`` records to
   ``collector/data/web-access-vercel.jsonl``. Fluent Bit already tails
   ``web-access-*.jsonl``, so no collector config change is needed.
2. ``--serve`` - run a small HTTPS-capable-by-proxy webhook that accepts Vercel
   Drain POSTs, verifies ``x-vercel-signature`` (HMAC-SHA1), and writes the same
   JSONL. Keep it behind a TLS terminator/tunnel; never expose it directly.
3. ``--s3`` - poll a bucket written by a Vercel S3 Log Drain and normalize new
   objects. This is the isolation-friendly option for this lab.

Use ``--sample`` for a credential-free end-to-end check.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable

from state_store import load_state, save_state

_NOW_MS = int(time.time() * 1000)

SAMPLE_LOGS = [
    {
        "id": "sample-1",
        "deploymentId": "dpl_sample",
        "source": "static",
        "host": "lab-app.vercel.app",
        "timestamp": _NOW_MS,
        "projectId": "prj_sample",
        "projectName": "lab-app",
        "level": "warning",
        "environment": "production",
        "proxy": {
            "timestamp": _NOW_MS,
            "method": "GET",
            "host": "lab-app.vercel.app",
            "path": "/wp-login.php?redirect=//evil.example",
            "userAgent": ["sqlmap/1.8"],
            "referer": "https://evil.example/",
            "statusCode": 404,
            "clientIp": "203.0.113.77",
            "scheme": "https",
            "responseByteSize": 512,
            "wafAction": "log",
            "wafRuleId": "rule_sample",
        },
    }
]


def _load_dotenv_into_env() -> None:
    env_path = Path(__file__).resolve().parents[1] / "backend" / ".env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _as_timestamp(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:  # milliseconds
            seconds /= 1000.0
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    text = str(value)
    if text.isdigit():
        return _as_timestamp(int(text))
    return text


def _first(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def _normalize_list(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _to_web_event(record: dict[str, Any]) -> dict[str, Any]:
    """Map one Vercel Drain log object to a normalized web_server event."""
    proxy = record.get("proxy") if isinstance(record.get("proxy"), dict) else {}
    method = _first(proxy.get("method"), record.get("requestMethod"))
    path = _first(proxy.get("path"), record.get("path"), record.get("requestPath"))
    status = _first(
        proxy.get("statusCode"),
        record.get("statusCode"),
        record.get("responseStatusCode"),
    )
    client_ip = _first(
        proxy.get("clientIp"),
        record.get("clientIp"),
        record.get("sourceIp"),
    )
    user_agent = _normalize_list(_first(proxy.get("userAgent"), record.get("userAgent")))
    host = _first(record.get("host"), proxy.get("host"), record.get("domain"))
    timestamp = _as_timestamp(_first(record.get("timestamp"), proxy.get("timestamp")))
    message = _first(
        record.get("message"),
        " ".join(str(part) for part in (method, path, status) if part not in (None, "")),
    )

    event: dict[str, Any] = {
        "timestamp": timestamp,
        "source": "web_server",
        "source_type": "web_server",
        "platform": "generic",
        "hostname": host,
        "src_ip": client_ip,
        "http_method": method,
        "url": path,
        "http_status": status,
        "user_agent": user_agent,
        "referer": _first(proxy.get("referer"), record.get("referer")),
        "bytes_out": _first(proxy.get("responseByteSize"), record.get("responseByteSize")),
        "message": message,
        "log": message,
        "vercel": {
            key: value
            for key, value in {
                "id": record.get("id"),
                "source": record.get("source"),
                "level": record.get("level"),
                "type": record.get("type"),
                "project_id": record.get("projectId"),
                "project_name": record.get("projectName"),
                "deployment_id": record.get("deploymentId"),
                "environment": record.get("environment"),
                "custom_environment": record.get("customEnvironment"),
                "branch": record.get("branch"),
                "request_id": record.get("requestId"),
                "trace_id": record.get("traceId"),
                "span_id": record.get("spanId"),
                "execution_region": _first(
                    record.get("executionRegion"), proxy.get("region")
                ),
                "ja3_digest": record.get("ja3Digest"),
                "ja4_digest": record.get("ja4Digest"),
                "waf_action": proxy.get("wafAction"),
                "waf_rule_id": proxy.get("wafRuleId"),
                "path_type": proxy.get("pathType"),
                "cache": proxy.get("vercelCache"),
            }.items()
            if value not in (None, "", [], {})
        },
    }
    return {key: value for key, value in event.items() if value not in (None, "", [], {})}


def _iter_payload(payload: Any) -> Iterable[dict[str, Any]]:
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                yield item
        return
    if isinstance(payload, dict):
        # Some relays wrap arrays under an envelope key.
        for key in ("events", "logs", "data", "records"):
            wrapped = payload.get(key)
            if isinstance(wrapped, list):
                yield from (item for item in wrapped if isinstance(item, dict))
                return
        yield payload


def parse_payload(raw: bytes | str) -> list[dict[str, Any]]:
    """Accept a JSON array/object or newline-delimited JSON."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    text = text.strip()
    if not text:
        return []
    try:
        return list(_iter_payload(json.loads(text)))
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.extend(_iter_payload(json.loads(line)))
            except json.JSONDecodeError:
                print(f"vercel: skipping unparseable line: {line[:120]}", file=sys.stderr)
        return records


def append_events(path: Path, events: list[dict[str, Any]]) -> None:
    if not events:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, separators=(",", ":")))
            handle.write("\n")


def post_to_cybercore(
    events: list[dict[str, Any]], host: str, port: str, api_key: str
) -> None:
    if not events:
        return
    url = f"http://{host}:{port}/api/events/fluent-bit"
    payload = json.dumps(events).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "agent-id": "vercel-log-drain",
            "hostname": "vercel",
        },
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        print(f"vercel: shipped {len(events)} events -> HTTP {response.status}")


def _verify_signature(raw: bytes, signature: str | None, secret: str) -> bool:
    if not secret:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha1).hexdigest()
    return hmac.compare_digest(expected, signature or "")


def _ingest_raw(
    raw: bytes,
    output: Path,
    *,
    post: bool,
    siem_host: str,
    siem_port: str,
    siem_key: str,
    dry_run: bool,
) -> int:
    events = [_to_web_event(record) for record in parse_payload(raw)]
    if dry_run:
        print(json.dumps(events, indent=2))
        return len(events)
    append_events(output, events)
    if post:
        post_to_cybercore(events, siem_host, siem_port, siem_key)
    print(f"vercel: wrote {len(events)} events -> {output}")
    return len(events)


def _make_handler(
    output: Path,
    secret: str,
    allow_unsigned: bool,
    post: bool,
    siem_host: str,
    siem_port: str,
    siem_key: str,
):
    class VercelDrainHandler(BaseHTTPRequestHandler):
        server_version = "MatekkVercelDrain/1.0"

        def do_POST(self) -> None:  # noqa: N802 (http.server API)
            length = int(self.headers.get("content-length") or 0)
            if length <= 0 or length > 10 * 1024 * 1024:
                self.send_error(413, "invalid payload size")
                return
            raw = self.rfile.read(length)
            signature = self.headers.get("x-vercel-signature")
            if not allow_unsigned and not _verify_signature(raw, signature, secret):
                self.send_error(403, "invalid signature")
                return
            try:
                count = _ingest_raw(
                    raw,
                    output,
                    post=post,
                    siem_host=siem_host,
                    siem_port=siem_port,
                    siem_key=siem_key,
                    dry_run=False,
                )
            except Exception as exc:  # noqa: BLE001
                print(f"vercel: drain ingest failed: {exc}", file=sys.stderr)
                self.send_error(500, "ingest failed")
                return
            body = json.dumps({"success": True, "received": count}).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, log_format: str, *args: Any) -> None:
            print(f"vercel: {self.address_string()} {log_format % args}", file=sys.stderr)

    return VercelDrainHandler


def _fetch_s3_objects(
    bucket: str,
    prefix: str,
    max_objects: int,
    state: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "boto3 is required for --s3 polling (pip install boto3, or use --file/--serve)."
        ) from exc

    seen_keys = set(state.get("seen_keys") or [])
    last_key = str(state.get("last_key") or "")
    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION", "us-east-1"))
    records: list[dict[str, Any]] = []
    listed = 0
    continuation_token: str | None = None
    newest_key = last_key

    while listed < max_objects:
        request: dict[str, Any] = {
            "Bucket": bucket,
            "Prefix": prefix,
            "MaxKeys": max_objects - listed,
        }
        if continuation_token:
            request["ContinuationToken"] = continuation_token
        elif last_key:
            request["StartAfter"] = last_key
        response = s3.list_objects_v2(**request)
        for obj in response.get("Contents", []):
            key = str(obj["Key"])
            listed += 1
            newest_key = max(newest_key, key)
            if key in seen_keys:
                continue
            if not (key.endswith(".json") or key.endswith(".jsonl") or key.endswith(".ndjson") or key.endswith(".gz")):
                continue
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            if key.endswith(".gz"):
                body = gzip.decompress(body)
            records.extend(parse_payload(body))
            seen_keys.add(key)
        if not response.get("IsTruncated") or not response.get("NextContinuationToken"):
            break
        continuation_token = response["NextContinuationToken"]

    return records, {
        **state,
        "last_key": newest_key,
        "seen_keys": sorted(seen_keys)[-5000:],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest Vercel Drain logs into MATEKK CyberCore")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", type=Path, help="Vercel Drain JSON/NDJSON file")
    source.add_argument("--stdin", action="store_true", help="Read a Drain payload from stdin")
    source.add_argument("--serve", action="store_true", help="Run an HTTP receiver for Vercel Drains")
    source.add_argument("--s3", action="store_true", help="Poll a Vercel S3 Log Drain bucket")
    source.add_argument("--sample", action="store_true", help="Ingest a built-in sample log")
    parser.add_argument("--output", type=Path, help="JSONL output path (default: collector/data/web-access-vercel.jsonl)")
    parser.add_argument("--host", default="127.0.0.1", help="Receiver bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8099, help="Receiver port (default: 8099)")
    parser.add_argument("--secret", default=os.getenv("VERCEL_DRAIN_SECRET", ""), help="Drain signature secret")
    parser.add_argument("--allow-unsigned", action="store_true", help="Accept unsigned drain test posts")
    parser.add_argument("--dry-run", action="store_true", help="Print normalized events without writing")
    parser.add_argument("--post", action="store_true", help="Also POST events directly to the CyberCore ingest API")
    parser.add_argument("--s3-bucket", default=os.getenv("VERCEL_DRAIN_BUCKET", ""), help="S3 bucket for --s3")
    parser.add_argument("--s3-prefix", default=os.getenv("VERCEL_DRAIN_PREFIX", ""), help="S3 key prefix for --s3")
    parser.add_argument("--max-objects", type=int, default=25, help="Max S3 objects per poll (default: 25)")
    parser.add_argument("--state-file", type=Path, help="S3 checkpoint path")
    parser.add_argument("--interval", type=int, default=0, help="With --s3: loop every N seconds (0 = once)")
    args = parser.parse_args()

    if args.max_objects < 1:
        parser.error("--max-objects must be positive")
    if args.interval < 0:
        parser.error("--interval cannot be negative")

    _load_dotenv_into_env()
    siem_host = os.getenv("SIEM_HOST", "127.0.0.1")
    siem_port = os.getenv("SIEM_PORT", "8000")
    siem_key = os.getenv("SIEM_KEY", "")
    if args.post and not siem_key:
        parser.error("--post requires SIEM_KEY (set in env or backend/.env)")

    output = args.output or Path(__file__).resolve().parent / "data" / "web-access-vercel.jsonl"

    if args.sample:
        _ingest_raw(
            json.dumps(SAMPLE_LOGS).encode("utf-8"),
            output,
            post=args.post,
            siem_host=siem_host,
            siem_port=siem_port,
            siem_key=siem_key,
            dry_run=args.dry_run,
        )
        return

    if args.file:
        _ingest_raw(
            args.file.read_bytes(),
            output,
            post=args.post,
            siem_host=siem_host,
            siem_port=siem_port,
            siem_key=siem_key,
            dry_run=args.dry_run,
        )
        return

    if args.stdin:
        _ingest_raw(
            sys.stdin.buffer.read(),
            output,
            post=args.post,
            siem_host=siem_host,
            siem_port=siem_port,
            siem_key=siem_key,
            dry_run=args.dry_run,
        )
        return

    if args.serve:
        if not args.secret and not args.allow_unsigned:
            parser.error(
                "set VERCEL_DRAIN_SECRET/--secret, or pass --allow-unsigned for local tests"
            )
        handler = _make_handler(
            output, args.secret, args.allow_unsigned, args.post,
            siem_host, siem_port, siem_key,
        )
        server = ThreadingHTTPServer((args.host, args.port), handler)
        print(f"vercel: drain receiver on http://{args.host}:{args.port} -> {output}")
        print("vercel: terminate TLS in front of this listener before exposing it")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return

    if args.s3:
        if not args.s3_bucket:
            parser.error("--s3 requires --s3-bucket or VERCEL_DRAIN_BUCKET")
        state_path = args.state_file or Path(
            os.getenv(
                "VERCEL_DRAIN_STATE_FILE",
                Path(__file__).resolve().parent / "data" / "vercel-drain-state.json",
            )
        )
        while True:
            state = load_state(state_path)
            records, state = _fetch_s3_objects(
                args.s3_bucket, args.s3_prefix, args.max_objects, state
            )
            events = [_to_web_event(record) for record in records]
            if args.dry_run:
                print(json.dumps(events, indent=2))
            else:
                append_events(output, events)
                if args.post:
                    post_to_cybercore(events, siem_host, siem_port, siem_key)
                save_state(state_path, state)
                print(f"vercel: wrote {len(events)} events -> {output}")
            if args.interval <= 0:
                return
            time.sleep(args.interval)

    parser.error("choose one of --sample, --file, --stdin, --serve, or --s3")


if __name__ == "__main__":
    main()
