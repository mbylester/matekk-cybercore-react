"""Replay labeled normalized JSONL into a loopback-only CyberCore lab API."""
import argparse
import ipaddress
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_BATCH_SIZE = 500
MAX_RECORDS = 100_000
MAX_INPUT_BYTES = 50 * 1024 * 1024
MAX_RECORD_BYTES = 256 * 1024


def _validate_loopback_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("API URL must be an absolute HTTP(S) URL with a loopback IP")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("API URL must not contain credentials, query, or fragment")
    if parsed.path.rstrip("/") != "/api/events":
        raise ValueError("API URL path must be /api/events")
    if not _is_loopback(parsed.hostname):
        raise ValueError("replay endpoint must use a loopback IP literal")
    return value.rstrip("/")


def _is_loopback(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"input exceeds the {MAX_INPUT_BYTES}-byte safety limit")
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8-sig") as file:
        for line_number, line in enumerate(file, 1):
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
                raise ValueError(f"{path}:{line_number}: record exceeds the safety limit")
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_number}: each record must be an object")
            event = record.get("event")
            if not isinstance(event, dict) or not event.get("source"):
                raise ValueError(f"{path}:{line_number}: event must be an object with source")
            if record.get("label") not in {"attack", "benign"}:
                raise ValueError(f"{path}:{line_number}: label must be attack or benign")
            if not event.get("event_id") and not event.get("EventID"):
                raise ValueError(f"{path}:{line_number}: event_id is required")
            if "timestamp" not in record and "ts" not in record and not any(
                key in event for key in ("event_time", "timestamp", "ts", "time")
            ):
                raise ValueError(f"{path}:{line_number}: event timestamp is required")
            records.append(record)
            if len(records) > MAX_RECORDS:
                raise ValueError(f"input exceeds the {MAX_RECORDS} record safety limit")
    return records


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


def _post_batch(
    endpoint: str,
    api_key: str,
    agent_id: str,
    hostname: str,
    events: list[dict[str, Any]],
    timeout: float,
) -> dict[str, Any]:
    payload = {
        "agent_id": agent_id,
        "hostname": hostname,
        "events": [{**event, "synthetic": True} for event in events],
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"ingestion API returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"ingestion API request failed: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("ingestion API returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise RuntimeError("ingestion API response must be a JSON object")
    return result


def replay_records(
    records: list[dict[str, Any]],
    endpoint: str,
    api_key: str,
    *,
    timeout: float = 10,
) -> list[dict[str, Any]]:
    if not api_key:
        raise ValueError("CYBERCORE_REPLAY_API_KEY must be configured")
    endpoint = _validate_loopback_url(endpoint)
    results = []
    for start in range(0, len(records), MAX_BATCH_SIZE):
        chunk = records[start : start + MAX_BATCH_SIZE]
        # Preserve event order by splitting at changes in agent/host identity.
        index = 0
        while index < len(chunk):
            first = chunk[index]
            agent_id = str(first.get("agent_id", "lab-replay-agent"))
            hostname = str(first.get("hostname") or first["event"].get("hostname") or "lab-replay-host")
            end = index + 1
            while end < len(chunk):
                next_record = chunk[end]
                next_agent = str(next_record.get("agent_id", "lab-replay-agent"))
                next_host = str(
                    next_record.get("hostname")
                    or next_record["event"].get("hostname")
                    or "lab-replay-host"
                )
                if next_agent != agent_id or next_host != hostname:
                    break
                end += 1
            response = _post_batch(
                endpoint,
                api_key,
                agent_id,
                hostname,
                [record["event"] for record in chunk[index:end]],
                timeout,
            )
            results.append({
                "agent_id": agent_id,
                "hostname": hostname,
                "first_record": start + index + 1,
                "record_count": end - index,
                "response": response,
            })
            index = end
    return results


def _write_manifest(records: list[dict[str, Any]], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as file:
        for row in records:
            event = row["event"]
            payload = {
                "host": row.get("hostname") or event.get("hostname") or "lab-replay-host",
                "event_id": event.get("event_id", event.get("EventID")),
                "timestamp": row.get(
                    "timestamp",
                    row.get("ts", event.get("event_time", event.get("timestamp", event.get("ts", event.get("time"))))),
                ),
                "label": row["label"],
                "synthetic": True,
            }
            for field in (
                "test_case_id",
                "expected_rule_ids",
                "technique_ids",
                "attempted_techniques",
                "expected_fields",
            ):
                if field in row:
                    payload[field] = row[field]
            file.write(json.dumps(payload, separators=(",", ":")) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path, help="Labeled normalized JSONL")
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:18000/api/events",
        help="Loopback lab API ingestion URL only",
    )
    parser.add_argument("--manifest-output", type=Path, help="Write a synthetic evaluation manifest")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 120:
        raise ValueError("--timeout must be in the range (0, 120]")
    records = _read_jsonl(args.events)
    api_key = os.environ.get("CYBERCORE_REPLAY_API_KEY", "")
    responses = replay_records(records, args.url, api_key, timeout=args.timeout)
    if args.manifest_output:
        _write_manifest(records, args.manifest_output)
    print(json.dumps({
        "submitted_records": len(records),
        "batches": responses,
        "synthetic_forced": True,
        "manifest_output": str(args.manifest_output) if args.manifest_output else None,
    }, indent=2))


if __name__ == "__main__":
    main()
