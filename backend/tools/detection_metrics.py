"""Evaluate labeled event JSONL against detection-alert JSONL."""
import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_MIN_ATTACK_EVENTS = 10
DEFAULT_MIN_BENIGN_EVENTS = 10


def _timestamp(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if value is None:
        raise ValueError("timestamp is required")
    try:
        return float(value)
    except (TypeError, ValueError):
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()


def _read_jsonl(path: Path) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            if line.strip():
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
                if not isinstance(value, dict):
                    raise ValueError(f"{path}:{line_number}: each record must be an object")
                records.append(value)
    return records


def _utc_day(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).date().isoformat()


def evaluate_records(
    labeled_events: list[dict],
    alerts: list[dict],
    tolerance_seconds: float = 300,
    include_synthetic: bool = False,
    minimum_attack_events: int = DEFAULT_MIN_ATTACK_EVENTS,
    minimum_benign_events: int = DEFAULT_MIN_BENIGN_EVENTS,
) -> dict:
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must not be negative")
    if minimum_attack_events < 1 or minimum_benign_events < 1:
        raise ValueError("minimum sample thresholds must be positive")

    events = []
    for row in labeled_events:
        label = row.get("label")
        host = row.get("host") or row.get("hostname")
        event_id = row.get("event_id") or row.get("EventID")
        if label not in {"attack", "benign"} or not host or event_id is None:
            raise ValueError("labeled events require host, event_id, and label attack|benign")
        if row.get("synthetic") and not include_synthetic:
            continue
        events.append({
            "host": str(host).casefold(),
            "event_id": str(event_id),
            "ts": _timestamp(row.get("timestamp", row.get("ts", row.get("time")))),
            "label": label,
            "matched": False,
        })

    alert_rows = []
    for row in alerts:
        if row.get("synthetic") and not include_synthetic:
            continue
        host = row.get("hostname") or row.get("host")
        event_id = row.get("event_id") or row.get("EventID")
        if not host or event_id is None:
            raise ValueError("alerts require hostname/host and event_id for event-level matching")
        alert_rows.append({
            "host": str(host).casefold(),
            "event_id": str(event_id),
            "ts": _timestamp(row.get("ts", row.get("timestamp", row.get("time")))),
        })

    true_positives = 0
    false_positives = 0
    false_negatives = 0
    benign_events_flagged = 0
    false_positives_by_host_day = defaultdict(int)
    for event in events:
        false_positives_by_host_day.setdefault(
            f"{event['host']}|{_utc_day(event['ts'])}", 0
        )

    for alert in sorted(alert_rows, key=lambda row: row["ts"]):
        candidates = [
            event for event in events
            if not event["matched"]
            and event["host"] == alert["host"]
            and event["event_id"] == alert["event_id"]
            and abs(event["ts"] - alert["ts"]) <= tolerance_seconds
        ]
        if candidates:
            event = min(candidates, key=lambda item: abs(item["ts"] - alert["ts"]))
            event["matched"] = True
            if event["label"] == "attack":
                true_positives += 1
            else:
                false_positives += 1
                benign_events_flagged += 1
                false_positives_by_host_day[
                    f"{alert['host']}|{_utc_day(alert['ts'])}"
                ] += 1
        else:
            false_positives += 1
            false_positives_by_host_day[
                f"{alert['host']}|{_utc_day(alert['ts'])}"
            ] += 1

    false_negatives = sum(
        event["label"] == "attack" and not event["matched"] for event in events
    )
    benign_count = sum(event["label"] == "benign" for event in events)
    attack_count = sum(event["label"] == "attack" for event in events)
    insufficient = (
        attack_count < minimum_attack_events
        or benign_count < minimum_benign_events
    )
    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "labeled_attack_events": attack_count,
        "labeled_benign_events": benign_count,
        "benign_events_flagged": benign_events_flagged,
        "precision": (
            true_positives / (true_positives + false_positives)
            if not insufficient and true_positives + false_positives else None
        ),
        "recall": (
            true_positives / attack_count
            if not insufficient and attack_count
            else None
        ),
        "false_positive_rate": (
            benign_events_flagged / benign_count
            if not insufficient and benign_count
            else None
        ),
        "false_positives_per_host_day": dict(sorted(false_positives_by_host_day.items())),
        "synthetic_records_included": include_synthetic,
        "validation_status": "not_enough_data" if insufficient else "metrics_available",
        "validation_message": (
            "not enough data: labeled sample counts are below the configured "
            f"minimums (attacks {attack_count}/{minimum_attack_events}, "
            f"benign {benign_count}/{minimum_benign_events})"
            if insufficient
            else "sample-count minimums met; metrics are descriptive and not proof "
            "of representative real-world detection quality"
        ),
        "matching": f"same host + event_id within {tolerance_seconds:g}s; one-to-one",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path, help="Labeled event JSONL")
    parser.add_argument("--alerts", required=True, type=Path, help="Alert JSONL")
    parser.add_argument("--tolerance-seconds", type=float, default=300)
    parser.add_argument(
        "--minimum-attack-events",
        type=int,
        default=DEFAULT_MIN_ATTACK_EVENTS,
        help="Minimum labeled attack events before reporting rates (default: 10)",
    )
    parser.add_argument(
        "--minimum-benign-events",
        type=int,
        default=DEFAULT_MIN_BENIGN_EVENTS,
        help="Minimum labeled benign events before reporting rates (default: 10)",
    )
    parser.add_argument(
        "--include-synthetic",
        action="store_true",
        help="Include records marked synthetic (normally excluded)",
    )
    args = parser.parse_args()
    result = evaluate_records(
        _read_jsonl(args.events),
        _read_jsonl(args.alerts),
        args.tolerance_seconds,
        args.include_synthetic,
        args.minimum_attack_events,
        args.minimum_benign_events,
    )
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
