"""Evaluate labeled event JSONL against detection-alert JSONL."""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_MIN_ATTACK_EVENTS = 10
DEFAULT_MIN_BENIGN_EVENTS = 10
TECHNIQUE_PATTERN = re.compile(r"MITRE=([A-Z]\d{4}(?:\.\d{3})?(?:,[A-Z]\d{4}(?:\.\d{3})?)*)")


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
    text = path.read_text(encoding="utf-8-sig")
    if text.lstrip().startswith("["):
        try:
            values = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: invalid JSON array") from exc
        if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
            raise ValueError(f"{path}: JSON export must be an array of objects")
        return values
    records = []
    for line_number, line in enumerate(text.splitlines(), 1):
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


def _string_set(value: Any) -> set[str]:
    if value is None:
        return set()
    values = value if isinstance(value, (list, tuple, set)) else [value]
    return {str(item).strip() for item in values if item is not None and str(item).strip()}


def load_rule_technique_map(path: Path | None) -> dict[str, set[str]]:
    if path is None:
        return {}
    with path.open(encoding="utf-8") as file:
        payload = json.load(file)
    rules = payload.get("rules", []) if isinstance(payload, dict) else []
    mapping: dict[str, set[str]] = {}
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("id") is None:
            continue
        techniques = _string_set(
            rule.get("technique_ids")
            or rule.get("techniques")
            or rule.get("technique")
            or rule.get("mitre_techniques")
            or rule.get("mitre")
        )
        techniques.discard("None")
        techniques.discard("unmapped")
        if techniques:
            mapping[str(rule["id"])] = techniques
    return mapping


def _alert_techniques(
    alert: dict[str, Any], rule_technique_map: dict[str, set[str]]
) -> set[str]:
    techniques = _string_set(
        alert.get("technique_ids")
        or alert.get("techniques")
        or alert.get("mitre_techniques")
    )
    for text in (alert.get("log", ""), alert.get("description", "")):
        if isinstance(text, str):
            for match in TECHNIQUE_PATTERN.findall(text):
                techniques.update(match.split(","))
    if alert.get("rule_id") is not None:
        techniques.update(rule_technique_map.get(str(alert["rule_id"]), set()))
    return techniques


def evaluate_records(
    labeled_events: list[dict],
    alerts: list[dict],
    tolerance_seconds: float = 300,
    include_synthetic: bool = False,
    minimum_attack_events: int = DEFAULT_MIN_ATTACK_EVENTS,
    minimum_benign_events: int = DEFAULT_MIN_BENIGN_EVENTS,
    rule_technique_map: dict[str, set[str]] | None = None,
) -> dict:
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must not be negative")
    if minimum_attack_events < 1 or minimum_benign_events < 1:
        raise ValueError("minimum sample thresholds must be positive")

    rule_technique_map = rule_technique_map or {}
    events = []
    for row in labeled_events:
        label = row.get("label")
        host = row.get("host") or row.get("hostname")
        event_id = row.get("event_id") or row.get("EventID")
        if label not in {"attack", "benign"} or not host or event_id is None:
            raise ValueError("labeled events require host, event_id, and label attack|benign")
        if row.get("synthetic") and not include_synthetic:
            continue
        expected_rules = _string_set(
            row.get("expected_rule_ids", row.get("expected_rule_id"))
        )
        techniques = _string_set(row.get("technique_ids", row.get("techniques")))
        attempted_techniques = _string_set(
            row.get("attempted_techniques")
        ) or (techniques if label == "attack" else set())
        events.append({
            "host": str(host).casefold(),
            "event_id": str(event_id),
            "ts": _timestamp(row.get("timestamp", row.get("ts", row.get("time")))),
            "label": label,
            "expected_rules": expected_rules,
            "techniques": techniques,
            "attempted_techniques": attempted_techniques,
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
        rule_id = row.get("rule_id")
        alert_rows.append({
            "host": str(host).casefold(),
            "event_id": str(event_id),
            "ts": _timestamp(row.get("ts", row.get("timestamp", row.get("time")))),
            "rule_id": str(rule_id) if rule_id is not None else None,
            "techniques": _alert_techniques(row, rule_technique_map),
        })

    true_positives = 0
    false_positives = 0
    false_negatives = 0
    benign_events_flagged = 0
    global_detection_seconds = []
    alerts_before_event_count = 0
    false_positives_by_host_day = defaultdict(int)
    for event in events:
        false_positives_by_host_day.setdefault(
            f"{event['host']}|{_utc_day(event['ts'])}", 0
        )
    alerts_by_host_day: dict[str, int] = defaultdict(int)
    for alert in alert_rows:
        alerts_by_host_day[f"{alert['host']}|{_utc_day(alert['ts'])}"] += 1

    rule_counts: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"true_positives": 0, "false_positives": 0, "false_negatives": 0,
                 "attack_events": 0, "detection_seconds": [], "early_alerts": 0}
    )
    technique_counts: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"true_positives": 0, "false_positives": 0, "false_negatives": 0,
                 "attempted": 0, "detected_events": set(), "detection_seconds": [],
                 "early_alerts": 0}
    )
    matched_rule_pairs: set[tuple[int, str]] = set()
    matched_technique_events: set[tuple[int, str]] = set()
    detected_event_techniques: set[tuple[int, str]] = set()
    for index, event in enumerate(events):
        if event["label"] != "attack":
            continue
        for rule_id in event["expected_rules"]:
            rule_counts[rule_id]["attack_events"] += 1
        for technique in event["attempted_techniques"]:
            technique_counts[technique]["attempted"] += 1

    for alert in sorted(alert_rows, key=lambda row: row["ts"]):
        candidates = [
            (index, event) for index, event in enumerate(events)
            if not event["matched"]
            and event["host"] == alert["host"]
            and event["event_id"] == alert["event_id"]
            and abs(event["ts"] - alert["ts"]) <= tolerance_seconds
        ]
        if candidates:
            _, event = min(candidates, key=lambda item: abs(item[1]["ts"] - alert["ts"]))
            event["matched"] = True
            if event["label"] == "attack":
                true_positives += 1
                delta = alert["ts"] - event["ts"]
                if delta >= 0:
                    global_detection_seconds.append(delta)
                else:
                    alerts_before_event_count += 1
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
        candidate_indices = [
            index for index, event in enumerate(events)
            if event["host"] == alert["host"]
            and event["event_id"] == alert["event_id"]
            and abs(event["ts"] - alert["ts"]) <= tolerance_seconds
        ]
        preferred = [
            index for index in candidate_indices
            if events[index]["label"] == "attack"
            and alert["rule_id"] in events[index]["expected_rules"]
        ]
        indexed_candidates = preferred or candidate_indices
        matched_index = (
            min(indexed_candidates, key=lambda index: abs(events[index]["ts"] - alert["ts"]))
            if indexed_candidates else None
        )
        rule_id = alert["rule_id"]
        is_expected_rule_hit = (
            matched_index is not None
            and rule_id is not None
            and events[matched_index]["label"] == "attack"
            and rule_id in events[matched_index]["expected_rules"]
        )
        new_rule_hit = False
        if rule_id is not None:
            if is_expected_rule_hit:
                pair = (matched_index, rule_id)
                if pair not in matched_rule_pairs:
                    matched_rule_pairs.add(pair)
                    new_rule_hit = True
                    rule_counts[rule_id]["true_positives"] += 1
                    delta = alert["ts"] - events[matched_index]["ts"]
                    if delta >= 0:
                        rule_counts[rule_id]["detection_seconds"].append(delta)
                    else:
                        rule_counts[rule_id]["early_alerts"] += 1
                    for technique in events[matched_index]["techniques"]:
                        if technique in events[matched_index]["attempted_techniques"]:
                            detected_event_techniques.add((matched_index, technique))
                            technique_pair = (matched_index, technique)
                            if technique_pair not in matched_technique_events:
                                matched_technique_events.add(technique_pair)
                                technique_counts[technique]["detected_events"].add(matched_index)
                                technique_counts[technique]["true_positives"] += 1
                                if delta >= 0:
                                    technique_counts[technique]["detection_seconds"].append(delta)
                                else:
                                    technique_counts[technique]["early_alerts"] += 1
                else:
                    rule_counts[rule_id]["false_positives"] += 1
            else:
                rule_counts[rule_id]["false_positives"] += 1

        for technique in alert["techniques"]:
            is_expected_technique_hit = (
                new_rule_hit
                and technique in events[matched_index]["techniques"]
                and technique in events[matched_index]["attempted_techniques"]
            )
            if not is_expected_technique_hit:
                technique_counts[technique]["false_positives"] += 1

    for index, event in enumerate(events):
        if event["label"] != "attack":
            continue
        for rule_id in event["expected_rules"]:
            if (index, rule_id) not in matched_rule_pairs:
                rule_counts[rule_id]["false_negatives"] += 1
        for technique in event["attempted_techniques"]:
            if (index, technique) not in detected_event_techniques:
                technique_counts[technique]["false_negatives"] += 1

    false_negatives = sum(
        event["label"] == "attack" and not event["matched"] for event in events
    )
    benign_count = sum(event["label"] == "benign" for event in events)
    attack_count = sum(event["label"] == "attack" for event in events)
    insufficient = (
        attack_count < minimum_attack_events
        or benign_count < minimum_benign_events
    )
    for metrics in rule_counts.values():
        metrics["labeled_benign_events"] = benign_count
        metrics["sample_thresholds_met"] = (
            metrics["attack_events"] >= minimum_attack_events
            and benign_count >= minimum_benign_events
        )
        metrics["precision"] = (
            metrics["true_positives"]
            / (metrics["true_positives"] + metrics["false_positives"])
            if metrics["sample_thresholds_met"]
            and metrics["true_positives"] + metrics["false_positives"]
            else None
        )
        metrics["recall"] = (
            metrics["true_positives"] / metrics["attack_events"]
            if metrics["sample_thresholds_met"] else None
        )
        metrics["mean_time_to_detect_seconds"] = (
            sum(metrics["detection_seconds"]) / len(metrics["detection_seconds"])
            if metrics["detection_seconds"] else None
        )
        metrics.pop("detection_seconds")
    for metrics in technique_counts.values():
        metrics["detected"] = len(metrics["detected_events"])
        metrics["labeled_benign_events"] = benign_count
        metrics["sample_thresholds_met"] = (
            metrics["attempted"] >= minimum_attack_events
            and benign_count >= minimum_benign_events
        )
        metrics["detection_rate"] = (
            metrics["detected"] / metrics["attempted"]
            if metrics["attempted"] else None
        )
        metrics["precision"] = (
            metrics["true_positives"]
            / (metrics["true_positives"] + metrics["false_positives"])
            if metrics["sample_thresholds_met"]
            and metrics["true_positives"] + metrics["false_positives"]
            else None
        )
        metrics["recall"] = (
            metrics["true_positives"]
            / (metrics["true_positives"] + metrics["false_negatives"])
            if metrics["sample_thresholds_met"] else None
        )
        metrics["mean_time_to_detect_seconds"] = (
            sum(metrics["detection_seconds"]) / len(metrics["detection_seconds"])
            if metrics["detection_seconds"] else None
        )
        metrics.pop("detected_events")
        metrics.pop("detection_seconds")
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
        "alerts_per_host_day": dict(sorted(alerts_by_host_day.items())),
        "per_rule": dict(sorted(rule_counts.items())),
        "per_technique": dict(sorted(technique_counts.items())),
        "mean_time_to_detect_seconds": (
            sum(global_detection_seconds) / len(global_detection_seconds)
            if global_detection_seconds else None
        ),
        "alerts_before_event_count": alerts_before_event_count,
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
    parser.add_argument(
        "--rule-map",
        type=Path,
        help="Optional coverage JSON used to associate alert rule IDs with ATT&CK techniques",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="Optional previous report JSON for descriptive regression deltas",
    )
    parser.add_argument(
        "--max-regression",
        type=float,
        help="Fail when measured per-rule/per-technique rates regress by more than this fraction (requires --baseline)",
    )
    parser.add_argument("--min-precision", type=float)
    parser.add_argument("--min-recall", type=float)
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
    if args.max_regression is not None and args.baseline is None:
        parser.error("--max-regression requires --baseline")
    result = evaluate_records(
        _read_jsonl(args.events),
        _read_jsonl(args.alerts),
        args.tolerance_seconds,
        args.include_synthetic,
        args.minimum_attack_events,
        args.minimum_benign_events,
        load_rule_technique_map(args.rule_map),
    )
    if args.baseline:
        with args.baseline.open(encoding="utf-8") as file:
            baseline = json.load(file)
        if not isinstance(baseline, dict):
            raise ValueError("baseline report must be a JSON object")
        result["regression"] = _compare_reports(baseline, result)
    failures = _threshold_failures(
        result,
        minimum_precision=args.min_precision,
        minimum_recall=args.min_recall,
    )
    if args.max_regression is not None:
        failures.extend(
            _regression_failures(
                baseline,
                result,
                maximum_regression=args.max_regression,
            )
        )
    result["threshold_failures"] = failures
    print(json.dumps(result, indent=2, sort_keys=True))
    if failures:
        raise SystemExit(1)


def _compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    deltas = {}
    for section in ("per_rule", "per_technique"):
        previous = baseline.get(section, {})
        latest = current.get(section, {})
        for key in sorted(set(previous) & set(latest)):
            deltas[f"{section}:{key}"] = {
                metric: (
                    latest[key][metric] - previous[key][metric]
                    if isinstance(latest[key].get(metric), (int, float))
                    and isinstance(previous[key].get(metric), (int, float))
                    else None
                )
                for metric in ("precision", "recall", "detection_rate")
            }
    return {"compared_keys": len(deltas), "deltas": deltas}


def _regression_failures(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    maximum_regression: float,
) -> list[str]:
    if not 0 <= maximum_regression <= 1:
        raise ValueError("--max-regression must be between 0 and 1")
    if current.get("validation_status") != "metrics_available":
        return ["current report does not meet minimum sample thresholds"]

    failures = []
    comparisons = 0
    for section in ("per_rule", "per_technique"):
        previous_metrics = baseline.get(section, {})
        current_metrics = current.get(section, {})
        if not isinstance(previous_metrics, dict) or not isinstance(current_metrics, dict):
            continue
        for key, previous in previous_metrics.items():
            if not isinstance(previous, dict):
                continue
            latest = current_metrics.get(key)
            for metric in ("precision", "recall", "detection_rate"):
                previous_value = previous.get(metric)
                if not isinstance(previous_value, (int, float)) or isinstance(
                    previous_value, bool
                ):
                    continue
                comparisons += 1
                latest_value = latest.get(metric) if isinstance(latest, dict) else None
                if not isinstance(latest_value, (int, float)) or isinstance(
                    latest_value, bool
                ):
                    failures.append(f"{section}:{key} has no measurable {metric}")
                elif previous_value - latest_value > maximum_regression:
                    failures.append(
                        f"{section}:{key} {metric} regressed by "
                        f"{previous_value - latest_value:.4f} > "
                        f"{maximum_regression:.4f}"
                    )
    if comparisons == 0:
        failures.append("baseline contains no measurable per-rule or per-technique rates")
    return failures


def _threshold_failures(
    report: dict[str, Any],
    *,
    minimum_precision: float | None,
    minimum_recall: float | None,
) -> list[str]:
    for name, threshold in (("precision", minimum_precision), ("recall", minimum_recall)):
        if threshold is not None and not 0 <= threshold <= 1:
            raise ValueError(f"--min-{name} must be between 0 and 1")
    failures = []
    if report["validation_status"] != "metrics_available" and (
        minimum_precision is not None or minimum_recall is not None
    ):
        return ["sample thresholds not met; refusing to pass metric gates"]
    if (
        (minimum_precision is not None or minimum_recall is not None)
        and not report.get("per_rule")
        and not report.get("per_technique")
    ):
        return ["no per-rule or per-technique rates are available for metric gates"]
    for section in ("per_rule", "per_technique"):
        for key, metrics in report.get(section, {}).items():
            for name, threshold in (
                ("precision", minimum_precision),
                ("recall", minimum_recall),
            ):
                if threshold is not None and metrics.get(name) is not None and metrics[name] < threshold:
                    failures.append(f"{section}:{key} {name} {metrics[name]:.4f} < {threshold:.4f}")
                elif threshold is not None and metrics.get(name) is None:
                    failures.append(f"{section}:{key} has no measurable {name}")
    return failures


if __name__ == "__main__":
    main()
