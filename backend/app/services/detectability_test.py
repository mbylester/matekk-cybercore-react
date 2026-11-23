"""Controlled synthetic checks for loaded Sigma rule matchers."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from ..ingestion.normalization import normalize_event
from ..models.detection import Batch
from ..rules.sigma_loader import load_sigma_rules

_FIXTURE_DIRECTORY = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


@lru_cache(maxsize=1)
def _load_fixture_catalog() -> dict[str, dict[str, Any]]:
    yaml = YAML(typ="safe")
    fixtures: dict[str, dict[str, Any]] = {}
    for filename in ("collection_events.yml", "phase3_events.yml"):
        path = _FIXTURE_DIRECTORY / filename
        data = yaml.load(path.read_text(encoding="utf-8"))
        events = data.get("events") if isinstance(data, dict) else None
        if not isinstance(events, dict):
            raise ValueError(f"{path} must contain an events mapping")
        for fixture_id, event in events.items():
            if fixture_id in fixtures:
                raise ValueError(f"Duplicate synthetic fixture ID: {fixture_id}")
            if (
                not isinstance(fixture_id, str)
                or not fixture_id
                or not isinstance(event, dict)
            ):
                raise ValueError(f"{path} contains an invalid synthetic fixture")
            fixtures[fixture_id] = event
    return fixtures


def _run_fixture(rule: dict[str, Any], fixture_id: str | None) -> dict[str, Any] | None:
    if not fixture_id:
        return None
    record = _load_fixture_catalog().get(fixture_id)
    if record is None:
        return {"fixture_id": fixture_id, "matched": None}

    event_record = {**record, "synthetic": True}
    event = Batch(
        agent_id="controlled-detectability-check",
        hostname="controlled-test",
        events=[normalize_event(event_record, hostname="controlled-test")],
    ).events[0]
    return {"fixture_id": fixture_id, "matched": bool(rule["matcher"](event))}


def run_synthetic_rule_check(technique: dict[str, Any]) -> dict[str, Any]:
    """Run repository-owned positive and negative fixtures without alert side effects."""
    mapped_rule_ids = technique.get("rule_ids") or []
    rule_sources = {
        rule["id"]: rule.get("source")
        for rule in technique.get("rules", [])
    }
    rule_titles = {
        rule["id"]: rule.get("title") or rule.get("desc")
        for rule in technique.get("rules", [])
    }
    sigma_rules = {
        rule["id"]: rule
        for rule in load_sigma_rules()
        if rule["id"] in mapped_rule_ids
    }
    results = []

    for rule_id in mapped_rule_ids:
        rule = sigma_rules.get(rule_id)
        if rule is None:
            is_correlation = rule_sources.get(rule_id) == "correlation"
            results.append({
                "rule_id": rule_id,
                "title": rule_titles.get(rule_id),
                "status": "not_testable" if is_correlation else "unavailable",
                "positive": None,
                "negative": None,
                "reason": (
                    "Correlation rules require a multi-event sequence check; "
                    "this check runs single-event Sigma fixtures only."
                    if is_correlation
                    else None
                ),
            })
            continue

        test_events = rule["metadata"].get("test_events")
        if not test_events:
            results.append({
                "rule_id": rule_id,
                "title": rule["metadata"]["title"],
                "status": "no_fixtures",
                "positive": None,
                "negative": None,
                "reason": "No positive and benign fixture pair is declared for this Sigma rule.",
            })
            continue

        positive = _run_fixture(rule, test_events.get("positive"))
        negative = _run_fixture(rule, test_events.get("negative"))
        if positive is None or negative is None or positive["matched"] is None or negative["matched"] is None:
            status = "missing_fixture"
        elif positive["matched"] and not negative["matched"]:
            status = "passed"
        else:
            status = "failed"

        results.append({
            "rule_id": rule_id,
            "title": rule["metadata"]["title"],
            "status": status,
            "positive": positive,
            "negative": negative,
        })

    passed = sum(result["status"] == "passed" for result in results)
    failed = sum(result["status"] == "failed" for result in results)
    tested = passed + failed
    if failed:
        overall_status = "failed"
    elif tested and tested == len(results):
        overall_status = "passed"
    elif tested:
        overall_status = "partial"
    else:
        overall_status = "not_testable"

    return {
        "technique_id": technique["id"],
        "technique_name": technique["name"],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": overall_status,
        "summary": {
            "mapped_rules": len(mapped_rule_ids),
            "tested_rules": tested,
            "passed_rules": passed,
            "failed_rules": failed,
            "untestable_rules": len(results) - tested,
        },
        "scope": "Loaded Sigma matcher only; collector delivery and persisted alert creation are not exercised.",
        "alert_created": False,
        "rules": results,
    }
