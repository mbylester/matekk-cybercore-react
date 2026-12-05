"""Snapshot deterministic Sigma fixture match results for migration checks."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from ruamel.yaml import YAML  # noqa: E402

from app.ingestion.normalization import normalize_event  # noqa: E402
from app.models.detection import Batch  # noqa: E402
from app.rules.sigma_loader import load_sigma_rules  # noqa: E402


FIXTURE_FILES = ("phase3_events.yml", "collection_events.yml")


def _load_fixtures() -> dict[str, dict[str, Any]]:
    yaml = YAML(typ="safe")
    fixture_dir = BACKEND_ROOT / "tests" / "fixtures"
    fixtures: dict[str, dict[str, Any]] = {}
    for filename in FIXTURE_FILES:
        data = yaml.load(fixture_dir / filename) or {}
        fixtures.update(data.get("events", {}))
    return fixtures


def build_snapshot() -> dict[str, Any]:
    rules = load_sigma_rules()
    fixtures = _load_fixtures()
    results: list[dict[str, Any]] = []
    used_fixtures: set[str] = set()

    for rule in sorted(rules, key=lambda item: item["id"]):
        references = rule["metadata"].get("test_events")
        if not isinstance(references, dict) or set(references) != {"positive", "negative"}:
            continue
        if not all(isinstance(value, str) and value.strip() for value in references.values()):
            continue
        matches: dict[str, bool] = {}
        for polarity in ("positive", "negative"):
            fixture_id = references[polarity]
            if fixture_id not in fixtures:
                raise ValueError(f"rule {rule['id']}: missing fixture {fixture_id}")
            record = fixtures[fixture_id]
            used_fixtures.add(fixture_id)
            normalized = normalize_event(record)
            event = Batch(
                agent_id="phase3-fixture",
                hostname="phase3-lab",
                events=[normalized],
            ).events[0]
            matches[polarity] = bool(rule["matcher"](event))
        results.append(
            {
                "rule_id": rule["id"],
                "title": rule["metadata"]["title"],
                "matches": matches,
            }
        )

    return {
        "rule_count": len(rules),
        "fixture_rule_count": len(results),
        "fixture_ids": sorted(used_fixtures),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        required=True,
        help="Snapshot path; relative paths resolve from the repository root.",
    )
    args = parser.parse_args()

    output = Path(args.output)
    if not output.is_absolute():
        output = REPO_ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)

    text = json.dumps(build_snapshot(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    with output.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    display_path = (
        output.relative_to(REPO_ROOT).as_posix()
        if output.is_relative_to(REPO_ROOT)
        else output.as_posix()
    )
    print(f"wrote {display_path} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
