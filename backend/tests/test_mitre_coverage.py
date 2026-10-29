import ast
from pathlib import Path

from ruamel.yaml import YAML

from app.services.mitre_coverage import (
    COLLECTED_WINDOWS_EVENTS,
    get_mitre_coverage,
)


ROOT = Path(__file__).resolve().parents[2]


def test_coverage_marks_covered_only_when_rule_test_and_telemetry_exist():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    covered = techniques["T1003.001"]
    assert covered["has_rule"] is True
    assert covered["has_tests"] is True
    assert covered["has_telemetry"] is True
    assert covered["covered"] is True

    telemetry_only = techniques["T1059.003"]
    assert telemetry_only["has_rule"] is False
    assert telemetry_only["has_telemetry"] is True
    assert telemetry_only["covered"] is False
    assert telemetry_only["coverage_state"] == "telemetry_only"

    neither = techniques["T1562.002"]
    assert neither["has_rule"] is False
    assert neither["has_telemetry"] is False
    assert neither["covered"] is False
    assert neither["coverage_state"] == "neither"


def test_all_coverage_test_references_exist_as_pytest_functions():
    test_names = set()
    for path in (ROOT / "backend" / "tests").glob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        test_names.update(
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )

    for technique in get_mitre_coverage()["techniques"]:
        if technique["has_rule"]:
            assert technique["test_cases"], technique["id"]
        for test_case in technique["test_cases"]:
            assert test_case in test_names, (technique["id"], test_case)


def test_coverage_telemetry_inventory_matches_windows_fluent_bit_profile():
    yaml = YAML(typ="safe")
    profile = yaml.load(
        (ROOT / "collector" / "fluent-bit-windows-lab.yaml").read_text(
            encoding="utf-8"
        )
    )
    tags_to_channel = {
        item["tag"]: item["channels"].casefold()
        for item in profile["pipeline"]["inputs"]
        if item["tag"].startswith("windows.")
    }
    configured = {channel: set() for channel in COLLECTED_WINDOWS_EVENTS}
    for filter_config in profile["pipeline"]["filters"]:
        tag = filter_config.get("match")
        if tag not in tags_to_channel or "regex" not in filter_config:
            continue
        channel = tags_to_channel[tag]
        for expression in filter_config["regex"]:
            event_filter = expression if isinstance(expression, str) else " ".join(expression)
            if event_filter.startswith("EventID "):
                import re

                match = re.search(r"\(([^)]+)\)", event_filter)
                if match:
                    configured[channel].update(match.group(1).split("|"))
                else:
                    configured[channel].update(
                        re.findall(r"\d+", event_filter.split(" ", 1)[1])
                    )

    assert configured == COLLECTED_WINDOWS_EVENTS
