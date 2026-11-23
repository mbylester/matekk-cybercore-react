import ast
import json
from pathlib import Path

from ruamel.yaml import YAML

from app.rules.rule import CORRELATION, RULES
from app.services.mitre_coverage import (
    COLLECTED_GENERIC_SOURCES,
    COLLECTED_LINUX_EVENTS,
    COLLECTED_WINDOWS_EVENTS,
    get_mitre_coverage,
)
from tools.generate_coverage import build_coverage_artifacts


ROOT = Path(__file__).resolve().parents[2]


def test_coverage_marks_covered_only_when_rule_test_and_telemetry_exist():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}
    assert len(techniques) == len(coverage["techniques"])

    covered = techniques["T1003.001"]
    assert covered["has_rule"] is True
    assert covered["has_tests"] is True
    assert covered["has_telemetry"] is True
    assert covered["covered"] is True
    assert covered["validation_basis"] == "unit_test_references"
    assert covered["attack_validated"] is False
    assert coverage["summary"]["attack_validated"] == 0

    telemetry_only = techniques["T1059.003"]
    assert telemetry_only["has_rule"] is True
    assert telemetry_only["has_telemetry"] is True
    assert telemetry_only["covered"] is True
    assert telemetry_only["coverage_state"] == "covered"

    newly_covered = techniques["T1562.002"]
    assert newly_covered["has_rule"] is True
    assert newly_covered["has_telemetry"] is True
    assert newly_covered["covered"] is True
    assert newly_covered["coverage_state"] == "covered"

    unassessed = techniques["T1583.003"]
    assert unassessed["has_rule"] is False
    assert unassessed["covered"] is False
    assert unassessed["coverage_state"] == "telemetry_unassessed"

    for tid in ("T1005", "T1025", "T1039", "T1074", "T1074.001"):
        assert techniques[tid]["covered"] is True
        assert techniques[tid]["coverage_state"] == "covered"


def test_coverage_rule_ids_come_from_rule_attack_metadata():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    assert techniques["T1021.004"]["rule_ids"] == [1003]
    assert techniques["T1059.004"]["rule_ids"] == [4001]
    assert techniques["T1105"]["rule_ids"] == [4002, 5724, 9208]
    assert techniques["T1496"]["rule_ids"] == [4003]
    assert techniques["T1548.001"]["rule_ids"] == [4004]
    assert techniques["T1547.001"]["rule_ids"] == [5004, 5005, 5138]
    assert techniques["T1110.001"]["rule_ids"] == [1001, 1002, 1100, 1201, 5102]
    for technique_id in ("T1110.002", "T1110.003", "T1110.004"):
        assert techniques[technique_id]["rule_ids"] == techniques["T1110.001"]["rule_ids"]
        assert techniques[technique_id]["coverage_state"] == "covered"
    assert techniques["T1110.001"]["rules"][0]["source"] == "log"
    assert techniques["T1110.001"]["rules"][0]["platform"] == "linux"
    assert techniques["T1110.001"]["rules"][0]["required_fields"] == ["log", "src_ip", "user"]
    assert techniques["T1021.004"]["has_tests"] is True
    assert techniques["T1021.004"]["has_telemetry"] is True
    assert techniques["T1021.004"]["covered"] is True
    assert all("count" not in item for item in coverage["techniques"])
    assert techniques["T1046"]["rule_ids"] == [5141]
    assert techniques["T1046"]["has_tests"] is True
    assert techniques["T1046"]["has_telemetry"] is True
    assert techniques["T1046"]["covered"] is True
    assert techniques["T1046"]["attack_validated"] is False

    mapped_ids = set()
    for rule in [*RULES, *CORRELATION.values()]:
        mitre = rule.get("mitre") or rule.get("metadata", {}).get("mitre")
        if mitre:
            mapped_ids.add(mitre["id"])
    assert mapped_ids <= set(techniques)


def test_rule_5203_dns_coverage_uses_named_tests_and_configured_source():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}
    dns = techniques["T1071.004"]

    assert 5203 in dns["rule_ids"]
    assert any(rule["id"] == 5203 for rule in dns["rules"])
    assert dns["test_cases"] == [
        "test_rule_5203_dns_high_volume_positive",
        "test_rule_5203_dns_high_volume_negative",
    ]
    assert dns["has_rule"] is True
    assert dns["has_tests"] is True
    assert dns["telemetry"] == [
        {"channel": "dns", "event_ids": ["*"], "configured": True}
    ]
    assert dns["has_telemetry"] is True
    assert dns["coverage_state"] == "covered"
    assert techniques["T1590.002"]["rule_ids"] == [5940]
    assert techniques["T1590.002"]["coverage_state"] == "covered"
    assert techniques["T1590.003"]["rule_ids"] == []
    assert techniques["T1590.003"]["coverage_state"] == "telemetry_unassessed"


def test_collection_techniques_have_rules_and_explicit_telemetry_gaps():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}
    expected_covered = {
        "T1005": [5501, 9224],
        "T1025": [5502, 9225],
        "T1039": [5503, 9226],
        "T1056": [5504],
        "T1056.001": [5505, 5867, 9227],
        "T1056.002": [5506, 5868],
        "T1056.003": [5507, 5869],
        "T1056.004": [5508, 5870, 9228],
        "T1074": [5509, 9225],
        "T1074.001": [5510, 9224, 9226, 9227],
    }
    for technique_id, rule_ids in expected_covered.items():
        assert techniques[technique_id]["rule_ids"] == rule_ids
        assert techniques[technique_id]["has_tests"] is True
        assert techniques[technique_id]["coverage_state"] == "covered"
        assert techniques[technique_id]["telemetry_gaps"] == []
    assert techniques["T1074.001"]["parent"] == "T1074"


def test_exported_attack_coverage_artifacts_match_live_coverage():
    matrix, layer = build_coverage_artifacts()
    exported_matrix = json.loads(
        (ROOT / "backend" / "attack_coverage.json").read_text(encoding="utf-8")
    )
    exported_layer = json.loads(
        (ROOT / "backend" / "attack_navigator_layer.json").read_text(
            encoding="utf-8"
        )
    )

    assert exported_matrix == matrix
    assert exported_layer == layer
    assert exported_matrix["attack_version"] == "16"
    assert any(
        rule["id"] == 5141 and rule["mitre"] == "T1046"
        for rule in exported_matrix["rules"]
    )
    nmap_technique = next(
        item for item in exported_layer["techniques"] if item["techniqueID"] == "T1046"
    )
    assert nmap_technique["score"] == 40
    assert nmap_technique["color"] == "#f1c40f"


def test_loaded_rules_expose_identity_severity_source_and_requirements():
    for rule in RULES:
        assert isinstance(rule["id"], int) and rule["id"] > 0
        assert rule["desc"]
        assert isinstance(rule["level"], int)
        assert rule["source"] in {"log", "fim", "process"}
        assert rule["platform"]
        metadata = rule.get("metadata", {})
        assert rule.get("required_fields") or metadata.get("required_fields")
        assert rule.get("matcher") or rule.get("_rx")

    for rule in CORRELATION.values():
        assert isinstance(rule["id"], int) and rule["id"] > 0
        assert rule["desc"]
        assert isinstance(rule["level"], int)
        assert rule["source"] in {"log", "fim", "process"}
        assert rule["platform"]
        assert rule["required_fields"]
        assert rule["count"] > 1
        assert rule["window"] > 0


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
        assert technique["has_tests"] is bool(technique["test_cases"]), technique["id"]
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


def test_coverage_telemetry_inventory_matches_linux_fluent_bit_profile():
    from tools.validate_rules import read_profiles

    linux_profile = read_profiles()["linux"]
    assert {
        channel: linux_profile[channel]
        for channel in COLLECTED_LINUX_EVENTS
    } == COLLECTED_LINUX_EVENTS


def test_coverage_dns_telemetry_inventory_matches_fluent_bit_profile():
    from tools.validate_rules import read_profiles

    default_profile = read_profiles()["default"]
    assert {
        source: default_profile[source]
        for source in COLLECTED_GENERIC_SOURCES
    } == COLLECTED_GENERIC_SOURCES

    yaml = YAML(typ="safe")
    profile = yaml.load((ROOT / "collector" / "fluent-bit.yaml").read_text(encoding="utf-8"))
    inputs = {
        item["tag"]: item
        for item in profile["pipeline"]["inputs"]
        if item.get("tag") == "events.suricata_dns"
    }
    assert inputs["events.suricata_dns"]["name"] == "tail"
    assert inputs["events.suricata_dns"]["parser"] == "json"
    filters = profile["pipeline"]["filters"]
    assert any(
        item.get("name") == "lua"
        and item.get("match") == "events.suricata_dns"
        and item.get("script")
        == "${MATEKK_ROOT}\\collector\\parsers\\suricata_dns.lua"
        and item.get("call") == "normalize_dns"
        for item in filters
    )
    assert any(
        item.get("name") == "record_modifier"
        and item.get("match") == "events.suricata_dns"
        and "source_type dns" in item.get("record", [])
        and "platform generic" in item.get("record", [])
        for item in filters
    )
    assert (
        ROOT / "collector" / "parsers" / "suricata_dns.lua"
    ).is_file()
