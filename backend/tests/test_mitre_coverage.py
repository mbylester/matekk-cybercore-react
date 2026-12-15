import ast
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.rules.rule import CORRELATION, RULES
from app.services import mitre_coverage
from app.services.collector_profile import load_collector_config
from app.services.mitre_coverage import (
    ATTACK_RELEASE,
    ATTACK_VERSION,
    COLLECTED_GENERIC_SOURCES,
    COLLECTED_LINUX_EVENTS,
    COLLECTED_WINDOWS_EVENTS,
    get_mitre_coverage,
)
from tools.generate_coverage import (
    build_coverage_artifacts,
    build_gap_csv,
)


ROOT = Path(__file__).resolve().parents[2]


def test_coverage_is_computed_once_for_concurrent_requests(monkeypatch):
    calls = []

    def compute_coverage(profile_name=None):
        calls.append(profile_name)
        time.sleep(0.05)
        return {
            "profile_name": profile_name,
            "profile_config": "collector/fluent-bit.yaml",
            "attack_version": ATTACK_VERSION,
            "attack_release": ATTACK_RELEASE,
            "techniques": [
                {
                    "id": "T1000",
                    "validated": True,
                    "claimed": True,
                    "has_tests": True,
                },
                {
                    "id": "T1001",
                    "validated": True,
                    "claimed": True,
                    "has_tests": True,
                },
            ],
            "summary": {
                "attack_validated": 0,
                "independently_validated_covered": 0,
            },
            "rule_inventory": [],
            "gaps": [],
            "gap_count": 0,
            "note": "",
        }

    monkeypatch.setattr(mitre_coverage, "compute_coverage", compute_coverage)
    mitre_coverage._cached_profile_coverage.cache_clear()
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(
                get_mitre_coverage,
                {"T1000": {"run_id": 1}},
                "windows",
            )
            second = executor.submit(
                get_mitre_coverage,
                {"T1000": {"run_id": 1}, "T1001": {"run_id": 2}},
                "windows",
            )
            first_result = first.result()
            second_result = second.result()

        assert calls == ["windows"]
        assert first_result["summary"]["attack_validated"] == 1
        assert second_result["summary"]["attack_validated"] == 2
        first_result["summary"]["attack_validated"] = 99
        assert (
            get_mitre_coverage(profile_name="windows")["summary"]["attack_validated"]
            == 0
        )
    finally:
        mitre_coverage._cached_profile_coverage.cache_clear()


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
    assert newly_covered["has_tests"] is True
    assert newly_covered["has_telemetry"] is True
    assert newly_covered["covered"] is True
    assert newly_covered["coverage_state"] == "covered"
    for technique_id in ("T1560.002", "T1041", "T1134.003", "T1202"):
        technique = techniques[technique_id]
        assert technique["has_rule"] is True
        assert technique["has_tests"] is True
        assert technique["has_telemetry"] is True
        assert technique["coverage_state"] == "covered"
        assert technique["attack_validated"] is False
    assert coverage["profile_name"] == "windows"
    assert coverage["summary"]["by_state"]["rule_without_test"] == 0
    assert all(
        technique["has_tests"]
        for technique in coverage["techniques"]
        if technique["has_rule"] and technique["coverage_state"] != "not_applicable"
    )


def test_coverage_rule_ids_come_from_rule_attack_metadata():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    assert techniques["T1021.004"]["rule_ids"] == [1003]
    assert techniques["T1059.004"]["rule_ids"] == [4001]
    assert techniques["T1105"]["rule_ids"] == [4002, 5724, 9208]
    assert techniques["T1496"]["rule_ids"] == [4003]
    assert techniques["T1548.001"]["rule_ids"] == [4004]
    assert techniques["T1547.001"]["rule_ids"] == [5004, 5005, 5138]
    assert techniques["T1053.006"]["rule_ids"] == [5645, 6008]
    assert techniques["T1547.013"]["rule_ids"] == [5744, 6014]
    assert techniques["T1558.003"]["rule_ids"] == [5010, 5107, 6019]
    assert techniques["T1558.004"]["rule_ids"] == [5108, 5712, 6020, 9207]
    assert techniques["T1003.007"]["rule_ids"] == [5145, 5676, 6021]
    assert techniques["T1070.002"]["rule_ids"] == [5741, 6022]
    assert techniques["T1555.005"]["rule_ids"] == [5159, 5872, 6023]
    assert techniques["T1110.001"]["rule_ids"] == [1001, 1002, 1100, 1201, 5102, 5213]
    assert techniques["T1110.002"]["rule_ids"] == [5147]
    assert techniques["T1110.003"]["rule_ids"] == [5148]
    assert techniques["T1110.002"]["covered"] is True
    assert techniques["T1110.003"]["covered"] is True
    assert techniques["T1110.002"]["coverage_state"] == "covered"
    assert techniques["T1110.003"]["coverage_state"] == "covered"
    assert techniques["T1110.004"]["rule_ids"] == []
    assert techniques["T1110.004"]["covered"] is False
    assert techniques["T1110.004"]["coverage_state"] == "neither"
    assert techniques["T1110.004"]["has_tests"] is True
    assert techniques["T1110.001"]["rules"][0]["source"] == "log"
    assert techniques["T1110.001"]["rules"][0]["platform"] == "linux"
    assert techniques["T1110.001"]["rules"][0]["required_fields"] == ["log", "src_ip", "user"]
    assert techniques["T1021.004"]["has_tests"] is True
    assert techniques["T1021.004"]["has_telemetry"] is False
    assert techniques["T1021.004"]["covered"] is False
    assert all("count" not in item for item in coverage["techniques"])
    assert techniques["T1046"]["rule_ids"] == [5141, 5211, 5212, 6007]
    assert techniques["T1046"]["has_tests"] is True
    assert techniques["T1046"]["has_telemetry"] is True
    assert techniques["T1046"]["covered"] is True
    assert techniques["T1046"]["attack_validated"] is False
    assert techniques["T1046"]["covered"] is True

    mapped_ids = set()
    for rule in [*RULES, *CORRELATION.values()]:
        mitre = rule.get("mitre") or rule.get("metadata", {}).get("mitre")
        if mitre:
            mapped_ids.add(mitre["id"])
        mapped_ids.update(
            tag[len("attack."):].upper()
            for tag in rule.get("tags", [])
            if isinstance(tag, str) and tag.casefold().startswith("attack.t")
        )
    assert mapped_ids <= set(techniques)


def test_coverage_preserves_collection_gaps_and_generic_dns_telemetry():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    expected_covered = {
        "T1005": [5501, 9224],
        "T1025": [5502, 9225],
        "T1039": [5503, 9226],
        "T1056": [5504, 5505, 5506, 5507, 5508, 5867, 5868, 5869, 5870],
        "T1056.001": [5505, 5867, 9227],
        "T1056.002": [5506, 5868],
        "T1056.003": [5507, 5869],
        "T1056.004": [5508, 5870, 9228],
    }
    for technique_id, rule_ids in expected_covered.items():
        technique = techniques[technique_id]
        assert technique["rule_ids"] == rule_ids
        assert technique["has_tests"] is True
        assert technique["coverage_state"] == "covered"
        assert technique["telemetry_gaps"] == []
        assert technique["status"] == "fully_covered"

    for technique_id, rule_ids in {
        "T1074": [5509, 5510, 9225],
        "T1074.001": [5510, 9224, 9226, 9227],
    }.items():
        technique = techniques[technique_id]
        assert technique["rule_ids"] == rule_ids
        assert technique["has_tests"] is True
        assert technique["has_telemetry"] is True
        assert technique["coverage_state"] == "covered"
        assert technique["telemetry_gaps"] == []

    assert techniques["T1074.001"]["parent"] == "T1074"
    assert COLLECTED_GENERIC_SOURCES["dns"] == {"*"}

    dns = techniques["T1071.004"]
    assert 5203 in dns["rule_ids"]
    assert dns["test_cases"] == [
        "test_rule_5203_dns_high_volume_positive",
        "test_rule_5203_dns_high_volume_negative",
    ]
    assert dns["has_telemetry"] is True
    assert dns["covered"] is True
    assert techniques["T1590.002"]["rule_ids"] == [5940]


def test_sysmon_partial_techniques_have_compatible_configured_telemetry():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    expected_event_ids = {
        "T1074": {"11"},
        "T1074.001": {"11"},
        "T1006": {"9"},
        "T1014": {"6"},
        "T1055.012": {"25"},
        "T1055.013": {"25"},
        "T1564.010": {"25"},
        "T1123": {"12", "13", "14"},
        "T1125": {"12", "13", "14"},
    }
    for technique_id, event_ids in expected_event_ids.items():
        technique = techniques[technique_id]
        assert technique["has_rule"] is True
        assert technique["has_tests"] is True
        assert technique["has_telemetry"] is True
        assert technique["status"] == "fully_covered"
        assert any(
            telemetry["channel"] == "Microsoft-Windows-Sysmon/Operational"
            and telemetry["configured"]
            and telemetry["rule_compatible"]
            and event_ids.intersection(telemetry["event_ids"])
            for telemetry in technique["telemetry"]
        )

    scan_technique = techniques["T1595.001"]
    assert scan_technique["has_rule"] is True
    assert scan_technique["has_tests"] is True
    assert scan_technique["has_telemetry"] is True
    assert scan_technique["status"] == "fully_covered"
    assert any(
        telemetry["channel"] == "firewall"
        and telemetry["configured"]
        and telemetry["rule_compatible"]
        for telemetry in scan_technique["telemetry"]
    )


def test_parent_and_hardware_coverage_uses_loaded_sigma_attack_tags():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    for technique_id, rule_ids in {
        "T1052": [5885, 5993],
        "T1561": [5887, 5893, 5995],
        "T1568": [5860, 5861, 5973],
        "T1614": [5900, 6000],
        "T1200": [6050],
        "T1074.002": [5994, 6051],
        "T1091": [5992, 6052],
    }.items():
        technique = techniques[technique_id]
        assert technique["rule_ids"] == rule_ids
        assert technique["has_tests"] is True
        assert technique["has_telemetry"] is True
        assert technique["status"] == "fully_covered"


def test_coverage_uses_only_the_selected_profile_and_required_source_fields():
    linux = get_mitre_coverage(profile_name="linux")
    techniques = {item["id"]: item for item in linux["techniques"]}

    assert linux["profile_name"] == "linux"
    assert linux["profile"] == "collector/fluent-bit-linux.yaml"
    assert techniques["T1021.004"]["has_telemetry"] is True
    assert techniques["T1021.004"]["covered"] is True
    assert techniques["T1110.001"]["has_telemetry"] is True
    assert techniques["T1110.001"]["covered"] is True
    assert techniques["T1059.004"]["has_telemetry"] is False
    assert techniques["T1059.004"]["covered"] is False
    assert techniques["T1105"]["has_telemetry"] is False
    assert any(
        "EXECVE fields are not parsed" in item["field_contract"]
        for item in techniques["T1059.004"]["telemetry"]
    )


def test_phase5_supported_credential_and_persistence_rules_are_fully_covered():
    coverage = get_mitre_coverage(profile_name="windows")
    techniques = {item["id"]: item for item in coverage["techniques"]}

    for technique_id, rule_id in (
        ("T1552.006", 5157),
        ("T1555.003", 5158),
        ("T1555.005", 5159),
        ("T1556.001", 5160),
        ("T1556.008", 5161),
        ("T1037.001", 5162),
        ("T1037.003", 5163),
        ("T1053.002", 5164),
        ("T1547.004", 5165),
        ("T1547.009", 5166),
        ("T1547.014", 5167),
        ("T1546.010", 5168),
        ("T1546.015", 5169),
        ("T1562.002", 5170),
        ("T1070.004", 5171),
        ("T1021.002", 5172),
        ("T1218.003", 5173),
    ):
        technique = techniques[technique_id]
        assert technique["status"] == "fully_covered"
        assert rule_id in technique["rule_ids"]
        assert technique["has_tests"] is True
        assert technique["has_telemetry"] is True


def test_coverage_profile_can_be_selected_from_the_api_environment(monkeypatch):
    monkeypatch.setenv("MATEKK_TELEMETRY_PROFILE", "linux")
    coverage = get_mitre_coverage()
    assert coverage["profile_name"] == "linux"
    assert coverage["profile"] == "collector/fluent-bit-linux.yaml"


def test_out_of_scope_techniques_are_separate_and_excluded_from_coverage():
    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}

    resource_development = techniques["T1583"]
    assert resource_development["status"] == "not_applicable"
    assert resource_development["out_of_scope_reason"]
    assert resource_development["covered"] is False
    assert resource_development["claimed_covered"] is False
    assert coverage["summary"]["by_status"]["not_applicable"] == coverage["summary"]["out_of_scope"]
    assert coverage["summary"]["out_of_scope"] > 0
    assert coverage["summary"]["by_tactic"]["resource-development"]["in_scope_total"] == 0
    assert coverage["summary"]["by_tactic"]["resource-development"]["fully_covered_percentage"] is None

    layer = next(
        entry
        for entry in build_coverage_artifacts()[1]["techniques"]
        if entry["techniqueID"] == "T1583"
    )
    assert layer["enabled"] is False
    assert "not applicable:" in layer["comment"]


def test_after_state_gap_csv_includes_uncovered_and_out_of_scope_reasons():
    coverage = get_mitre_coverage()
    csv_text = build_gap_csv(coverage)

    assert csv_text.startswith(
        "technique_id,name,tactic,has_rule,has_test,has_telemetry,status,"
        "data_source_needed,platform"
    )
    assert "T1583" in csv_text
    assert "outside the monitored Windows/Linux lab profiles" in csv_text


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

    # generated_at is an export timestamp, not a coverage assertion.
    assert {key: value for key, value in exported_matrix.items() if key != "generated_at"} == {
        key: value for key, value in matrix.items() if key != "generated_at"
    }
    assert exported_layer == layer
    assert exported_matrix["attack_version"] == ATTACK_RELEASE
    assert exported_layer["versions"]["attack"] == ATTACK_VERSION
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
    profile = load_collector_config(ROOT / "collector" / "fluent-bit.yaml")
    configured = {channel: set() for channel in COLLECTED_WINDOWS_EVENTS}
    filters_by_tag = {}
    for filter_config in profile["pipeline"]["filters"]:
        if filter_config.get("name") != "grep":
            continue
        filters_by_tag.setdefault(filter_config.get("match"), []).append(
            filter_config.get("regex", [])
        )

    def event_filter_text(expression):
        return expression if isinstance(expression, str) else " ".join(expression)

    for input_config in profile["pipeline"]["inputs"]:
        tag = input_config.get("tag")
        channels = {
            channel.strip().casefold()
            for channel in str(input_config.get("channels", "")).split(",")
            if channel.strip()
        }
        event_filters = [
            event_filter_text(expression)
            for regex_group in filters_by_tag.get(tag, [])
            for expression in regex_group
            if event_filter_text(expression).startswith("EventID ")
        ]
        allowed_ids = set()
        for event_filter in event_filters:
            match = re.search(r"\(([^)]+)\)", event_filter)
            allowed_ids.update(
                match.group(1).split("|")
                if match
                else re.findall(r"\d+", event_filter.split(" ", 1)[1])
            )
        if not event_filters:
            allowed_ids = {"*"}

        for channel in channels.intersection(configured):
            if "*" in configured[channel] or "*" in allowed_ids:
                configured[channel] = {"*"}
            else:
                configured[channel].update(allowed_ids)

    assert configured == COLLECTED_WINDOWS_EVENTS
    assert COLLECTED_WINDOWS_EVENTS["microsoft-windows-wmi-activity/operational"] == {
        "5857",
        "5858",
        "5859",
        "5860",
        "5861",
    }
    assert COLLECTED_WINDOWS_EVENTS["microsoft-windows-taskscheduler/operational"] == {
        "106",
        "140",
        "141",
        "200",
        "201",
    }
    assert COLLECTED_WINDOWS_EVENTS["microsoft-windows-windows defender/operational"] == {
        "1116",
        "1117",
        "1118",
        "1119",
        "5001",
        "5007",
    }
    assert {
        "4657",
        "4663",
        "4697",
        "4702",
        "4719",
        "5140",
        "5145",
    } <= COLLECTED_WINDOWS_EVENTS["security"]


def test_coverage_telemetry_inventory_matches_linux_fluent_bit_profile():
    from tools.validate_rules import read_profiles

    linux_profile = read_profiles()["linux"]
    assert {
        channel: linux_profile[channel]
        for channel in COLLECTED_LINUX_EVENTS
    } == COLLECTED_LINUX_EVENTS
    assert {
        "linux-auth",
        "linux-auditd",
        "linux-journal",
        "linux-cron",
        "linux-syslog",
    } <= set(linux_profile)

def test_native_collector_profiles_have_compatible_rule_telemetry():
    cases = {
        "ndr": ("T1071.001", {"suricata_alert", "zeek"}),
        "cloud": ("T1562.008", {"aws_cloudtrail"}),
        "yara": ("T1027.001", {"yara"}),
        "windows_etw": ("T1106", {"windows-silketw"}),
    }
    for profile_name, (technique_id, channels) in cases.items():
        coverage = get_mitre_coverage(profile_name=profile_name)
        technique = next(item for item in coverage["techniques"] if item["id"] == technique_id)
        assert technique["has_telemetry"] is True, profile_name
        assert any(
            item["channel"] in channels
            and item["configured"]
            and item["rule_compatible"]
            for item in technique["telemetry"]
        ), profile_name
        if profile_name in {"cloud", "yara", "threat_intel"}:
            assert coverage["profile_config"] is None

    cloud = get_mitre_coverage(profile_name="cloud")
    m365 = next(item for item in cloud["techniques"] if item["id"] == "T1114.003")
    assert any(
        item["channel"] == "m365_audit"
        and item["configured"]
        and item["rule_compatible"]
        for item in m365["telemetry"]
    )


def test_coverage_dns_telemetry_inventory_matches_fluent_bit_profile():
    from tools.validate_rules import read_profiles

    default_profile = read_profiles()["default"]
    assert {
        source: default_profile[source]
        for source in COLLECTED_GENERIC_SOURCES
    } == COLLECTED_GENERIC_SOURCES

    profile = load_collector_config(ROOT / "collector" / "fluent-bit.yaml")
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
    from app.services.collector_profile import lua_source_types

    lua_filters = [
        item
        for item in filters
        if item.get("name") == "lua" and item.get("match") == "events.suricata_dns"
    ]
    assert len(lua_filters) == 1
    assert lua_filters[0].get("call") == "normalize_dns"
    assert "dns" in lua_source_types(
        lua_filters[0]["script"], ROOT / "collector" / "fluent-bit.yaml"
    )
    assert any(
        item.get("name") == "record_modifier"
        and item.get("match") == "events.suricata_dns"
        and "platform generic" in item.get("record", [])
        for item in filters
    )
    assert (
        ROOT / "collector" / "parsers" / "suricata_dns.lua"
    ).is_file()
