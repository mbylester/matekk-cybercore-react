"""MITRE coverage derived from rule IDs, test references, and the lab collector profile."""
from typing import Any

from ..rules.rule import CORRELATION, RULES


COLLECTED_WINDOWS_EVENTS = {
    "microsoft-windows-sysmon/operational": {
        "1", "3", "7", "8", "10", "11", "12", "13", "14", "22"
    },
    "security": {
        "4624", "4625", "4648", "4672", "4688", "4698", "4720", "4722",
        "4732", "4768", "4769", "1102",
    },
    "microsoft-windows-powershell/operational": {"4104"},
    "system": {"7045"},
}

_TECHNIQUES = (
    {
        "id": "T1204.002",
        "name": "Malicious File",
        "rule_ids": [4101],
        "test_cases": [
            "test_office_parent_spawning_script_host_alerts_with_context",
            "test_security_4688_office_child_is_normalized_and_detected",
        ],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Security", "event_ids": ["4688"]},
        ],
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "rule_ids": [4301, 4102],
        "test_cases": [
            "test_encoded_powershell_alerts_and_approved_admin_powershell_lookalike_does_not",
            "test_powershell_remote_download_and_dynamic_execution_alerts",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {
                "channel": "Microsoft-Windows-PowerShell/Operational",
                "event_ids": ["4104"],
            },
        ],
    },
    {
        "id": "T1218",
        "name": "System Binary Proxy Execution",
        "rule_ids": [4302],
        "test_cases": ["test_lolbin_matching_requires_expected_image_and_arguments"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]}
        ],
    },
    {
        "id": "T1003.001",
        "name": "LSASS Memory",
        "rule_ids": [4303],
        "test_cases": [
            "test_lsass_process_access_requires_target_and_selected_access_mask"
        ],
        "telemetry_alternatives": [
            {
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "event_ids": ["10"],
            }
        ],
    },
    {
        "id": "T1136.001",
        "name": "Create Account: Local Account",
        "rule_ids": [4201],
        "test_cases": ["test_windows_account_creation_alerts_with_subject_and_target"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4720"]}
        ],
    },
    {
        "id": "T1098.007",
        "name": "Additional Local or Domain Groups",
        "rule_ids": [4202],
        "test_cases": ["test_local_administrators_membership_addition_alerts"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4732"]}
        ],
    },
    {
        "id": "T1543.003",
        "name": "Windows Service",
        "rule_ids": [4304],
        "test_cases": ["test_persistence_and_log_clear_events_alert_with_structured_evidence"],
        "telemetry_alternatives": [{"channel": "System", "event_ids": ["7045"]}],
    },
    {
        "id": "T1053.005",
        "name": "Scheduled Task",
        "rule_ids": [4305],
        "test_cases": ["test_persistence_and_log_clear_events_alert_with_structured_evidence"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4698"]}],
    },
    {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "rule_ids": [4306],
        "test_cases": ["test_persistence_and_log_clear_events_alert_with_structured_evidence"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["1102"]}],
    },
    {
        "id": "T1110.001",
        "name": "Password Guessing",
        "rule_ids": [1201],
        "test_cases": [
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]}
        ],
    },
    {
        "id": "T1059.003",
        "name": "Windows Command Shell",
        "rule_ids": [],
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.002",
        "name": "Disable Windows Event Logging",
        "rule_ids": [],
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4719"]}
        ],
    },
)


def _configured_channel(channel: str) -> set[str]:
    return COLLECTED_WINDOWS_EVENTS.get(channel.casefold(), set())


def get_mitre_coverage() -> dict[str, Any]:
    loaded_rule_ids = {rule["id"] for rule in RULES}
    loaded_rule_ids.update(rule["id"] for rule in CORRELATION.values())
    techniques = []
    for item in _TECHNIQUES:
        telemetry = []
        for source in item["telemetry_alternatives"]:
            configured_ids = _configured_channel(source["channel"])
            required_ids = {str(event_id) for event_id in source["event_ids"]}
            telemetry.append(
                {
                    "channel": source["channel"],
                    "event_ids": source["event_ids"],
                    "configured": required_ids <= configured_ids,
                }
            )
        has_rule = any(rule_id in loaded_rule_ids for rule_id in item["rule_ids"])
        has_telemetry = any(source["configured"] for source in telemetry)
        has_tests = has_rule and bool(item["test_cases"])
        covered = has_rule and has_tests and has_telemetry
        if covered:
            state = "covered"
        elif not has_rule and not has_telemetry:
            state = "neither"
        elif has_telemetry and not has_rule:
            state = "telemetry_only"
        elif has_rule and not has_tests:
            state = "rule_without_test"
        else:
            state = "partial"
        techniques.append(
            {
                **item,
                "has_rule": has_rule,
                "has_tests": has_tests,
                "has_telemetry": has_telemetry,
                "covered": covered,
                "coverage_state": state,
                "telemetry": telemetry,
            }
        )
    return {
        "profile": "collector/fluent-bit-windows-lab.yaml",
        "techniques": techniques,
        "summary": {
            "total": len(techniques),
            "covered": sum(item["covered"] for item in techniques),
            "telemetry_only": sum(item["coverage_state"] == "telemetry_only" for item in techniques),
            "neither": sum(item["coverage_state"] == "neither" for item in techniques),
        },
        "note": (
            "Coverage is configuration and test presence, not proof of detection "
            "quality or real-world effectiveness."
        ),
    }
