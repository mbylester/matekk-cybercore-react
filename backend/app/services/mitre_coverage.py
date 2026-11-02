"""MITRE coverage derived from rule metadata, tests, and the lab collector profile."""
from typing import Any

from ..rules.rule import CORRELATION, RULES
from .correlation_engine import correlation_engine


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
COLLECTED_LINUX_EVENTS = {
    "linux-auth": {"*"},
    "linux-auditd": {"*"},
}

_TECHNIQUES = (
    {
        "id": "T1204.002",
        "name": "Malicious File",
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Security", "event_ids": ["4688"]},
        ],
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "test_cases": [
            "test_encoded_powershell_alerts_and_approved_admin_powershell_lookalike_does_not",
            "test_powershell_remote_download_and_dynamic_execution_alerts",
            "test_powershell_benign_lookalikes_do_not_alert",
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
        "test_cases": ["test_lolbin_matching_requires_expected_image_and_arguments"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]}
        ],
    },
    {
        "id": "T1003.001",
        "name": "LSASS Memory",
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
        "name": "Create Account",
        "test_cases": [
            "test_windows_account_creation_alerts_with_subject_and_target",
            "test_windows_account_creation_requires_event_4720_and_target",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4720"]}
        ],
    },
    {
        "id": "T1098.007",
        "name": "Additional Local or Domain Groups",
        "test_cases": [
            "test_local_administrators_membership_addition_alerts",
            "test_non_admin_group_membership_change_is_not_flagged",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4732"]}
        ],
    },
    {
        "id": "T1543.003",
        "name": "Windows Service",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "System", "event_ids": ["7045"]}],
    },
    {
        "id": "T1053.005",
        "name": "Scheduled Task",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4698"]}],
    },
    {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["1102"]}],
    },
    {
        "id": "T1110.001",
        "name": "Password Guessing",
        "test_cases": [
            "test_ssh_bruteforce_requires_five_failures_within_sixty_seconds",
            "test_ssh_failures_outside_sixty_seconds_do_not_complete_correlation",
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
            "test_repeated_windows_failures_outside_five_minutes_do_not_correlate",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]}
        ],
    },
    {
        "id": "T1059.003",
        "name": "Windows Command Shell",
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.002",
        "name": "Disable Windows Event Logging",
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4719"]}
        ],
    },
    {
        "id": "T1021.004",
        "name": "SSH",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1059.004",
        "name": "Unix Shell",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1496",
        "name": "Resource Hijacking",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1548.003",
        "name": "Sudo and Sudo Caching",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auth", "event_ids": ["*"]}],
    },
    {
        "id": "T1548.001",
        "name": "Setuid and Setgid",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [],
    },
    {"id": "T1053.003", "name": "Cron", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}]},
    {"id": "T1543.002", "name": "Systemd Service", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}]},
    {"id": "T1546.003", "name": "WMI Event Subscription", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1547.001", "name": "Registry Run Keys / Startup Folder", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
    ]},
    {"id": "T1548.002", "name": "Bypass User Account Control", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1134", "name": "Access Token Manipulation", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1003.002", "name": "Security Account Manager", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1558.003", "name": "Kerberoasting", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4769"]},
    ]},
    {"id": "T1087", "name": "Account Discovery", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1569.002", "name": "Service Execution", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1021.006", "name": "Windows Remote Management", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1021.001", "name": "Remote Desktop Protocol", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4624"]},
    ]},
    {"id": "T1490", "name": "Inhibit System Recovery", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1486", "name": "Data Encrypted for Impact", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1489", "name": "Service Stop", "test_cases": [], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1560", "name": "Archive Collected Data", "test_cases": [], "telemetry_alternatives": []},
    {"id": "T1071.004", "name": "DNS", "test_cases": [], "telemetry_alternatives": []},
    {"id": "T1552.001", "name": "Credentials In Files", "test_cases": [], "telemetry_alternatives": []},
    {"id": "T1003.003", "name": "NTDS", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1003.008", "name": "/etc/passwd and /etc/shadow", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}]},
    {"id": "T1018", "name": "Remote System Discovery", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1046", "name": "Network Service Discovery", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Security", "event_ids": ["4688"]},
        {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
    ]},
    {"id": "T1047", "name": "Windows Management Instrumentation", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1059.007", "name": "JavaScript", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1069.002", "name": "Domain Groups", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1078", "name": "Valid Accounts", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4624", "4648", "4672"]}]},
    {"id": "T1098", "name": "Account Manipulation", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4722"]}]},
    {"id": "T1127.001", "name": "MSBuild", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1197", "name": "BITS Jobs", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1218.004", "name": "InstallUtil", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1218.005", "name": "Mshta", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1218.007", "name": "Msiexec", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1218.010", "name": "Regsvr32", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1218.011", "name": "Rundll32", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1552.004", "name": "Private Keys", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}]},
    {"id": "T1555.004", "name": "Windows Credential Manager", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}]},
    {"id": "T1558.004", "name": "AS-REP Roasting", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4768"]}]},
    {"id": "T1562.001", "name": "Disable or Modify Tools", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [
        {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        {"channel": "Security", "event_ids": ["4688"]},
    ]},
    {"id": "T1562.012", "name": "Disable or Modify Linux Audit System", "test_cases": [
        "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
    ], "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}]},
)


def _configured_channel(channel: str) -> set[str]:
    normalized = channel.casefold()
    return COLLECTED_WINDOWS_EVENTS.get(
        normalized, COLLECTED_LINUX_EVENTS.get(normalized, set())
    )


def _rule_details(rule: dict[str, Any]) -> dict[str, Any]:
    metadata = rule.get("metadata", {})
    required_fields = rule.get("required_fields")
    if not required_fields and isinstance(metadata, dict):
        required_fields = metadata.get("required_fields", [])
    return {
        "id": rule["id"],
        "description": rule.get("desc") or rule.get("description") or rule.get("title"),
        "severity": rule["level"],
        "source": rule.get("source"),
        "platform": rule.get("platform"),
        "required_fields": required_fields or [],
    }


def _rule_mitre_ids(rule: dict[str, Any]) -> list[str]:
    metadata = rule.get("metadata", {})
    mitre = rule.get("mitre")
    if mitre is None and isinstance(metadata, dict):
        mitre = metadata.get("mitre")
    if isinstance(mitre, dict):
        technique_id = mitre.get("id")
        return [technique_id] if isinstance(technique_id, str) else []
    if isinstance(mitre, list):
        return [value for value in mitre if isinstance(value, str)]
    return []


def get_mitre_coverage(
    verified_techniques: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    verified = verified_techniques or {}
    rules_by_technique: dict[str, list[dict[str, Any]]] = {}
    custom_rules = [
        {
            "id": rule["id"],
            "title": rule["title"],
            "description": rule["description"],
            "source": "correlation",
            "platform": None,
            "level": rule["level"],
            "mitre": rule["mitre"],
            "required_fields": (
                [rule["field"]] if rule["type"] == "first_seen" else []
            ),
        }
        for rule in correlation_engine.rules
    ]
    for rule in [*RULES, *CORRELATION.values(), *custom_rules]:
        for technique_id in _rule_mitre_ids(rule):
            rules_by_technique.setdefault(technique_id, []).append(_rule_details(rule))

    techniques = []
    for item in _TECHNIQUES:
        rules = sorted(rules_by_technique.get(item["id"], []), key=lambda rule: rule["id"])
        rule_ids = [rule["id"] for rule in rules]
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
        has_rule = bool(rule_ids)
        has_telemetry = any(source["configured"] for source in telemetry)
        has_tests = has_rule and bool(item["test_cases"])
        covered = has_rule and has_tests and has_telemetry
        validation_evidence = verified.get(item["id"])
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
                "rules": rules,
                "rule_ids": rule_ids,
                "has_rule": has_rule,
                "has_tests": has_tests,
                "has_telemetry": has_telemetry,
                "covered": covered,
                "claimed_covered": covered,
                "validation_basis": (
                    "reviewed_evaluation_run"
                    if validation_evidence is not None
                    else "unit_test_references" if has_tests else "none"
                ),
                "validation_evidence": validation_evidence,
                "attack_validated": validation_evidence is not None,
                "coverage_state": state,
                "telemetry": telemetry,
            }
        )
    return {
        "profile": (
            "collector/fluent-bit-windows-lab.yaml and "
            "collector/fluent-bit-linux.yaml"
        ),
        "techniques": techniques,
        "summary": {
            "total": len(techniques),
            "covered": sum(item["covered"] for item in techniques),
            "telemetry_only": sum(item["coverage_state"] == "telemetry_only" for item in techniques),
            "neither": sum(item["coverage_state"] == "neither" for item in techniques),
            "claimed_covered": sum(item["claimed_covered"] for item in techniques),
            "attack_validated": sum(item["attack_validated"] for item in techniques),
        },
        "note": (
            "Coverage requires a loaded rule, named tests, and at least one "
            "configured telemetry alternative. It does not prove that every "
            "mapped rule is collected or measure detection quality or "
            "real-world effectiveness. Test references are not run-result "
            "evidence; fixture coverage is not attack "
            "validation. ATT&CK validation is limited to techniques in a "
            "reviewer-approved evaluation run that met sample and metric thresholds."
        ),
    }
