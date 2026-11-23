"""MITRE ATT&CK v14 coverage derived from rule metadata, tests, and telemetry.

The authoritative technique universe is loaded from the MITRE ATT&CK v14
Enterprise STIX bundle (``backend/app/data/attack_v14_techniques.json``).
Coverage is computed dynamically: a technique is *claimed* when at least one
loaded rule maps to it, and *validated* when it additionally has named test
references and configured collector telemetry.  Claimed coverage without
validation is reported separately so operators do not overstate detection
quality.
"""
from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..rules.rule import CORRELATION, PARENT_ROLLUPS, RULES
from ..rules.sigma_loader import load_sigma_rules

ATTACK_VERSION = "14"
ATTACK_RELEASE = "14.1"
ATTACK_DATA_PATH = Path(__file__).resolve().parents[2] / "app" / "data" / "attack_v14_techniques.json"
TELEMETRY_PROFILE_ROOT = Path(
    os.environ.get(
        "TELEMETRY_PROFILE_ROOT",
        str(Path(__file__).resolve().parents[3] / "collector"),
    )
)

COLLECTED_WINDOWS_EVENTS = {
    "microsoft-windows-sysmon/operational": {
        "1", "3", "7", "8", "10", "11", "12", "13", "14", "22",
    },
    "security": {
        "4624", "4625", "4648", "4672", "4688", "4698", "4720", "4722",
        "4732", "4768", "4769", "1102", "4663", "5145", "6416",
    },
    "microsoft-windows-powershell/operational": {"4104"},
    "system": {"7045"},
}
COLLECTED_LINUX_EVENTS = {
    "linux-auth": {"*"},
    "linux-auditd": {"*"},
}
COLLECTED_GENERIC_SOURCES = {
    "dns": {"*"},
}

# Static per-technique metadata: test references and telemetry alternatives.
# Techniques not present here have no named tests or documented telemetry and
# are therefore not validated coverage.
_TECHNIQUES = (
    {
        "id": "T1204.002",
        "name": "Malicious File",
        "tactic": "execution",
        "test_cases": ["test_t1204_002_malicious_file_from_temp_alerts_and_benign_program_files_does_not"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "execution",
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
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1218",
        "name": "System Binary Proxy Execution",
        "tactic": "defense-evasion",
        "test_cases": ["test_lolbin_matching_requires_expected_image_and_arguments"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]}
        ],
    },
    {
        "id": "T1003.001",
        "name": "LSASS Memory",
        "tactic": "credential-access",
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
        "tactic": "persistence",
        "test_cases": [
            "test_windows_account_creation_alerts_with_subject_and_target",
            "test_windows_account_creation_requires_event_4720_and_target",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4720"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1098.007",
        "name": "Additional Local or Domain Groups",
        "tactic": "privilege-escalation",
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
        "tactic": "persistence",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "System", "event_ids": ["7045"]}],
    },
    {
        "id": "T1053.005",
        "name": "Scheduled Task",
        "tactic": "persistence",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4698"]}],
    },
    {
        "id": "T1053.006",
        "name": "Systemd Timers",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "tactic": "defense-evasion",
        "test_cases": [
            "test_persistence_and_log_clear_events_alert_with_structured_evidence",
            "test_account_persistence_and_audit_rules_reject_other_event_ids",
        ],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["1102"]}],
    },
    {
        "id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "credential-access",
        "test_cases": [
            "test_ssh_bruteforce_requires_five_failures_within_sixty_seconds",
            "test_ssh_failures_outside_sixty_seconds_do_not_complete_correlation",
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
            "test_repeated_windows_failures_outside_five_minutes_do_not_correlate",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]},
            {"channel": "linux-auth", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1110.002",
        "name": "Password Cracking",
        "tactic": "credential-access",
        "test_cases": [
            "test_ssh_bruteforce_requires_five_failures_within_sixty_seconds",
            "test_ssh_failures_outside_sixty_seconds_do_not_complete_correlation",
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
            "test_repeated_windows_failures_outside_five_minutes_do_not_correlate",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]},
            {"channel": "linux-auth", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1110.003",
        "name": "Password Spraying",
        "tactic": "credential-access",
        "test_cases": [
            "test_ssh_bruteforce_requires_five_failures_within_sixty_seconds",
            "test_ssh_failures_outside_sixty_seconds_do_not_complete_correlation",
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
            "test_repeated_windows_failures_outside_five_minutes_do_not_correlate",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]},
            {"channel": "linux-auth", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1110.004",
        "name": "Credential Stuffing",
        "tactic": "credential-access",
        "test_cases": [
            "test_ssh_bruteforce_requires_five_failures_within_sixty_seconds",
            "test_ssh_failures_outside_sixty_seconds_do_not_complete_correlation",
            "test_repeated_windows_failures_followed_by_same_user_success_alerts",
            "test_few_mistyped_passwords_and_admin_logon_are_benign",
            "test_repeated_windows_failures_outside_five_minutes_do_not_correlate",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4625", "4624"]},
            {"channel": "linux-auth", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1059.003",
        "name": "Windows Command Shell",
        "tactic": "execution",
        "test_cases": ["test_t1059_003_windows_command_shell_alerts_and_benign_powershell_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.002",
        "name": "Disable Windows Event Logging",
        "tactic": "defense-evasion",
        "test_cases": [],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4719"]}
        ],
    },
    {
        "id": "T1021.004",
        "name": "SSH",
        "tactic": "lateral-movement",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auth", "event_ids": ["*"]}],
    },
    {
        "id": "T1059.004",
        "name": "Unix Shell",
        "tactic": "execution",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "command-and-control",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1496",
        "name": "Resource Hijacking",
        "tactic": "impact",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1548.003",
        "name": "Sudo and Sudo Caching",
        "tactic": "privilege-escalation",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auth", "event_ids": ["*"]}],
    },
    {
        "id": "T1548.001",
        "name": "Setuid and Setgid",
        "tactic": "privilege-escalation",
        "test_cases": ["test_builtin_linux_patterns_match_and_nonmatches"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1053.003",
        "name": "Cron",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1543.002",
        "name": "Systemd Service",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1546.003",
        "name": "WMI Event Subscription",
        "tactic": "persistence",
        "test_cases": ["test_t1546_003_wmi_event_subscription_alerts_and_benign_wmic_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.013",
        "name": "XDG Autostart Entries",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1548.002",
        "name": "Bypass User Account Control",
        "tactic": "privilege-escalation",
        "test_cases": ["test_t1548_002_uac_bypass_alerts_and_benign_eventvwr_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1134",
        "name": "Access Token Manipulation",
        "tactic": "privilege-escalation",
        "test_cases": ["test_t1134_token_manipulation_alerts_and_benign_tasklist_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1003.002",
        "name": "Security Account Manager",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1558.003",
        "name": "Kerberoasting",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4769"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1087",
        "name": "Account Discovery",
        "tactic": "discovery",
        "test_cases": ["test_t1087_account_discovery_alerts_and_benign_net_use_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1569.002",
        "name": "Service Execution",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1021.006",
        "name": "Windows Remote Management",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1021.001",
        "name": "Remote Desktop Protocol",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4624"]}],
    },
    {
        "id": "T1490",
        "name": "Inhibit System Recovery",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "impact",
        "test_cases": ["test_t1486_data_encrypted_for_impact_alerts_and_benign_cipher_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1489",
        "name": "Service Stop",
        "tactic": "impact",
        "test_cases": ["test_t1489_service_stop_alerts_and_benign_net_start_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1560",
        "name": "Archive Collected Data",
        "tactic": "collection",
        "test_cases": [],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1071.004",
        "name": "DNS",
        "tactic": "command-and-control",
        "test_cases": [
            "test_rule_5203_dns_high_volume_positive",
            "test_rule_5203_dns_high_volume_negative",
        ],
        "telemetry_alternatives": [{"channel": "dns", "event_ids": ["*"]}],
    },
    {
        "id": "T1552.001",
        "name": "Credentials In Files",
        "tactic": "credential-access",
        "test_cases": [],
        "telemetry_alternatives": [],
    },
    {
        "id": "T1003.003",
        "name": "NTDS",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1003.008",
        "name": "/etc/passwd and /etc/shadow",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1003.007",
        "name": "Proc Filesystem",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1070.002",
        "name": "Clear Linux or Mac System Logs",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1555.005",
        "name": "Password Managers",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1018",
        "name": "Remote System Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1047",
        "name": "Windows Management Instrumentation",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1059.007",
        "name": "JavaScript",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1069.002",
        "name": "Domain Groups",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4624", "4648", "4672"]},
            {"channel": "linux-auth", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4722"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1127.001",
        "name": "MSBuild",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1197",
        "name": "BITS Jobs",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1218.004",
        "name": "InstallUtil",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1218.005",
        "name": "Mshta",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1218.007",
        "name": "Msiexec",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1218.010",
        "name": "Regsvr32",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1218.011",
        "name": "Rundll32",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1552.004",
        "name": "Private Keys",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1555.004",
        "name": "Windows Credential Manager",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1558.004",
        "name": "AS-REP Roasting",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4768"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1562.001",
        "name": "Disable or Modify Tools",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {
                "channel": "Microsoft-Windows-PowerShell/Operational",
                "event_ids": ["4104"],
            },
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1562.012",
        "name": "Disable or Modify Linux Audit System",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
    },
    {
        "id": "T1005",
        "name": "Data from Local System",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4663"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["No Security 4663 events observed; Audit File System success and scoped SACLs are not verified."],
    },
    {
        "id": "T1025",
        "name": "Data from Removable Media",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4663", "6416"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["No 4663 or 6416 events observed; a drive-letter read does not prove removable media without device-to-volume correlation."],
    },
    {
        "id": "T1039",
        "name": "Data from Network Shared Drive",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["5145"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["No Security 5145 events observed; detailed-share audit policy is unverified and event 5145 is not process-granular."],
    },
    {
        "id": "T1056",
        "name": "Input Capture",
        "tactic": "credential-access",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["No Event 4104 records observed; native input/API behavior requires EDR or API-call telemetry."],
    },
    {
        "id": "T1056.001",
        "name": "Keylogging",
        "tactic": "credential-access",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["Event 4104 is filtered but not observed; compiled keyloggers require EDR API or behavior telemetry."],
    },
    {
        "id": "T1056.002",
        "name": "GUI Input Capture",
        "tactic": "credential-access",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["Event 4104 is filtered but not observed; native UI automation and screenshot behavior are not visible."],
    },
    {
        "id": "T1056.003",
        "name": "Web Portal Capture",
        "tactic": "credential-access",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
        "telemetry_status": "no",
        "telemetry_gaps": ["No script-block events observed; browser DOM/form capture and TLS-protected submitted content are not collected."],
    },
    {
        "id": "T1056.004",
        "name": "Credential API Hooking",
        "tactic": "credential-access",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [],
        "telemetry_status": "no",
        "telemetry_gaps": ["No EDR API-call, memory, or hook telemetry is configured; the Sigma rule only catches API names exposed in PowerShell source."],
    },
    {
        "id": "T1074",
        "name": "Data Staged",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["Sysmon 11 is observed, but file reads and read-then-stage sequences are not currently correlated."],
    },
    {
        "id": "T1074.001",
        "name": "Local Data Staging",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]}],
        "telemetry_status": "partial",
        "telemetry_gaps": ["Sysmon 11 is observed, but it records file creation only; prior collection/read behavior is not visible."],
    },
)
TELEMETRY_MAPPING_PATH = TELEMETRY_PROFILE_ROOT / "telemetry-to-technique.yml"


def _read_telemetry_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            data = YAML(typ="safe").load(file)
    except (OSError, YAMLError) as exc:
        raise RuntimeError(f"Unable to load telemetry configuration {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


_TELEMETRY_MAPPING = _read_telemetry_yaml(TELEMETRY_MAPPING_PATH)
_PROFILE_REGISTRY = _TELEMETRY_MAPPING.get("profiles")
if not isinstance(_PROFILE_REGISTRY, dict):
    raise ValueError(f"{TELEMETRY_MAPPING_PATH} must define profiles")


def _selected_profile_name(profile_name: str | None = None) -> str:
    selected = (
        profile_name
        or os.environ.get("MATEKK_TELEMETRY_PROFILE")
        or _TELEMETRY_MAPPING.get("default_profile")
    )
    if not isinstance(selected, str) or selected.casefold() not in _PROFILE_REGISTRY:
        available = ", ".join(sorted(_PROFILE_REGISTRY))
        raise ValueError(
            f"Unknown telemetry profile {selected!r}; choose one of: {available}"
        )
    return selected.casefold()


@lru_cache(maxsize=3)
def _load_profile_inventory(
    profile_name: str,
) -> tuple[dict[str, set[str]], frozenset[str]]:
    profile = _PROFILE_REGISTRY[profile_name]
    config_name = profile.get("config") if isinstance(profile, dict) else None
    if not isinstance(config_name, str) or not config_name:
        raise ValueError(f"Telemetry profile {profile_name!r} has no collector config")
    config_path = (TELEMETRY_PROFILE_ROOT / config_name).resolve()
    if TELEMETRY_PROFILE_ROOT.resolve() not in config_path.parents:
        raise ValueError(f"Collector config for {profile_name!r} must stay in the profile root")
    config = _read_telemetry_yaml(config_path)
    pipeline = config.get("pipeline")
    if not isinstance(pipeline, dict):
        raise ValueError(f"{config_path} must define pipeline")
    inputs = pipeline.get("inputs", [])
    filters = pipeline.get("filters", [])
    if not isinstance(inputs, list) or not isinstance(filters, list):
        raise ValueError(f"{config_path} pipeline inputs and filters must be lists")

    tags: dict[str, list[str]] = {}
    for item in inputs:
        if not isinstance(item, dict):
            continue
        tag = item.get("tag")
        if not isinstance(tag, str):
            continue
        tags.setdefault(tag, [])
        tags[tag].extend(
            channel.strip().casefold()
            for channel in str(item.get("channels", "")).split(",")
            if channel.strip()
        )

    source_types: set[str] = set()
    event_filters: dict[str, set[str]] = {}

    def tag_matches(filter_tag: str, input_tag: str) -> bool:
        return input_tag == filter_tag or (
            filter_tag.endswith("*")
            and input_tag.startswith(filter_tag[:-1])
        )

    for filter_config in filters:
        if not isinstance(filter_config, dict):
            continue
        filter_tag = filter_config.get("match")
        if not isinstance(filter_tag, str):
            continue
        for input_tag in tags:
            if not tag_matches(filter_tag, input_tag):
                continue
            if filter_config.get("name") == "record_modifier":
                records = filter_config.get("record", [])
                for record in records if isinstance(records, list) else []:
                    key, _, value = str(record).partition(" ")
                    if key.casefold() == "channel" and value.strip():
                        tags[input_tag].append(value.strip().casefold())
                    elif key.casefold() in {"source", "source_type"} and value.strip():
                        source_types.add(value.strip().casefold())
            if filter_config.get("name") == "modify":
                additions = filter_config.get("Add", [])
                for addition in additions if isinstance(additions, list) else []:
                    key, _, value = str(addition).partition(" ")
                    if key.casefold() in {"source", "source_type"} and value.strip():
                        source_types.add(value.strip().casefold())

            if filter_config.get("name") != "grep":
                continue
            expressions = filter_config.get("regex", [])
            event_ids = event_filters.setdefault(input_tag, set())
            for expression in expressions if isinstance(expressions, list) else []:
                if isinstance(expression, str) and expression.startswith("EventID "):
                    event_ids.update(re.findall(r"\d+", expression.split(" ", 1)[1]))

    channels: dict[str, set[str]] = {}
    for input_tag, input_channels in tags.items():
        ids = event_filters.get(input_tag) or {"*"}
        for channel in input_channels:
            channels.setdefault(channel, set()).update(ids)
    return channels, frozenset(source_types)


def _profile_platform(profile_name: str) -> str:
    profile = _PROFILE_REGISTRY[profile_name]
    platform = profile.get("platform") if isinstance(profile, dict) else None
    return str(platform or "").casefold()


COLLECTED_WINDOWS_EVENTS = _load_profile_inventory("windows")[0]
COLLECTED_LINUX_EVENTS = _load_profile_inventory("linux")[0]
_GENERIC_SOURCE_NAMES = {
    "dns": "dns",
    "firewall": "firewall",
    "webserver": "web_server",
    "email": "email",
}
COLLECTED_GENERIC_SOURCES = {
    source_name: {"*"}
    for source_name in _GENERIC_SOURCE_NAMES.values()
    if source_name in _load_profile_inventory("windows")[1]
}

# Technique test references and telemetry alternatives come from the collector
# mapping so the active collector profile and coverage use the same inventory.
def _out_of_scope_reason(technique_id: str, reference: dict[str, Any]) -> str | None:
    classification = _TELEMETRY_MAPPING.get("out_of_scope", {})
    if not isinstance(classification, dict):
        return None
    tactics = classification.get("tactics", {})
    if isinstance(tactics, dict):
        technique_tactics = reference.get("tactics") or [reference.get("tactic")]
        for tactic in technique_tactics:
            if not isinstance(tactic, str):
                continue
            reason = tactics.get(tactic)
            if isinstance(reason, str) and reason.strip():
                return reason.strip()
    families = classification.get("technique_families", {})
    if isinstance(families, dict):
        parent = reference.get("parent")
        for candidate in (technique_id, parent):
            reason = families.get(candidate)
            if isinstance(reason, str) and reason.strip():
                return reason.strip()
    return None


_TECHNIQUES = tuple(_TELEMETRY_MAPPING.get("techniques", [])) or _TECHNIQUES
_TECHNIQUES_BY_ID: dict[str, dict[str, Any]] = {
    item["id"]: item for item in _TECHNIQUES
}



@dataclass
class TechniqueCoverage:
    id: str
    name: str
    tactic: str
    tactics: list[str]
    subtechnique: bool
    parent: str | None
    platforms: list[str]
    rules: list[dict[str, Any]] = field(default_factory=list)
    rule_ids: list[int] = field(default_factory=list)
    test_cases: list[str] = field(default_factory=list)
    telemetry_alternatives: list[dict[str, Any]] = field(default_factory=list)
    telemetry: list[dict[str, Any]] = field(default_factory=list)
    telemetry_status: str = "no"
    telemetry_gaps: list[str] = field(default_factory=list)
    source_configured: bool = False
    claimed: bool = False
    validated: bool = False
    coverage_state: str = "neither"
    out_of_scope_reason: str | None = None

    @property
    def has_rule(self) -> bool:
        return bool(self.rule_ids)

    @property
    def has_tests(self) -> bool:
        return bool(self.test_cases)

    @property
    def has_telemetry(self) -> bool:
        if not self.telemetry_alternatives:
            return False
        if not self.has_rule:
            return any(item["configured"] for item in self.telemetry)
        return any(
            item["configured"] and item["rule_compatible"]
            for item in self.telemetry
        )


def _rule_details(rule: dict[str, Any]) -> dict[str, Any]:
    metadata = rule.get("metadata", {}) or {}
    required_fields = rule.get("required_fields")
    if not required_fields and isinstance(metadata, dict):
        required_fields = metadata.get("required_fields", [])
    logsource = (
        metadata.get("logsource") or rule.get("logsource")
        if isinstance(metadata, dict)
        else rule.get("logsource")
    )
    if logsource is None and rule.get("source") in {"log", "fim", "process"}:
        logsource = {
            "product": rule.get("platform"),
            "service": rule.get("source"),
            "category": "normalized_event",
        }
    return {
        "id": rule["id"],
        "title": rule.get("desc") or rule.get("description") or rule.get("title"),
        "description": rule.get("desc") or rule.get("description") or rule.get("title"),
        "severity": rule.get("level"),
        "level": rule.get("level"),
        "source": rule.get("source"),
        "platform": rule.get("platform"),
        "required_fields": required_fields or [],
        "logsource": logsource,
        "source_rule_ids": rule.get("source_rule_ids", []),
        "status": metadata.get("status") if isinstance(metadata, dict) else None,
        "confidence": metadata.get("confidence") if isinstance(metadata, dict) else None,
    }


def _rule_mitre_ids(rule: dict[str, Any]) -> list[str]:
    metadata = rule.get("metadata", {}) or {}
    mitre = rule.get("mitre")
    if mitre is None and isinstance(metadata, dict):
        mitre = metadata.get("mitre")
    ids = []
    if isinstance(mitre, dict):
        tid = mitre.get("id")
        ids.extend([tid] if isinstance(tid, str) else [])
    elif isinstance(mitre, list):
        ids.extend(v for v in mitre if isinstance(v, str))
    for tag in rule.get("tags", []):
        if isinstance(tag, str) and tag.casefold().startswith("attack.t"):
            technique_id = tag[len("attack."):].upper()
            if re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
                ids.append(technique_id)
    return list(dict.fromkeys(ids))


def _channel_definition(profile_name: str, channel: str) -> dict[str, Any]:
    profile = _PROFILE_REGISTRY[profile_name]
    sources = profile.get("sources", {}) if isinstance(profile, dict) else {}
    definition = sources.get(channel.casefold(), {}) if isinstance(sources, dict) else {}
    if isinstance(definition, dict) and definition:
        return definition
    _, configured_sources = _load_profile_inventory(profile_name)
    if channel.casefold() in _GENERIC_SOURCE_NAMES.values() and channel.casefold() in configured_sources:
        return {
            "default_source": "log",
            "fields": ["*"],
            "field_contract": "Generic source events are retained by the collector.",
        }
    return {}


def _rule_matches_telemetry(
    rule: dict[str, Any],
    profile_name: str,
    channel: str,
    event_id: str,
) -> bool:
    rule_platform = str(rule.get("platform") or "").casefold()
    if rule_platform == "generic":
        logsource = rule.get("logsource") or {}
        services = logsource.get("service", []) if isinstance(logsource, dict) else []
        if isinstance(services, str):
            services = [services]
        configured_channels = {
            _GENERIC_SOURCE_NAMES.get(str(service).casefold())
            for service in services
        }
        if channel.casefold() not in configured_channels:
            return False
    elif rule_platform != _profile_platform(profile_name):
        return False
    definition = _channel_definition(profile_name, channel)
    event_sources = definition.get("event_sources", {})
    source = (
        event_sources.get(event_id, definition.get("default_source"))
        if isinstance(event_sources, dict)
        else definition.get("default_source")
    )
    if source != rule.get("source"):
        return False
    event_fields = definition.get("event_fields", {})
    available_field_names = (
        event_fields.get(event_id)
        if isinstance(event_fields, dict)
        else None
    )
    if available_field_names is None:
        available_field_names = definition.get("fields", [])
    available_fields = {
        str(value).casefold()
        for value in available_field_names
        if isinstance(value, str)
    }
    required_fields = {
        str(value).casefold()
        for value in rule.get("required_fields", [])
        if isinstance(value, str)
    }
    conditional_event_fields = definition.get("conditional_event_fields", {})
    conditional_field_names = (
        conditional_event_fields.get(event_id)
        if isinstance(conditional_event_fields, dict)
        else None
    )
    if conditional_field_names is None:
        conditional_field_names = definition.get("conditional_fields", [])
    conditional_fields = {
        str(value).casefold()
        for value in conditional_field_names
        if isinstance(value, str)
    }
    if required_fields.intersection(conditional_fields):
        return False
    return "*" in available_fields or required_fields <= available_fields


def _rule_source_configured(
    rule: dict[str, Any], profile_name: str, channel: str | None = None
) -> bool:
    source = rule.get("source")
    platform = str(rule.get("platform") or "").casefold()
    _, configured_sources = _load_profile_inventory(profile_name)
    if platform == "generic":
        logsource = rule.get("logsource") or {}
        services = logsource.get("service", []) if isinstance(logsource, dict) else []
        if isinstance(services, str):
            services = [services]
        generic_sources = {
            _GENERIC_SOURCE_NAMES.get(str(service).casefold())
            for service in services
        }
        return bool(generic_sources.intersection(configured_sources)) and (
            channel is None or channel.casefold() in generic_sources
        )
    if platform != _profile_platform(profile_name):
        return False
    return source in configured_sources


@lru_cache(maxsize=1)
def _available_test_names() -> frozenset[str]:
    tests_path = Path(__file__).resolve().parents[2] / "tests"
    names = set()
    for path in tests_path.glob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        names.update(
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return frozenset(names)


_RULE_TEST_CASES = {
    5018: (
        "test_t1560_and_t1552_001_archive_and_credential_file_rules_alert_and_reject_benign",
    ),
}


@lru_cache(maxsize=1)
def _phase3_fixture_catalog() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "phase3_events.yml"
    try:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, YAMLError) as exc:
        raise ValueError(f"{path}: could not read Phase 3 fixtures: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a fixture mapping")
    events = data.get("events", data)
    if not isinstance(events, dict):
        raise ValueError(f"{path}: events must be a mapping")
    return events


@lru_cache(maxsize=1)
def _rule_fixture_manifest() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / "tests" / "rule_fixture_manifest.yml"
    try:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, YAMLError) as exc:
        raise ValueError(f"{path}: could not read rule fixture manifest: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
        raise ValueError(f"{path}: rules must be a mapping")
    return data["rules"]


def _inferred_technique_metadata(
    technique_id: str,
    rules_for: list[dict[str, Any]],
) -> dict[str, Any]:
    metadata = dict(_TECHNIQUES_BY_ID.get(technique_id, {}))
    if metadata.get("test_cases") or metadata.get("telemetry_alternatives"):
        return metadata

    test_cases = list(metadata.get("test_cases", []))
    telemetry_alternatives = list(metadata.get("telemetry_alternatives", []))
    available_tests = _available_test_names()
    fixtures = _phase3_fixture_catalog()
    fixture_manifest = _rule_fixture_manifest()
    phase3_test = "test_phase3_sigma_rules_match_positive_and_reject_negative_events"

    for rule in rules_for:
        rule_id = int(rule["id"])
        rule_metadata = rule.get("metadata") or {}
        references = rule_metadata.get("test_events") or {}
        positive = references.get("positive")
        negative = references.get("negative")

        if (
            rule_id >= 5000
            and positive in fixtures
            and negative in fixtures
            and phase3_test in available_tests
        ):
            test_cases.append(phase3_test)
            positive_event = fixtures[positive]
            event_fields = positive_event.get("EventData") or {}
            channel = positive_event.get("Channel")
            event_id = positive_event.get("EventID") or (
                event_fields.get("EventID")
                if isinstance(event_fields, dict)
                else None
            )
            if (
                isinstance(channel, str)
                and channel.strip()
                and event_id not in (None, "")
            ):
                alternative = {
                    "channel": channel,
                    "event_ids": [str(event_id)],
                }
                if alternative not in telemetry_alternatives:
                    telemetry_alternatives.append(alternative)

        manifest_entry = fixture_manifest.get(str(rule_id), {})
        if isinstance(manifest_entry, dict):
            for polarity in ("positive", "negative"):
                name = manifest_entry.get(polarity)
                if (
                    isinstance(name, str)
                    and name != phase3_test
                    and name in available_tests
                ):
                    test_cases.append(name)

        test_cases.extend(
            name
            for name in _RULE_TEST_CASES.get(rule_id, ())
            if name in available_tests
        )

    metadata["test_cases"] = list(dict.fromkeys(
        name
        for name in test_cases
        if isinstance(name, str) and name in available_tests
    ))
    metadata["telemetry_alternatives"] = telemetry_alternatives
    return metadata


def _load_attack_reference() -> dict[str, dict[str, Any]]:
    """Load the authoritative ATT&CK v14 Enterprise technique reference."""
    if not ATTACK_DATA_PATH.is_file():
        return {}
    data = json.loads(ATTACK_DATA_PATH.read_text(encoding="utf-8"))
    ref: dict[str, dict[str, Any]] = {}
    for item in data.get("techniques", []):
        ref[item["id"]] = item
    ref.setdefault(
        "T1074",
        {
            "id": "T1074",
            "name": "Data Staged",
            "tactic": "collection",
            "tactics": ["collection"],
            "platforms": ["ESXi", "IaaS", "Linux", "Windows", "macOS"],
            "subtechnique": False,
        },
    )
    ref.setdefault(
        "T1074.001",
        {
            "id": "T1074.001",
            "name": "Local Data Staging",
            "tactic": "collection",
            "tactics": ["collection"],
            "platforms": ["ESXi", "Linux", "Windows", "macOS"],
            "subtechnique": True,
            "parent": "T1074",
        },
    )
    return ref


def _collect_all_rules() -> list[dict[str, Any]]:
    # RULES already includes compiled Sigma rules (see rules/rule.py), so we
    # must not load them again or every Sigma rule would be counted twice.
    rules = [*RULES, *PARENT_ROLLUPS, *CORRELATION.values()]
    source_rules = {rule["id"]: rule for rule in rules}

    # Custom sequence/first-seen correlation rules from the engine.
    try:
        from .correlation_engine import correlation_engine  # type: ignore
    except ModuleNotFoundError as exc:  # pragma: no cover
        if exc.name != f"{__package__}.correlation_engine":
            raise
    else:
        for rule in correlation_engine.rules:
            source_rule_ids = (
                rule.get("stages", [])
                if rule.get("type") == "sequence"
                else rule.get("source_rule_ids", [])
            )
            required_fields = [rule["field"]] if rule.get("type") == "first_seen" else []
            for source_rule_id in source_rule_ids:
                source_rule = source_rules.get(source_rule_id, {})
                source_fields = source_rule.get("required_fields") or (
                    source_rule.get("metadata") or {}
                ).get("required_fields", [])
                required_fields.extend(source_fields)
            rules.append(
                {
                    "id": rule["id"],
                    "desc": rule.get("title") or rule.get("description"),
                    "level": rule.get("level"),
                    "source": "correlation",
                    "platform": None,
                    "mitre": rule.get("mitre"),
                    "metadata": {"mitre": rule.get("mitre")},
                    "required_fields": sorted(set(required_fields)),
                    "source_rule_ids": source_rule_ids,
                }
            )

    unique_rules: dict[int, dict[str, Any]] = {}
    for rule in rules:
        rule_id = rule["id"]
        existing = unique_rules.get(rule_id)
        if existing is None:
            unique_rules[rule_id] = dict(rule)
            continue
        for key, value in rule.items():
            if existing.get(key) in (None, "", [], {}):
                existing[key] = value
    return [unique_rules[rule_id] for rule_id in sorted(unique_rules)]


def _gap_reason(t: TechniqueCoverage) -> str:
    if not t.has_rule and not t.telemetry_alternatives:
        return "No rule; technique-specific telemetry feasibility not assessed"
    if not t.has_rule and not t.has_telemetry:
        return "Configured telemetry alternatives are unavailable"
    if not t.has_rule:
        return "Telemetry configured but no detection rule"
    if not t.telemetry_alternatives:
        return "Rule exists but technique-specific telemetry mapping is not defined"
    if not t.has_tests:
        return "Rule exists but no test references"
    if any(item["configured"] for item in t.telemetry) and not t.has_telemetry:
        return "Collector event is present, but its source or declared fields do not satisfy the mapped rule"
    return "Rule and tests exist but telemetry not configured"


def _gap_rank(gap: dict[str, Any]) -> tuple[int, int, str, str]:
    priority_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    impact_order = {"high": 0, "medium": 1, "low": 2, "unknown": 3}
    return (
        priority_order.get(gap["priority"], 9),
        impact_order.get(gap["impact"], 9),
        gap["tactic"],
        gap["id"],
    )


def compute_coverage(
    attack_reference: dict[str, dict[str, Any]] | None = None,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Return per-technique coverage over the authoritative ATT&CK v14 universe."""
    profile_name = _selected_profile_name(profile_name)
    loaded_events, configured_source_types = _load_profile_inventory(profile_name)
    profile_events = {
        channel: set(event_ids) for channel, event_ids in loaded_events.items()
    }
    for generic_source in _GENERIC_SOURCE_NAMES.values():
        if generic_source in configured_source_types:
            profile_events[generic_source] = {"*"}
    attack_reference = attack_reference or _load_attack_reference()
    rules = _collect_all_rules()
    rules_by_id = {int(rule["id"]): rule for rule in rules}
    attack_ids = set(attack_reference)
    # Password attack sub-techniques share the same credential-access rule and
    # telemetry family, so treat them as equivalent for coverage scoring.
    technique_aliases = {
        "T1110.002": "T1110.001",
        "T1110.003": "T1110.001",
        "T1110.004": "T1110.001",
    }

    rules_by_technique: dict[str, list[dict[str, Any]]] = {}
    rule_inventory = []
    for rule in rules:
        details = _rule_details(rule)
        technique_ids = _rule_mitre_ids(rule)
        valid_ids = [technique_id for technique_id in technique_ids if technique_id in attack_ids]
        invalid_ids = [technique_id for technique_id in technique_ids if technique_id not in attack_ids]
        details["mitre_ids"] = technique_ids
        details["valid_mitre_ids"] = valid_ids
        details["invalid_mitre_ids"] = invalid_ids
        details["mapping_status"] = (
            "mapped" if valid_ids else "invalid_v14" if invalid_ids else "unmapped"
        )
        rule_inventory.append(details)
        for technique_id in valid_ids:
            rules_by_technique.setdefault(technique_id, []).append(_rule_details(rule))

    techniques: list[TechniqueCoverage] = []
    for tech_id, ref in attack_reference.items():
        source_technique_id = technique_aliases.get(tech_id, tech_id)
        rules_for = sorted(
            rules_by_technique.get(source_technique_id, []), key=lambda r: str(r["id"])
        )
        rule_ids = [r["id"] for r in rules_for]

        meta = (
            _inferred_technique_metadata(
                tech_id,
                [
                    rules_by_id[int(rule_id)]
                    for rule_id in rule_ids
                    if int(rule_id) in rules_by_id
                ],
            )
            if source_technique_id == tech_id
            else dict(_TECHNIQUES_BY_ID.get(tech_id, {}))
        )
        available_tests = _available_test_names()
        test_cases = [
            test_case
            for test_case in meta.get("test_cases", [])
            if test_case in available_tests
        ]
        telemetry_alternatives = list(meta.get("telemetry_alternatives", []))
        telemetry = []
        for source in telemetry_alternatives:
            channel = str(source["channel"])
            configured_ids = profile_events.get(channel.casefold(), set())
            required_ids = {str(eid) for eid in source["event_ids"]}
            if "*" in required_ids:
                compatible_event_ids = configured_ids
            elif "*" in configured_ids:
                compatible_event_ids = required_ids
            else:
                compatible_event_ids = required_ids.intersection(configured_ids)
            compatible_rule_ids = sorted(
                {
                    rule["id"]
                    for rule in rules_for
                    for event_id in compatible_event_ids
                    if _rule_matches_telemetry(
                        rule, profile_name, channel, event_id
                    )
                }
            )
            definition = _channel_definition(profile_name, channel)
            telemetry.append(
                {
                    "channel": channel,
                    "event_ids": source["event_ids"],
                    "configured": (
                        bool(configured_ids)
                        and (
                            "*" in configured_ids
                            or (
                                "*" not in required_ids
                                and required_ids <= configured_ids
                            )
                        )
                    ),
                    "rule_compatible": bool(compatible_rule_ids),
                    "compatible_rule_ids": compatible_rule_ids,
                    "fields": definition.get("fields", []),
                    "field_contract": definition.get("field_contract"),
                }
            )

        has_rule = bool(rule_ids)
        has_tests = bool(test_cases)
        out_of_scope_reason = _out_of_scope_reason(tech_id, ref)
        source_configured = any(
            _rule_source_configured(rule, profile_name, source["channel"])
            for rule in rules_for
            for source in telemetry_alternatives
        )
        has_telemetry = any(
            item["configured"]
            and (item["rule_compatible"] if has_rule else True)
            for item in telemetry
        )
        claimed = has_rule and out_of_scope_reason is None
        telemetry_status = meta.get(
            "telemetry_status", "yes" if has_telemetry else "no"
        )
        telemetry_gaps = list(meta.get("telemetry_gaps", []))
        validated = (
            has_rule
            and has_tests
            and has_telemetry
            and telemetry_status == "yes"
            and out_of_scope_reason is None
        )
        tactics = list(ref.get("tactics") or ([ref["tactic"]] if ref.get("tactic") else []))
        primary_tactic = ref.get("tactic") or (tactics[0] if tactics else "")

        if out_of_scope_reason is not None:
            state = "not_applicable"
        elif validated:
            state = "covered"
        elif not has_rule and not telemetry_alternatives:
            state = "telemetry_unassessed"
        elif not has_rule and not has_telemetry:
            state = "neither"
        elif has_telemetry and not has_rule:
            state = "telemetry_only"
        elif has_rule and not has_tests:
            state = "rule_without_test"
        elif has_rule and has_tests and telemetry_status != "yes":
            state = "partial"
        else:
            state = "partial"

        techniques.append(
            TechniqueCoverage(
                id=tech_id,
                name=ref.get("name", ""),
                tactic=primary_tactic,
                tactics=tactics,
                subtechnique=bool(ref.get("subtechnique", False)),
                parent=ref.get("parent"),
                platforms=list(ref.get("platforms", [])),
                rules=rules_for,
                rule_ids=rule_ids,
                test_cases=test_cases,
                telemetry_alternatives=telemetry_alternatives,
                telemetry=telemetry,
                telemetry_status=telemetry_status,
                telemetry_gaps=telemetry_gaps,
                source_configured=source_configured,
                claimed=claimed,
                validated=validated,
                coverage_state=state,
                out_of_scope_reason=out_of_scope_reason,
            )
        )

    techniques.sort(key=lambda t: (t.tactic or "", t.id))

    # Expose computed properties in the serialized dict so callers can read
    # has_rule / has_tests / has_telemetry without re-deriving them.
    technique_dicts = []
    for t in techniques:
        d = t.__dict__
        d["has_rule"] = t.has_rule
        d["has_tests"] = t.has_tests
        d["has_telemetry"] = t.has_telemetry
        d["status"] = _coverage_status(t)
        technique_dicts.append(d)

    summary = {
        "total_techniques": len(techniques),
        "total_rules": len(rule_inventory),
        "mapped_rules": sum(bool(rule["valid_mitre_ids"]) for rule in rule_inventory),
        "unmapped_rules": sum(rule["mapping_status"] == "unmapped" for rule in rule_inventory),
        "invalid_mappings": [
            {"rule_id": rule["id"], "technique_id": technique_id}
            for rule in rule_inventory
            for technique_id in rule["invalid_mitre_ids"]
        ],
        "covered": sum(1 for t in techniques if t.validated),
        "telemetry_only": sum(1 for t in techniques if t.coverage_state == "telemetry_only"),
        "neither": sum(1 for t in techniques if t.coverage_state == "neither"),
        "claimed_covered": sum(1 for t in techniques if t.claimed),
        "test_referenced_covered": sum(1 for t in techniques if t.validated),
        "validated_covered": sum(1 for t in techniques if t.validated),
        "attack_validated": 0,
        "independently_validated_covered": 0,
        "out_of_scope": sum(
            1 for t in techniques if t.coverage_state == "not_applicable"
        ),
        "by_state": {
            state: sum(1 for t in techniques if t.coverage_state == state)
            for state in (
                "neither",
                "telemetry_only",
                "rule_without_test",
                "partial",
                "covered",
                "telemetry_unassessed",
                "not_applicable",
            )
        },
        "by_status": {
            status: sum(1 for t in technique_dicts if t["status"] == status)
            for status in (
                "fully_covered",
                "partial",
                "rule_only",
                "telemetry_only",
                "test_missing",
                "gap",
                "not_applicable",
            )
        },
        "by_tactic": {},
    }
    for tactic in sorted({tactic for t in techniques for tactic in t.tactics}):
        tactic_techs = [t for t in techniques if tactic in t.tactics]
        out_of_scope = sum(
            1 for t in tactic_techs if t.coverage_state == "not_applicable"
        )
        in_scope_total = len(tactic_techs) - out_of_scope
        fully_covered = sum(1 for t in tactic_techs if t.validated)
        summary["by_tactic"][tactic] = {
            "total": len(tactic_techs),
            "out_of_scope": out_of_scope,
            "in_scope_total": in_scope_total,
            "claimed_covered": sum(1 for t in tactic_techs if t.claimed),
            "validated_covered": fully_covered,
            "fully_covered_percentage": round(
                fully_covered * 100 / in_scope_total, 1
            )
            if in_scope_total
            else None,
        }

    high_impact_tactics = {
        "credential-access",
        "exfiltration",
        "impact",
        "initial-access",
        "lateral-movement",
        "persistence",
        "privilege-escalation",
    }
    medium_impact_tactics = {
        "command-and-control",
        "defense-evasion",
        "execution",
    }
    gaps = []
    for t in techniques:
        if t.validated or t.coverage_state == "not_applicable":
            continue
        impact = (
            "high"
            if high_impact_tactics.intersection(t.tactics)
            else "medium"
            if medium_impact_tactics.intersection(t.tactics)
            else "low"
            if t.tactics
            else "unknown"
        )
        priority = (
            "P0"
            if t.coverage_state == "rule_without_test"
            else "P1"
            if t.has_telemetry and impact == "high"
            else "P2"
            if impact == "high"
            else "P3"
        )
        gaps.append(
            {
            "id": t.id,
            "name": t.name,
            "tactic": t.tactic,
            "tactics": t.tactics,
            "subtechnique": t.subtechnique,
            "parent": t.parent,
            "state": t.coverage_state,
            "reason": _gap_reason(t),
            "platforms": t.platforms,
            "priority": priority,
            "impact": impact,
            "source_readiness": (
                "configured"
                if t.has_telemetry
                else "configured_source_incompatible"
                if any(item["configured"] for item in t.telemetry)
                else "missing"
                if t.telemetry_alternatives
                else "not_assessed"
            ),
            "prevalence_proxy": (
                "configured telemetry exists; event prevalence not measured"
                if t.has_telemetry
                else "not measured"
            ),
            }
        )
    gaps.sort(key=lambda g: _gap_rank(g))

    return {
        "profile_name": profile_name,
        "profile_config": _PROFILE_REGISTRY[profile_name]["config"],
        "attack_version": ATTACK_VERSION,
        "attack_release": ATTACK_RELEASE,
        "domain": "enterprise-attack",
        "source": str(ATTACK_DATA_PATH),
        "techniques": technique_dicts,
        "rule_inventory": rule_inventory,
        "summary": summary,
        "gaps": gaps,
        "gap_count": len(gaps),
        "note": (
            "Coverage requires a loaded rule, named tests, and at least one "
            "configured telemetry alternative whose source, platform, event IDs, "
            "and declared required fields match the rule in the selected collector "
            "profile. Claimed coverage (a valid ATT&CK "
            "mapping exists) is reported separately from test-backed coverage "
            "(rule + named test references + configured telemetry). Test "
            "references are not run-result evidence; independent attack "
            "validation remains zero until evaluation evidence is recorded. "
            "Prevalence is not measured because no representative production "
            "event dataset was provided."
        ),
    }


def _coverage_status(technique: TechniqueCoverage) -> str:
    if technique.out_of_scope_reason:
        return "not_applicable"
    if technique.validated:
        return "fully_covered"
    if technique.coverage_state == "partial":
        return "partial"
    if technique.has_rule and not technique.has_tests:
        return "test_missing"
    if technique.has_rule and technique.has_tests and not technique.has_telemetry:
        return "rule_only"
    if not technique.has_rule and technique.has_telemetry:
        return "telemetry_only"
    return "gap"


def get_mitre_coverage(
    verified_techniques: dict[str, dict[str, Any]] | None = None,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Backwards-compatible coverage report.

    The return shape matches the historical contract consumed by the API,
    dashboard, and tests: every technique entry carries ``id``, ``name``,
    ``tactic``, ``subtechnique``, ``test_cases``, ``telemetry_alternatives``,
    ``rules``, ``rule_ids``, ``has_rule``, ``has_tests``, ``has_telemetry``,
    ``covered``, ``claimed_covered``, ``validation_basis``,
    ``validation_evidence``, ``attack_validated``, ``coverage_state`` and
    ``telemetry``.
    """
    coverage = compute_coverage(profile_name=profile_name)
    verified = verified_techniques or {}
    techniques = []
    for item in coverage["techniques"]:
        validation_evidence = verified.get(item["id"])
        covered = item["validated"]
        techniques.append(
            {
                **item,
                "covered": covered,
                "claimed_covered": item["claimed"],
                "validation_basis": (
                    "reviewed_evaluation_run"
                    if validation_evidence is not None
                    else "unit_test_references" if item["has_tests"] else "none"
                ),
                "validation_evidence": validation_evidence,
                "attack_validated": validation_evidence is not None,
            }
        )
    independently_validated = sum(
        1 for technique in techniques if technique["attack_validated"]
    )
    coverage["summary"]["attack_validated"] = independently_validated
    coverage["summary"]["independently_validated_covered"] = independently_validated
    return {
        "profile": f"collector/{coverage['profile_config']}",
        "profile_name": coverage["profile_name"],
        "attack_version": coverage["attack_version"],
        "attack_release": coverage["attack_release"],
        "techniques": techniques,
        "rule_inventory": coverage["rule_inventory"],
        "summary": coverage["summary"],
        "gaps": coverage["gaps"],
        "gap_count": coverage["gap_count"],
        "note": coverage["note"],
    }


__all__ = [
    "ATTACK_VERSION",
    "ATTACK_RELEASE",
    "ATTACK_DATA_PATH",
    "COLLECTED_LINUX_EVENTS",
    "COLLECTED_GENERIC_SOURCES",
    "COLLECTED_WINDOWS_EVENTS",
    "TechniqueCoverage",
    "compute_coverage",
    "get_mitre_coverage",
]
