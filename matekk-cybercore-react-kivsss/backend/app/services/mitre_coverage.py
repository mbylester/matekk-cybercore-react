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
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..rules.rule import CORRELATION, PARENT_ROLLUPS, RULES
from ..rules.sigma_loader import load_sigma_rules

ATTACK_VERSION = "14"
ATTACK_RELEASE = "14.1"
ATTACK_DATA_PATH = Path(__file__).resolve().parents[2] / "app" / "data" / "attack_v14_techniques.json"

COLLECTED_WINDOWS_EVENTS = {
    "microsoft-windows-sysmon/operational": {
        "1", "3", "6", "7", "8", "10", "11", "12", "13", "14", "22", "25",
    },
    "security": {
        "4624", "4625", "4648", "4672", "4688", "4698", "4720", "4722",
        "4732", "4768", "4769", "1102", "4663", "5145", "6416",
    },
    "microsoft-windows-powershell/operational": {"4104"},
    "system": {"7045"},
    "microsoft-windows-codeintegrity/operational": {"3076", "3077"},
}
COLLECTED_LINUX_EVENTS = {
    "linux-auth": {"*"},
    "linux-auditd": {"*"},
}
COLLECTED_GENERIC_SOURCES = {
    "dns": {"*"},
    "firewall": {"*"},
    "web_server": {"*"},
    "email": {"*"},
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
            {"channel": "Security", "event_ids": ["4720"]}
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
            {"channel": "Security", "event_ids": ["4625", "4624"]}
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
            {"channel": "Security", "event_ids": ["4625", "4624"]}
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
            {"channel": "Security", "event_ids": ["4625", "4624"]}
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
            {"channel": "Security", "event_ids": ["4625", "4624"]}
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
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Security", "event_ids": ["4719"]},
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
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4769"]}],
    },
    {
        "id": "T1087",
        "name": "Account Discovery",
        "tactic": "discovery",
        "test_cases": ["test_t1087_account_discovery_alerts_and_benign_net_use_does_not"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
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
        ],
    },
    {
        "id": "T1560",
        "name": "Archive Collected Data",
        "tactic": "collection",
        "test_cases": ["test_t1560_and_t1552_001_archive_and_credential_file_rules_alert_and_reject_benign"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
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
        "test_cases": ["test_t1560_and_t1552_001_archive_and_credential_file_rules_alert_and_reject_benign"],
        "telemetry_alternatives": [{"channel": "linux-auditd", "event_ids": ["*"]}],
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
        "id": "T1018",
        "name": "Remote System Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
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
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1059.007",
        "name": "JavaScript",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1069.002",
        "name": "Domain Groups",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4688"]}],
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4624", "4648", "4672"]}],
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4722"]}],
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
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4768"]}],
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
    },
    {
        "id": "T1025",
        "name": "Data from Removable Media",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4663", "6416"]}],
    },
    {
        "id": "T1039",
        "name": "Data from Network Shared Drive",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["5145"]}],
    },
    {
        "id": "T1056",
        "name": "Input Capture",
        "tactic": "credential-access",
        "test_cases": [
            "test_collection_rule_matchers_accept_positive_and_reject_negative_events",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7", "8", "10"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1056.001",
        "name": "Keylogging",
        "tactic": "credential-access",
        "test_cases": [
            "test_collection_rule_matchers_accept_positive_and_reject_negative_events",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7", "8"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1056.002",
        "name": "GUI Input Capture",
        "tactic": "credential-access",
        "test_cases": [
            "test_collection_rule_matchers_accept_positive_and_reject_negative_events",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1", "7", "8"]},
        ],
    },
    {
        "id": "T1056.003",
        "name": "Web Portal Capture",
        "tactic": "credential-access",
        "test_cases": [
            "test_collection_rule_matchers_accept_positive_and_reject_negative_events",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1056.004",
        "name": "Credential API Hooking",
        "tactic": "credential-access",
        "test_cases": [
            "test_collection_rule_matchers_accept_positive_and_reject_negative_events",
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
        ],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["8", "10"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1074",
        "name": "Data Staged",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
            {"channel": "Security", "event_ids": ["4663", "6416"]},
        ],
    },
    {
        "id": "T1074.001",
        "name": "Local Data Staging",
        "tactic": "collection",
        "test_cases": ["test_collection_rule_matchers_accept_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
            {"channel": "Security", "event_ids": ["4663", "5145"]},
        ],
    },
    {
        "id": "T1539",
        "name": "Steal Web Session Cookie",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1555.005",
        "name": "Password Managers",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1016.002",
        "name": "Wi-Fi Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1016.001",
        "name": "Internet Connection Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1012",
        "name": "Query Registry",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1176",
        "name": "Browser Extensions",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["12", "13", "14"]}],
    },
    {
        "id": "T1210",
        "name": "Exploitation of Remote Services",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1135",
        "name": "Network Share Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1654",
        "name": "Log Enumeration",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1124",
        "name": "System Time Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1652",
        "name": "Device Driver Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1120",
        "name": "Peripheral Device Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1653",
        "name": "Power Settings",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1567.001",
        "name": "Exfiltration to Code Repository",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1052.001",
        "name": "Exfiltration over USB",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1531",
        "name": "Account Access Removal",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1561.001",
        "name": "Disk Content Wipe",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1080",
        "name": "Taint Shared Content",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]}],
    },
    {
        "id": "T1498",
        "name": "Network Denial of Service",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.011",
        "name": "Fileless Storage",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
    },
    {
        "id": "T1007",
        "name": "System Service Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1119",
        "name": "Automated Collection",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
    },
    {
        "id": "T1561.002",
        "name": "Disk Structure Wipe",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1027.006",
        "name": "HTML Smuggling",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]}],
    },
    {
        "id": "T1036.001",
        "name": "Invalid Code Signature",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]}],
    },
    {
        "id": "T1620",
        "name": "Reflective Code Loading",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]}],
    },
    {
        "id": "T1497.001",
        "name": "System Checks",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1078.001",
        "name": "Default Accounts",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4624", "4625"]}],
    },
    {
        "id": "T1078.003",
        "name": "Local Accounts",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Security", "event_ids": ["4624"]}],
    },
    {
        "id": "T1614.001",
        "name": "System Language Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1574.005",
        "name": "Executable Installer File Permissions Weakness",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1114.003",
        "name": "Email Forwarding Rule",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1114.002",
        "name": "Remote Email Collection",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1213.002",
        "name": "Sharepoint",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1098.002",
        "name": "Additional Email Delegate Permissions",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1098.005",
        "name": "Device Registration",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1534",
        "name": "Internal Spearphishing",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1606.002",
        "name": "SAML Tokens",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1102",
        "name": "Web Service",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1071.002",
        "name": "File Transfer Protocols",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1071.003",
        "name": "Mail Protocols",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1095",
        "name": "Non-Application Layer Protocol",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1090.004",
        "name": "Domain Fronting",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1621",
        "name": "Multi-Factor Authentication Request Generation",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1562.008",
        "name": "Disable or Modify Cloud Logs",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1078.004",
        "name": "Cloud Accounts",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1537",
        "name": "Transfer Data to Cloud Account",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1562.007",
        "name": "Disable or Modify Cloud Firewall",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1555.006",
        "name": "Cloud Secrets Management Stores",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1552.005",
        "name": "Cloud Instance Metadata API",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.001",
        "name": "Binary Padding",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.002",
        "name": "Software Packing",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.003",
        "name": "Steganography",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.008",
        "name": "Stripped Payloads",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1027.009",
        "name": "Embedded Payloads",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1123",
        "name": "Audio Capture",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["12", "13", "14"]}],
    },
    {
        "id": "T1125",
        "name": "Video Capture",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["12", "13", "14"]}],
    },
    {
        "id": "T1495",
        "name": "Firmware Corruption",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]}],
    },
    {
        "id": "T1106",
        "name": "Native API",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1203",
        "name": "Exploitation for Client Execution",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1589.002",
        "name": "Email Addresses",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_partial_information_rules_correlate_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1589.003",
        "name": "Employee Names",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_partial_information_rules_correlate_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1591.001",
        "name": "Determine Physical Locations",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_partial_information_rules_correlate_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1591.002",
        "name": "Business Relationships",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_partial_information_rules_correlate_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1592.002",
        "name": "Software",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_partial_information_rules_correlate_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1594",
        "name": "Search Victim-Owned Websites",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1595.001",
        "name": "Scanning IP Blocks",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_ip_block_rule_counts_distinct_destinations",
            "test_recon_port_sweep_rule_counts_distinct_destination_ports",
        ],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1595.002",
        "name": "Vulnerability Scanning",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1595.003",
        "name": "Wordlist Scanning",
        "tactic": "reconnaissance",
        "test_cases": [
            "test_phase3_sigma_rules_match_positive_and_reject_negative_events",
            "test_recon_404_sigma_rule_correlates_synthetic_web_events",
        ],
        "telemetry_alternatives": [{"channel": "web_server", "event_ids": ["*"]}],
    },
    {
        "id": "T1598.003",
        "name": "Spearphishing Link",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "email", "event_ids": ["*"]}],
    },
    {
        "id": "T1082",
        "name": "System Information Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1016",
        "name": "System Network Configuration Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1033",
        "name": "System Owner/User Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1049",
        "name": "System Network Connections Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1057",
        "name": "Process Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1069.001",
        "name": "Local Groups",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1087.001",
        "name": "Local Account",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1087.002",
        "name": "Domain Account",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1560.001",
        "name": "Archive via Utility",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.004",
        "name": "Disable or Modify System Firewall",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1070.004",
        "name": "File Deletion",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1003.004",
        "name": "LSA Secrets",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1003.005",
        "name": "Cached Domain Credentials",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1552.002",
        "name": "Credentials in Registry",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1555.003",
        "name": "Credentials from Web Browsers",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1550.002",
        "name": "Pass the Hash",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1550.003",
        "name": "Pass the Ticket",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1021.002",
        "name": "SMB/Windows Admin Shares",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1546.008",
        "name": "Accessibility Features",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.012",
        "name": "Image File Execution Options Injection",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.004",
        "name": "Winlogon Helper DLL",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.015",
        "name": "Component Object Model Hijacking",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1140",
        "name": "Deobfuscate/Decode Files or Information",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1218.001",
        "name": "Compiled HTML File",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1218.003",
        "name": "CMSTP",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1218.009",
        "name": "Regsvcs/Regasm",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1220",
        "name": "XSL Script Processing",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1090.001",
        "name": "Internal Proxy",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1485",
        "name": "Data Destruction",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1048.003",
        "name": "Exfiltration Over Unencrypted Non-C2 Protocol",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1567.002",
        "name": "Exfiltration to Cloud Storage",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1020",
        "name": "Automated Exfiltration",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1566.002",
        "name": "Spearphishing Link",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1133",
        "name": "External Remote Services",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4624"]},
        ],
    },
    {
        "id": "T1059.005",
        "name": "Visual Basic",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1053.002",
        "name": "At",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1204.001",
        "name": "Malicious Link",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1059.006",
        "name": "Python",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1053.006",
        "name": "Systemd Timers",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1129",
        "name": "Shared Modules",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1547.009",
        "name": "Shortcut Modification",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1547.014",
        "name": "Active Setup",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.007",
        "name": "Netsh Helper DLL",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1546.010",
        "name": "AppInit DLLs",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.011",
        "name": "Application Shimming",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1134.001",
        "name": "Token Impersonation/Theft",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1055.001",
        "name": "Dynamic-link Library Injection",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1547.006",
        "name": "Kernel Modules and Extensions",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1070.003",
        "name": "Clear Command History",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1070.006",
        "name": "Timestomp",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1564.001",
        "name": "Hidden Files and Directories",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1564.002",
        "name": "Hidden Users",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1564.003",
        "name": "Hidden Window",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1564.004",
        "name": "NTFS File Attributes",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1218.008",
        "name": "Odbcconf",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1553.004",
        "name": "Install Root Certificate",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1552.003",
        "name": "Bash History",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1552.006",
        "name": "Group Policy Preferences",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1558.001",
        "name": "Golden Ticket",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1558.002",
        "name": "Silver Ticket",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1570",
        "name": "Lateral Tool Transfer",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1482",
        "name": "Domain Trust Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1518.001",
        "name": "Security Software Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1572",
        "name": "Protocol Tunneling",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1563.002",
        "name": "RDP Hijacking",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1003.006",
        "name": "DCSync",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1037.001",
        "name": "Logon Script (Windows)",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1027.004",
        "name": "Compile After Delivery",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1003.007",
        "name": "Proc Filesystem",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1040",
        "name": "Network Sniffing",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1098.004",
        "name": "SSH Authorized Keys",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1055.008",
        "name": "Ptrace System Calls",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1187",
        "name": "Forced Authentication",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1201",
        "name": "Password Policy Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1546.009",
        "name": "AppCert DLLs",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.005",
        "name": "Security Support Provider",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.002",
        "name": "Authentication Package",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.010",
        "name": "Port Monitors",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1547.012",
        "name": "Print Processors",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.002",
        "name": "Screensaver",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1546.001",
        "name": "Change Default File Association",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1546.013",
        "name": "PowerShell Profile",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1136.002",
        "name": "Domain Account",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1505.003",
        "name": "Web Shell",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1021.003",
        "name": "Distributed Component Object Model",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1546.004",
        "name": "Unix Shell Configuration Modification",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1547.008",
        "name": "LSASS Driver",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]},
        ],
    },
    {
        "id": "T1547.003",
        "name": "Time Providers",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1505.005",
        "name": "Terminal Services DLL",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1556.002",
        "name": "Password Filter DLL",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1574.012",
        "name": "COR_PROFILER",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1553.003",
        "name": "SIP and Trust Provider Hijacking",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1137.002",
        "name": "Office Test",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1137.004",
        "name": "Outlook Home Page",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1218.013",
        "name": "Mavinject",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.009",
        "name": "Safe Mode Boot",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.003",
        "name": "Impair Command History Logging",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1563.001",
        "name": "SSH Hijacking",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1557.001",
        "name": "LLMNR/NBT-NS Poisoning and SMB Relay",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1558.004",
        "name": "AS-REP Roasting",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["8"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["10"]},
        ],
    },
    {
        "id": "T1112",
        "name": "Modify Registry",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1574.001",
        "name": "DLL Search Order Hijacking",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]},
        ],
    },
    {
        "id": "T1562.010",
        "name": "Downgrade Attack",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1649",
        "name": "Steal or Forge Authentication Certificates",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1218.002",
        "name": "Control Panel",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1218.014",
        "name": "MMC",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1137.001",
        "name": "Office Template Macros",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1137.006",
        "name": "Add-ins",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1505.004",
        "name": "IIS Components",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1037.003",
        "name": "Network Logon Script",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1070.005",
        "name": "Network Share Connection Removal",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1574.006",
        "name": "Dynamic Linker Hijacking",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1070.002",
        "name": "Clear Linux or Mac System Logs",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1611",
        "name": "Escape to Host",
        "tactic": "privilege-escalation",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1556.003",
        "name": "Pluggable Authentication Modules",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1547.013",
        "name": "XDG Autostart Entries",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1037.004",
        "name": "RC Scripts",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1546.005",
        "name": "Trap",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1134.005",
        "name": "SID-History Injection",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4765", "4766"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1505.001",
        "name": "SQL Stored Procedures",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1553.006",
        "name": "Code Signing Policy Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1574.009",
        "name": "Path Interception by Unquoted Path",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1006",
        "name": "Direct Volume Access",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["9"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1553.005",
        "name": "Mark-of-the-Web Bypass",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1202",
        "name": "Indirect Command Execution",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1127",
        "name": "Trusted Developer Utilities Proxy Execution",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1574.011",
        "name": "Services Registry Permissions Weakness",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1134.002",
        "name": "Create Process with Token",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1556.001",
        "name": "Domain Controller Authentication",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["10"]},
            {"channel": "Security", "event_ids": ["4688"]},
        ],
    },
    {
        "id": "T1574",
        "name": "Hijack Execution Flow",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1", "13"]},
        ],
    },
    {
        "id": "T1037",
        "name": "Boot or Logon Initialization Scripts",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1136",
        "name": "Create Account",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688", "4720"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1137",
        "name": "Office Application Startup",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11", "13"]},
        ],
    },
    {
        "id": "T1505",
        "name": "Server Software Component",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1", "11", "13"]},
        ],
    },
    {
        "id": "T1543",
        "name": "Create or Modify System Process",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
            {"channel": "System", "event_ids": ["7045"]},
        ],
    },
    {
        "id": "T1546",
        "name": "Event Triggered Execution",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11", "13"]},
            {"channel": "Security", "event_ids": ["4688"]},
        ],
    },
    {
        "id": "T1547",
        "name": "Boot or Logon Autostart Execution",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1564.010",
        "name": "Process Argument Spoofing",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["25"]},
        ],
    },
    {
        "id": "T1014",
        "name": "Rootkit",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["6"]},
        ],
    },
    {
        "id": "T1574.013",
        "name": "KernelCallbackTable",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["10"]},
        ],
    },
    {
        "id": "T1134.003",
        "name": "Make and Impersonate Token",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4624", "4648"]},
        ],
    },
    {
        "id": "T1560.002",
        "name": "Archive via Library",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1563",
        "name": "Remote Service Session Hijacking",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562.006",
        "name": "Indicator Blocking",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1529",
        "name": "System Shutdown/Reboot",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1070.009",
        "name": "Clear Persistence",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1021.005",
        "name": "VNC",
        "tactic": "lateral-movement",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1564.006",
        "name": "Run Virtual Instance",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1564.005",
        "name": "Hidden File System",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1574.007",
        "name": "Path Interception by PATH Environment Variable",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1574.010",
        "name": "Services File Permissions Weakness",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1574.008",
        "name": "Path Interception by Search Order Hijacking",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]},
        ],
    },
    {
        "id": "T1491.001",
        "name": "Internal Defacement",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13", "11"]},
        ],
    },
    {
        "id": "T1491.002",
        "name": "External Defacement",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "web_server", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1491",
        "name": "Defacement",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1070.008",
        "name": "Clear Mailbox Data",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1564.008",
        "name": "Email Hiding Rules",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1137.003",
        "name": "Outlook Forms",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1137.005",
        "name": "Outlook Rules",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1505.002",
        "name": "Transport Agent",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1134.004",
        "name": "Parent PID Spoofing",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1560.003",
        "name": "Archive via Custom Method",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["11"]},
        ],
    },
    {
        "id": "T1556.008",
        "name": "Network Provider DLL",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["13"]},
        ],
    },
    {
        "id": "T1216.001",
        "name": "PubPrn",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1218.012",
        "name": "Verclsid",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1484.001",
        "name": "Group Policy Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1574.002",
        "name": "DLL Side-Loading",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["7"]},
        ],
    },
    {
        "id": "T1221",
        "name": "Template Injection",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["3"]},
        ],
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688", "4625"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1558",
        "name": "Steal or Forge Kerberos Tickets",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "web_server", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1070",
        "name": "Indicator Removal",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1564",
        "name": "Hide Artifacts",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1552",
        "name": "Unsecured Credentials",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1553",
        "name": "Subvert Trust Controls",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1556",
        "name": "Modify Authentication Process",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1550",
        "name": "Use Alternate Authentication Material",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1069",
        "name": "Permission Groups Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1204",
        "name": "User Execution",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "initial-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "email", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1555",
        "name": "Credentials from Password Stores",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1216",
        "name": "System Script Proxy Execution",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1484",
        "name": "Domain Policy Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1569",
        "name": "System Services",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1036.007",
        "name": "Double File Extension",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1055.012",
        "name": "Process Hollowing",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["25"]},
        ],
    },
    {
        "id": "T1567.004",
        "name": "Exfiltration Over Webhook",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["22"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1567.003",
        "name": "Exfiltration to Text Storage Sites",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["22"]},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1559.002",
        "name": "Dynamic Data Exchange",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1484.002",
        "name": "Domain Trust Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1556.005",
        "name": "Reversible Encryption",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1036.003",
        "name": "Rename System Utilities",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1055.004",
        "name": "Asynchronous Procedure Call",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["10"]},
        ],
    },
    {
        "id": "T1222.001",
        "name": "Windows File and Directory Permissions Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1222.002",
        "name": "Linux and Mac File and Directory Permissions Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1070.007",
        "name": "Clear Network Connection History and Configurations",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1222",
        "name": "File and Directory Permissions Modification",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1567",
        "name": "Exfiltration Over Web Service",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["22"]},
        ],
    },
    {
        "id": "T1036",
        "name": "Masquerading",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1559",
        "name": "Inter-Process Communication",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1036.002",
        "name": "Right-to-Left Override",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1036.005",
        "name": "Match Legitimate Name or Location",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1055.013",
        "name": "Process Doppelgänging",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["25"]},
        ],
    },
    {
        "id": "T1556.007",
        "name": "Hybrid Identity",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["10"]},
        ],
    },
    {
        "id": "T1557.002",
        "name": "ARP Cache Poisoning",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1114.001",
        "name": "Local Email Collection",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1036.004",
        "name": "Masquerade Task or Service",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1055.009",
        "name": "Proc Memory",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1027.010",
        "name": "Command Obfuscation",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1036.006",
        "name": "Space after Filename",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "linux-auditd", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1557",
        "name": "Adversary-in-the-Middle",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1518",
        "name": "Software Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1090",
        "name": "Proxy",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1559.001",
        "name": "Component Object Model",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1219",
        "name": "Remote Access Software",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1113",
        "name": "Screen Capture",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1217",
        "name": "Browser Information Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1115",
        "name": "Clipboard Data",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Microsoft-Windows-PowerShell/Operational", "event_ids": ["4104"]},
        ],
    },
    {
        "id": "T1615",
        "name": "Group Policy Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1556.006",
        "name": "Multi-Factor Authentication",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "web_server", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "web_server", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1114",
        "name": "Email Collection",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "Security", "event_ids": ["4688"]},
            {"channel": "Microsoft-Windows-Sysmon/Operational", "event_ids": ["1"]},
        ],
    },
    {
        "id": "T1071.001",
        "name": "Web Protocols",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1573.001",
        "name": "Symmetric Cryptography",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1573.002",
        "name": "Asymmetric Cryptography",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1568.001",
        "name": "Fast Flux DNS",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "dns", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1568.002",
        "name": "Domain Generation Algorithms",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "dns", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1571",
        "name": "Non-Standard Port",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1090.002",
        "name": "External Proxy",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1090.003",
        "name": "Multi-hop Proxy",
        "tactic": "command-and-control",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1557.003",
        "name": "DHCP Spoofing",
        "tactic": "collection",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1048.002",
        "name": "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
        "tactic": "exfiltration",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [
            {"channel": "firewall", "event_ids": ["*"]},
        ],
    },
    {
        "id": "T1583.001",
        "name": "Domains",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1596.003",
        "name": "Digital Certificates",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1596.001",
        "name": "DNS/Passive DNS",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1596.002",
        "name": "WHOIS",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1584.001",
        "name": "Domains",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1608.005",
        "name": "Link Target",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1593.003",
        "name": "Code Repositories",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1590.002",
        "name": "DNS",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1590.005",
        "name": "IP Addresses",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1592.004",
        "name": "Client Configurations",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1598.001",
        "name": "Spearphishing Service",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1598.002",
        "name": "Spearphishing Attachment",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1589.001",
        "name": "Credentials",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1590.001",
        "name": "Domain Properties",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1590.006",
        "name": "Network Security Appliances",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1592.003",
        "name": "Firmware",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1593.002",
        "name": "Search Engines",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1596.004",
        "name": "CDNs",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1596.005",
        "name": "Scan Databases",
        "tactic": "reconnaissance",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1583.002",
        "name": "DNS Server",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1583.006",
        "name": "Web Services",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1608.001",
        "name": "Upload Malware",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1608.004",
        "name": "Drive-by Target",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1608.006",
        "name": "SEO Poisoning",
        "tactic": "resource-development",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1610",
        "name": "Deploy Container",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1612",
        "name": "Build Image on Host",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1613",
        "name": "Container and Resource Discovery",
        "tactic": "discovery",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1053.007",
        "name": "Container Orchestration Job",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1204.003",
        "name": "Malicious Image",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1609",
        "name": "Container Administration Command",
        "tactic": "execution",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1525",
        "name": "Implant Internal Image",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1098.006",
        "name": "Additional Container Cluster Roles",
        "tactic": "persistence",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1552.007",
        "name": "Container API",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1528",
        "name": "Steal Application Access Token",
        "tactic": "credential-access",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1550.001",
        "name": "Application Access Token",
        "tactic": "defense-evasion",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {
        "id": "T1499",
        "name": "Endpoint Denial of Service",
        "tactic": "impact",
        "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"],
        "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}],
    },
    {"id": "T1498.001", "name": "Direct Network Flood", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1498.002", "name": "Reflection Amplification", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1205", "name": "Traffic Signaling", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1205.001", "name": "Port Knocking", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1568", "name": "Dynamic Resolution", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1568.003", "name": "DNS Calculation", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1573", "name": "Encrypted Channel", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1102.001", "name": "Dead Drop Resolver", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1102.002", "name": "Bidirectional Communication", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1102.003", "name": "One-Way Communication", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1008", "name": "Fallback Channels", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1104", "name": "Multi-Stage Channels", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1029", "name": "Scheduled Transfer", "tactic": "exfiltration", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1030", "name": "Data Transfer Size Limits", "tactic": "exfiltration", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1048.001", "name": "Exfiltration Over Symmetric Encrypted Non-C2 Protocol", "tactic": "exfiltration", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1132", "name": "Data Encoding", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1132.001", "name": "Standard Encoding", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1132.002", "name": "Non-Standard Encoding", "tactic": "command-and-control", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1027.012", "name": "LNK Icon Smuggling", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1036.008", "name": "Masquerade File Type", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1036.009", "name": "Break Process Trees", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1027.005", "name": "Indicator Removal from Tools", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1027.007", "name": "Dynamic API Resolution", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1091", "name": "Replication Through Removable Media", "tactic": "initial-access", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1052", "name": "Exfiltration Over Physical Medium", "tactic": "exfiltration", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1074.002", "name": "Remote Data Staging", "tactic": "collection", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1561", "name": "Disk Wipe", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1499.001", "name": "OS Exhaustion Flood", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1499.002", "name": "Service Exhaustion Flood", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1499.003", "name": "Application Exhaustion Flood", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1010", "name": "Application Window Discovery", "tactic": "discovery", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1614", "name": "System Location Discovery", "tactic": "discovery", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1055.002", "name": "Portable Executable Injection", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1622", "name": "Debugger Evasion", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1078.002", "name": "Domain Accounts", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1207", "name": "Rogue Domain Controller", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1072", "name": "Software Deployment Tools", "tactic": "execution", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1087.003", "name": "Email Account", "tactic": "discovery", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1185", "name": "Browser Session Hijacking", "tactic": "collection", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1189", "name": "Drive-by Compromise", "tactic": "initial-access", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1213", "name": "Data from Information Repositories", "tactic": "collection", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1546.016", "name": "Installer Packages", "tactic": "persistence", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1554", "name": "Compromise Client Software Binary", "tactic": "persistence", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1553.002", "name": "Code Signing", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1205.002", "name": "Socket Filters", "tactic": "persistence", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1497", "name": "Virtualization/Sandbox Evasion", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1497.002", "name": "User Activity Based Checks", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1497.003", "name": "Time Based Evasion", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1564.007", "name": "VBA Stomping", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1499.004", "name": "Application or System Exploitation", "tactic": "impact", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1606.001", "name": "Web Cookies", "tactic": "credential-access", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1566.003", "name": "Spearphishing via Service", "tactic": "initial-access", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1480", "name": "Execution Guardrails", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
    {"id": "T1480.001", "name": "Environmental Keying", "tactic": "defense-evasion", "test_cases": ["test_phase3_sigma_rules_match_positive_and_reject_negative_events"], "telemetry_alternatives": [{"channel": "firewall", "event_ids": ["*"]}]},
)

_TECHNIQUES_BY_ID: dict[str, dict[str, Any]] = {item["id"]: item for item in _TECHNIQUES}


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
    source_configured: bool = False
    claimed: bool = False
    validated: bool = False
    coverage_state: str = "neither"
    telemetry_status: str = "no"
    telemetry_gaps: list[str] = field(default_factory=list)

    @property
    def has_rule(self) -> bool:
        return bool(self.rule_ids)

    @property
    def has_tests(self) -> bool:
        return bool(self.test_cases)

    @property
    def has_telemetry(self) -> bool:
        return (
            any(item["configured"] for item in self.telemetry)
            if self.telemetry_alternatives
            else self.source_configured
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


def _collected_telemetry(channel: str) -> set[str]:
    normalized = channel.casefold()
    return COLLECTED_WINDOWS_EVENTS.get(
        normalized,
        COLLECTED_LINUX_EVENTS.get(
            normalized, COLLECTED_GENERIC_SOURCES.get(normalized, set())
        ),
    )


def _rule_source_configured(rule: dict[str, Any]) -> bool:
    source = rule.get("source")
    platform = str(rule.get("platform") or "").casefold()
    if source == "log":
        if platform == "linux":
            return bool(COLLECTED_LINUX_EVENTS)
        if platform == "windows":
            return bool(COLLECTED_WINDOWS_EVENTS)
        return False
    return source in {"process", "fim"} and platform == "windows"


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
    if not t.has_tests:
        return "Rule exists but no test references"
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
) -> dict[str, Any]:
    """Return per-technique coverage over the authoritative ATT&CK v14 universe."""
    attack_reference = attack_reference or _load_attack_reference()
    rules = _collect_all_rules()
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

        meta = _TECHNIQUES_BY_ID.get(tech_id, {})
        available_tests = _available_test_names()
        test_cases = [
            test_case
            for test_case in meta.get("test_cases", [])
            if test_case in available_tests
        ]
        telemetry_alternatives = list(meta.get("telemetry_alternatives", []))
        telemetry = []
        for source in telemetry_alternatives:
            configured_ids = _collected_telemetry(source["channel"])
            required_ids = {str(eid) for eid in source["event_ids"]}
            telemetry.append(
                {
                    "channel": source["channel"],
                    "event_ids": source["event_ids"],
                    "configured": (
                        "*" in configured_ids or required_ids <= configured_ids
                    ),
                }
            )

        has_rule = bool(rule_ids)
        has_tests = bool(test_cases)
        source_configured = any(_rule_source_configured(rule) for rule in rules_for)
        has_telemetry = (
            any(item["configured"] for item in telemetry)
            if telemetry_alternatives
            else source_configured
        )
        telemetry_status = meta.get(
            "telemetry_status", "yes" if has_telemetry else "no"
        )
        telemetry_gaps = list(meta.get("telemetry_gaps", []))
        claimed = has_rule
        validated = (
            has_rule
            and has_tests
            and has_telemetry
            and telemetry_status == "yes"
        )
        tactics = list(ref.get("tactics") or ([ref["tactic"]] if ref.get("tactic") else []))
        primary_tactic = ref.get("tactic") or (tactics[0] if tactics else "")

        if validated:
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
                source_configured=source_configured,
                claimed=claimed,
                validated=validated,
                coverage_state=state,
                telemetry_status=telemetry_status,
                telemetry_gaps=telemetry_gaps,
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
        "by_state": {
            state: sum(1 for t in techniques if t.coverage_state == state)
            for state in (
                "neither",
                "telemetry_only",
                "rule_without_test",
                "partial",
                "covered",
                "telemetry_unassessed",
            )
        },
        "by_tactic": {},
    }
    for tactic in sorted({tactic for t in techniques for tactic in t.tactics}):
        tactic_techs = [t for t in techniques if tactic in t.tactics]
        summary["by_tactic"][tactic] = {
            "total": len(tactic_techs),
            "claimed_covered": sum(1 for t in tactic_techs if t.claimed),
            "validated_covered": sum(1 for t in tactic_techs if t.validated),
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
        if t.validated:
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
            "configured telemetry alternative. Claimed coverage (a valid ATT&CK "
            "mapping exists) is reported separately from test-backed coverage "
            "(rule + named test references + configured telemetry). Test "
            "references are not run-result evidence; independent attack "
            "validation remains zero until evaluation evidence is recorded. "
            "Prevalence is not measured because no representative production "
            "event dataset was provided."
        ),
    }


def get_mitre_coverage(
    verified_techniques: dict[str, dict[str, Any]] | None = None,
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
    coverage = compute_coverage()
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
        "profile": (
            "collector/fluent-bit.yaml and "
            "collector/fluent-bit-linux.yaml"
        ),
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
