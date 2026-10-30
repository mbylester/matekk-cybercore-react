import json
from pathlib import Path

rules = [
    {"id": 1001, "name": "SSH authentication failed", "mitre": "T1110.001", "tactic": "Credential Access", "source": "Linux auth/syslog", "fields": ["log", "src_ip", "user"]},
    {"id": 1002, "name": "SSH login attempt with invalid user", "mitre": "T1110.001", "tactic": "Credential Access", "source": "Linux auth/syslog", "fields": ["log", "src_ip", "user"]},
    {"id": 1003, "name": "Direct root login over SSH", "mitre": "T1021.004", "tactic": "Lateral Movement", "source": "Linux auth/syslog", "fields": ["log", "src_ip"]},
    {"id": 2002, "name": "sudo authentication failure", "mitre": "T1548.003", "tactic": "Privilege Escalation", "source": "Linux auth/syslog", "fields": ["log"]},
    {"id": 2001, "name": "sudo command executed", "mitre": "T1548.003", "tactic": "Privilege Escalation", "source": "Linux auth/syslog", "fields": ["log"]},
    {"id": 3002, "name": "Critical system file changed", "mitre": "T1565.001", "tactic": "Impact", "source": "Sysmon FIM", "fields": ["file_path", "change_type"]},
    {"id": 4001, "name": "Possible reverse shell", "mitre": "T1059.004", "tactic": "Execution", "source": "Process telemetry", "fields": ["process_name", "command_line"]},
    {"id": 4002, "name": "Download piped to shell", "mitre": "T1105", "tactic": "Command and Control", "source": "Process telemetry", "fields": ["command_line"]},
    {"id": 4003, "name": "Possible crypto miner", "mitre": "T1496", "tactic": "Impact", "source": "Process telemetry", "fields": ["process_name", "command_line"]},
    {"id": 4004, "name": "SUID bit set via chmod", "mitre": "T1548.001", "tactic": "Privilege Escalation", "source": "Process telemetry", "fields": ["command_line"]},
    {"id": 4102, "name": "PowerShell script retrieves remote content and dynamically executes it", "mitre": "T1059.001", "tactic": "Execution", "source": "Windows PowerShell", "fields": ["script_block_text", "event_id"]},
    {"id": 4301, "name": "Encoded or hidden PowerShell process", "mitre": "T1059.001", "tactic": "Execution", "source": "Process telemetry", "fields": ["command_line"]},
    {"id": 4202, "name": "Member added to local Administrators group", "mitre": "T1098", "tactic": "Persistence", "source": "Windows Security", "fields": ["event_id", "target_user_name"]},
    {"id": 4302, "name": "LOLBin process uses download or script execution arguments", "mitre": "T1218", "tactic": "Defense Evasion", "source": "Process telemetry", "fields": ["process_name", "command_line"]},
    {"id": 4303, "name": "Process accesses LSASS with high-privilege rights", "mitre": "T1003.001", "tactic": "Credential Access", "source": "Sysmon", "fields": ["target_image", "granted_access"]},
    {"id": 4101, "name": "Office application launched script-capable child", "mitre": "T1566.001", "tactic": "Initial Access", "source": "Process telemetry", "fields": ["parent_process_name", "process_name"]},
    {"id": 4305, "name": "Scheduled task created", "mitre": "T1053.005", "tactic": "Persistence", "source": "Windows Security", "fields": ["event_id", "task_name"]},
    {"id": 4306, "name": "Windows Security audit log cleared", "mitre": "T1070.001", "tactic": "Defense Evasion", "source": "Windows Security", "fields": ["event_id"]},
    {"id": 4304, "name": "Windows service installed", "mitre": "T1543.003", "tactic": "Persistence", "source": "Windows Security", "fields": ["event_id", "service_name"]},
    {"id": 4201, "name": "Windows account created", "mitre": "T1136.001", "tactic": "Persistence", "source": "Windows Security", "fields": ["event_id", "target_user_name"]},
]

matrix = {
    "generated_at": "2026-10-30",
    "rules": rules,
    "summary": {
        "total_rules": len(rules),
        "unique_techniques": len({r["mitre"] for r in rules}),
    },
}

Path("attack_coverage.json").write_text(json.dumps(matrix, indent=2))

# ATT&CK Navigator layer
techniques = {}
for r in rules:
    techniques.setdefault(r["mitre"], {"techniqueID": r["mitre"], "score": 1, "color": "#3b82f6", "comment": r["name"], "enabled": True})

layer = {
    "name": "MATEKK CyberCore Detection Coverage",
    "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "Coverage based on implemented deterministic rules.",
    "filters": {"platforms": ["Windows", "Linux", "macOS"]},
    "sorting": 0,
    "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True},
    "hideDisabled": False,
    "techniques": list(techniques.values()),
    "gradient": {"colors": ["#ff6666", "#ffe766", "#8ec843"], "minValue": 0, "maxValue": 100},
    "legendItems": [],
    "metadata": [],
    "links": [],
    "showTacticRowBackground": False,
    "tacticRowBackground": "#dddddd",
    "selectTechniquesAcrossTactics": True,
    "selectSubtechniquesWithParent": False,
}

Path("attack_navigator_layer.json").write_text(json.dumps(layer, indent=2))
print("generated", len(rules), "rules")
