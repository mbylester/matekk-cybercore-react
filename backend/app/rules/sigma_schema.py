"""Shared schema constants and validation helpers for Sigma rules."""
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

_YAML = YAML(typ="safe")
_YAML.default_flow_style = False
_CONVERTED_RULES_DIR = Path(__file__).with_name("sigma_converted")
_SUPPORTED_TOP_LEVEL = {
    "title",
    "id",
    "rule_id",
    "description",
    "status",
    "level",
    "logsource",
    "detection",
    "mitre",
    "required_fields",
    "severity_rationale",
    "benign_explanations",
    "tuning",
    "correlation",
    "tags",
    "references",
    "author",
    "date",
    "modified",
    "falsepositives",
    "confidence",
    "confidence_rationale",
    "rule_version",
    "group",
    "group_regex",
    "license",
    "severity_override",
    "known_evasions",
    "test_events",
    "rollup_children",
    "runtime",
}
_LEVELS = {"informational": 1, "low": 3, "medium": 6, "high": 10, "critical": 13}
_SERVICES = {
    "sysmon": "microsoft-windows-sysmon/operational",
    "security": "security",
    "powershell": "microsoft-windows-powershell/operational",
    "system": "system",
    "windows_etw": "windows-silketw",
    "defender": "microsoft-windows-windows defender/operational",
    "auth": "linux-auth",
    "auditd": "linux-auditd",
    "journal": "linux-journal",
    "cron": "linux-cron",
    "syslog": "linux-syslog",
    "process": "linux-process",
    "fim": "linux-fim",
    "webserver": "web_server",
    "dns": "dns",
    "email": "email",
    "firewall": "firewall",
    "suricata": "suricata",
    "suricata_alert": "suricata_alert",
    "suricata_flow": "suricata_flow",
    "zeek": "zeek",
    "yara": "yara",
    "aws_cloudtrail": "aws_cloudtrail",
    "m365_audit": "m365_audit",
    "threat_intel": "threat-intel",
}
_WINDOWS_SERVICES = {"sysmon", "security", "powershell", "system", "windows_etw", "defender"}
_LINUX_SERVICES = {"auth", "auditd", "journal", "cron", "syslog", "process", "fim"}
_GENERIC_SERVICES = {
    "webserver", "dns", "email", "firewall", "suricata", "suricata_alert",
    "suricata_flow", "zeek", "yara", "aws_cloudtrail", "m365_audit", "threat_intel",
}
_CATEGORIES = {
    "process_creation": "process",
    "process_access": "log",
    "image_load": "log",
    "create_remote_thread": "log",
    "network_connection": "log",
    "authentication": "log",
    "account_management": "log",
    "group_management": "log",
    "ps_script": "log",
    "service_installation": "log",
    "scheduled_task": "log",
    "system_clear": "log",
    "file_event": "fim",
    "registry_event": "log",
    "dns_query": "log",
    "audit": "log",
    "web_access": "log",
    "email": "log",
    "firewall": "firewall",
}
_VALUE_OPERATORS = {"equals", "contains", "startswith", "endswith", "re", "cidr"}
_CONDITION_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[()]")
_TIMEFRAME = re.compile(r"^([1-9][0-9]*)([smhd])$")


class SigmaRuleError(ValueError):
    """A rule is invalid or uses constructs outside the supported subset."""


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            data = _YAML.load(file)
    except Exception as exc:
        raise SigmaRuleError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise SigmaRuleError(f"{path}: rule must be a YAML mapping")
    return data


def _as_string_list(value: Any, path: Path, field: str) -> list[str]:
    if isinstance(value, str) and value.strip():
        return [value]
    if isinstance(value, list) and value and all(
        isinstance(item, str) and item.strip() for item in value
    ):
        return value
    raise SigmaRuleError(f"{path}: {field} must be a non-empty string or string list")
