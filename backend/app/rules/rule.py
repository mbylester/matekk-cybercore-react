"""Detection rules. First matching rule per event wins, so list specific rules first.

`source` must equal the event source; `rx` is searched in the event message.
A named group `ip` is used for correlation and stored as the alert's source IP.
"""
import re

from ..models.detection import LogEvent
from .sigma_loader import load_sigma_rules


def _is_windows_channel(event: LogEvent, channel: str) -> bool:
    return (event.channel or "").casefold() == channel.casefold()


def _powershell_remote_download_and_execute(event: LogEvent) -> bool:
    if (
        event.platform != "windows"
        or str(event.event_id) != "4104"
        or not _is_windows_channel(
            event, "Microsoft-Windows-PowerShell/Operational"
        )
    ):
        return False
    script = getattr(event, "script_block_text", "") or ""
    downloads_remote_content = re.search(
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|"
        r"DownloadString|DownloadFile)\b|System\.Net\.WebClient",
        script,
        re.I,
    )
    executes_dynamic_content = re.search(
        r"\b(?:Invoke-Expression|IEX)\b|\[scriptblock\]\s*::\s*Create",
        script,
        re.I,
    )
    return bool(downloads_remote_content and executes_dynamic_content)


def _windows_event_evidence(event: LogEvent) -> str:
    fields = [
        f"Channel={event.channel or ''}",
        f"EventID={event.event_id or ''}",
        "MITRE=T1059.001",
    ]
    for label, attribute in (
        ("SubjectUserName", "subject_user_name"),
        ("TargetUserName", "target_user_name"),
        ("TargetGroupSID", "target_group_sid"),
        ("MemberName", "member_name"),
        ("User", "user"),
        ("ScriptBlockId", "script_block_id"),
    ):
        value = getattr(event, attribute, None)
        if value:
            fields.append(f"{label}={value}")
    script = getattr(event, "script_block_text", None)
    if script:
        fields.append(f"ScriptBlockText={script}")
    fields.append(f"Message={event.log}")
    return "; ".join(fields)


RULES = []
# Phase 3: additional behavior-based rules
RULES.extend([
    dict(id=5001, level=6, source="process", platform="linux", desc="Cron persistence modification", required_fields=["command_line"], mitre={"id": "T1053.003", "name": "Cron"}, rx=r"crontab|/etc/cron|/var/spool/cron"),
    dict(id=5002, level=7, source="process", platform="linux", desc="Systemd unit file creation", required_fields=["command_line"], mitre={"id": "T1543.002", "name": "Systemd Service"}, rx=r"systemctl\s+(enable|start)|/etc/systemd/system"),
    dict(id=5003, level=8, source="process", platform="windows", desc="WMI persistence subscription", required_fields=["command_line"], mitre={"id": "T1546.003", "name": "WMI Event Subscription"}, rx=r"wmic.*subscription|__EventFilter|CommandLineEventConsumer"),
    dict(id=5004, level=7, source="process", platform="windows", desc="Registry run key modification", required_fields=["command_line"], mitre={"id": "T1547.001", "name": "Registry Run Keys"}, rx=r"reg\s+add.*\\\\(Run|RunOnce)"),
    dict(id=5005, level=6, source="process", platform="windows", desc="Startup folder modification", required_fields=["command_line"], mitre={"id": "T1547.001", "name": "Startup Folder"}, rx=r"\\\\Startup\\\\|shell:startup"),
    dict(id=5006, level=9, source="process", platform="windows", desc="UAC bypass via fodhelper", required_fields=["command_line"], mitre={"id": "T1548.002", "name": "Bypass User Account Control"}, rx=r"fodhelper|eventvwr.*msc|sdclt"),
    dict(id=5007, level=8, source="process", platform="windows", desc="Token manipulation / impersonation", required_fields=["command_line"], mitre={"id": "T1134", "name": "Access Token Manipulation"}, rx=r"runas|token.*impersonate|sekurlsa"),
    dict(id=5008, level=9, source="process", platform="windows", desc="LSASS memory dump", required_fields=["command_line"], mitre={"id": "T1003.001", "name": "LSASS Memory"}, rx=r"lsass.*dump|procdump.*lsass|minidump"),
    dict(id=5009, level=8, source="process", platform="windows", desc="SAM or NTDS access", required_fields=["command_line"], mitre={"id": "T1003.002", "name": "Security Account Manager"}, rx=r"\bsam\b|ntds\.dit|reg\s+save.*\bsam\b"),
    dict(id=5010, level=7, source="process", platform="windows", desc="Kerberoasting tooling", required_fields=["command_line"], mitre={"id": "T1558.003", "name": "Kerberoasting"}, rx=r"rubeus|kerberoast|GetUserSPNs"),
    dict(id=5011, level=6, source="process", platform="windows", desc="Windows account discovery via net commands", required_fields=["command_line"], mitre={"id": "T1087", "name": "Account Discovery"}, rx=r"\bnet(?:1)?(?:\.exe)?\s+(user|group|localgroup)\b"),
    dict(id=5012, level=7, source="process", platform="windows", desc="PsExec remote execution", required_fields=["command_line"], mitre={"id": "T1569.002", "name": "Service Execution"}, rx=r"psexec|paexec"),
    dict(id=5013, level=7, source="process", platform="windows", desc="WinRM remote execution", required_fields=["command_line"], mitre={"id": "T1021.006", "name": "Windows Remote Management"}, rx=r"winrm|Enter-PSSession|Invoke-Command"),
    dict(id=5014, level=6, source="process", platform="windows", desc="RDP session initiation", required_fields=["command_line"], mitre={"id": "T1021.001", "name": "Remote Desktop Protocol"}, rx=r"\bmstsc(?:\.exe)?\b|\brdesktop\b|\bxfreerdp\b"),
    dict(id=5015, level=8, source="process", platform="windows", desc="Shadow copy deletion", required_fields=["command_line"], mitre={"id": "T1490", "name": "Inhibit System Recovery"}, rx=r"vssadmin.*delete|shadowcopy.*delete|wmic.*shadowcopy.*delete"),
    dict(id=5016, level=9, source="process", platform="windows", desc="Mass file encryption indicator", required_fields=["command_line"], mitre={"id": "T1486", "name": "Data Encrypted for Impact"}, rx=r"cipher.*\/e|ransom|encrypt.*files"),
    dict(id=5017, level=7, source="process", platform="windows", desc="Service stop for impact", required_fields=["command_line"], mitre={"id": "T1489", "name": "Service Stop"}, rx=r"sc\s+stop|net\s+stop"),
    dict(id=5018, level=6, source="process", platform="linux", desc="Archive then upload", required_fields=["command_line"], mitre={"id": "T1560", "name": "Archive Collected Data"}, rx=r"tar.*czf|zip.*-r.*curl|7z.*a.*http"),
    dict(id=5019, level=6, source="process", platform="linux", desc="DNS anomaly / beaconing", required_fields=["command_line"], mitre={"id": "T1071.004", "name": "DNS"}, rx=r"dig\s+.*\+short|nslookup.*txt"),
    dict(id=5020, level=6, source="log", platform="linux", desc="Credential file access", required_fields=["log"], mitre={"id": "T1552.001", "name": "Credentials In Files"}, rx=r"/etc/shadow|\.aws/credentials|id_rsa"),
])
_SIGMA_RULES = load_sigma_rules()
PARENT_ROLLUPS = [
    rule for rule in _SIGMA_RULES if rule["metadata"].get("rollup_children")
]
RULES.extend(rule for rule in _SIGMA_RULES if not rule["metadata"].get("rollup_children"))
# This broad account-discovery rule is a fallback; specific Sigma rules must win.
_account_discovery_fallback = next(rule for rule in RULES if rule["id"] == 5011)
RULES.remove(_account_discovery_fallback)
RULES.append(_account_discovery_fallback)
for _r in RULES:
    if "rx" in _r:
        _r["_rx"] = re.compile(_r["rx"], re.I)

# Correlation: `count` events of a group from one IP within `window` seconds -> new alert
CORRELATION = {
    "ssh_fail": dict(id=1100, level=10, count=5, window=60,
                     desc="SSH brute force: repeated failures from same source",
                     source="log", platform="linux",
                     required_fields=["log", "ip"],
                     mitre={"id": "T1110.001", "name": "Password Guessing"}),
    "windows_logon": dict(
        id=1201,
        level=10,
        count=5,
        window=300,
        desc="Repeated Windows logon failures followed by success",
        source="log",
        platform="windows",
        required_fields=["EventID", "IpAddress", "TargetUserName", "LogonType"],
        mitre={"id": "T1110.001", "name": "Password Guessing"},
    ),

}