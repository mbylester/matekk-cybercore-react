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


RULES = [
    dict(id=1001, level=3, source="log", platform="linux", desc="SSH authentication failed", group="ssh_fail",
         required_fields=["log"],
         rx=r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1002, level=4, source="log", platform="linux", desc="SSH login attempt with invalid user", group="ssh_fail",
         required_fields=["log"],
         rx=r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1003, level=8, source="log", platform="linux", desc="Direct root login over SSH",
         required_fields=["log"],
         mitre={"id": "T1021.004", "name": "SSH"},
         rx=r"Accepted (?:password|publickey) for root from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=2002, level=7, source="log", platform="linux", desc="sudo authentication failure",
         required_fields=["log"],
         rx=r"sudo:.*(authentication failure|incorrect password)"),
    dict(id=2001, level=5, source="log", platform="linux", desc="sudo command executed",
         required_fields=["log"],
         rx=r"sudo:.*COMMAND="),
    dict(id=3002, level=12, source="fim", platform="linux", desc="Critical system file changed",
         required_fields=["log"],
         rx=r"^(modified|created|deleted|creation_time_changed): /etc/(passwd|shadow|sudoers|ssh/sshd_config)"),
    dict(id=4001, level=13, source="process", platform="linux", desc="Possible reverse shell",
         required_fields=["log"],
         mitre={"id": "T1059.004", "name": "Unix Shell"},
         rx=r"(/dev/tcp/|\bnc(at)?\b.*\s-e\s|\bsocat\b.*exec:)"),
    dict(id=4002, level=10, source="process", platform="linux", desc="Download piped to shell",
         required_fields=["log"],
         mitre={"id": "T1105", "name": "Ingress Tool Transfer"},
         rx=r"(curl|wget)\b.*\|\s*(ba|z)?sh\b"),
    dict(id=4003, level=10, source="process", platform="linux", desc="Possible crypto miner",
         required_fields=["log"],
         mitre={"id": "T1496", "name": "Resource Hijacking"},
         rx=r"\b(xmrig|minerd|cpuminer)\b"),
    dict(id=4004, level=8, source="process", platform="linux", desc="SUID bit set via chmod",
         required_fields=["log"],
         mitre={"id": "T1548.001", "name": "Setuid and Setgid"},
         rx=r"\bchmod\b.*\b[0-7]?[4-7][0-7]{3}\b|\bchmod\b.*\+s\b"),
    dict(
        id=4102,
        level=8,
        source="log",
        platform="windows",
        desc="PowerShell script retrieves remote content and dynamically executes it",
        matcher=_powershell_remote_download_and_execute,
        evidence_builder=_windows_event_evidence,
        required_fields=["EventID", "Channel", "ScriptBlockText"],
        mitre={"id": "T1059.001", "name": "PowerShell"},
    ),
]
RULES.extend(load_sigma_rules())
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