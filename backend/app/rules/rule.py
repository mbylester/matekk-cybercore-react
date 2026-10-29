"""Detection rules. First matching rule per event wins, so list specific rules first.

`source` must equal the event source; `rx` is searched in the event message.
A named group `ip` is used for correlation and stored as the alert's source IP.
"""
import ntpath
import re

from ..models.detection import ProcessEvent


def _office_spawned_script_host(event: ProcessEvent) -> bool:
    if event.platform != "windows" or event.event_id != "1":
        return False
    parents = {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
    }
    children = {
        "cmd.exe",
        "cscript.exe",
        "mshta.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
    }
    return (
        ntpath.basename(event.parent_process_name or "").lower() in parents
        and ntpath.basename(event.process_name or "").lower() in children
        and bool(event.command_line)
    )


RULES = [
    # These rules describe Linux telemetry and require an explicit platform label.
    dict(id=1001, level=3, source="log", platform="linux", desc="SSH authentication failed", group="ssh_fail",
         rx=r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1002, level=4, source="log", platform="linux", desc="SSH login attempt with invalid user", group="ssh_fail",
         rx=r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1003, level=8, source="log", platform="linux", desc="Direct root login over SSH",
         rx=r"Accepted (?:password|publickey) for root from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=2002, level=7, source="log", platform="linux", desc="sudo authentication failure",
         rx=r"sudo:.*(authentication failure|incorrect password)"),
    dict(id=2001, level=5, source="log", platform="linux", desc="sudo command executed",
         rx=r"sudo:.*COMMAND="),
    dict(id=3002, level=12, source="fim", platform="linux", desc="Critical system file changed",
         rx=r"^(modified|created|deleted|creation_time_changed): /etc/(passwd|shadow|sudoers|ssh/sshd_config)"),
    dict(id=4001, level=13, source="process", platform="linux", desc="Possible reverse shell",
         rx=r"(/dev/tcp/|\bnc(at)?\b.*\s-e\s|\bsocat\b.*exec:)"),
    dict(id=4002, level=10, source="process", platform="linux", desc="Download piped to shell",
         rx=r"(curl|wget)\b.*\|\s*(ba|z)?sh\b"),
    dict(id=4003, level=10, source="process", platform="linux", desc="Possible crypto miner",
         rx=r"\b(xmrig|minerd|cpuminer)\b"),
    dict(id=4004, level=8, source="process", platform="linux", desc="SUID bit set via chmod",
         rx=r"\bchmod\b.*\b[0-7]?[4-7][0-7]{3}\b|\bchmod\b.*\+s\b"),
    dict(
        id=4101,
        level=6,
        source="process",
        platform="windows",
        desc="Office application launched a script-capable child",
        matcher=_office_spawned_script_host,
    ),
]
for _r in RULES:
    if "rx" in _r:
        _r["_rx"] = re.compile(_r["rx"], re.I)

# Correlation: `count` events of a group from one IP within `window` seconds -> new alert
CORRELATION = {
    "ssh_fail": dict(id=1100, level=10, count=5, window=60,
                     desc="SSH brute force: repeated failures from same source"),
    "windows_logon": dict(
        id=1201,
        level=10,
        count=5,
        window=300,
        desc="Repeated Windows logon failures followed by success",
    ),
}