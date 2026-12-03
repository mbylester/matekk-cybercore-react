"""Detection rules. First matching rule per event wins, so list specific rules first.

`source` must equal the event source; `rx` is searched in the event message.
A named group `ip` is used for correlation and stored as the alert's source IP.
"""
import re

from ..models.detection import LogEvent
from .sigma_loader import (
    load_all_sigma_rules,
    load_converted_rules,
    load_sigma_rules,
)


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


_CONVERTED = load_converted_rules()
_SIGMA_RULES = load_all_sigma_rules()
PARENT_ROLLUPS = [
    rule for rule in load_sigma_rules() if rule["metadata"].get("rollup_children")
]
RULES = [
    rule for rule in _SIGMA_RULES if not rule["metadata"].get("rollup_children")
]

# Phase 4: count/group correlations are generated from Sigma-backed runtime rules.
CORRELATION = _CONVERTED["correlations"]
