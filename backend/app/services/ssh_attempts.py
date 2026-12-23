"""Read login attempts from SSH and PAM log lines.

One failed SSH login is logged several times: by sshd, by PAM, and by each log
file that is collected. Lines are therefore grouped by connection, and a
connection counts as many attempts as its most talkative source reports.
"""
import re
from collections import defaultdict
from typing import Any, Iterable

# A syslog header, so that text inside a log message cannot pass for one.
_HEADER = (
    r"^(?:<\d{1,3}>)?"
    r"(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+)?"
    r"(?:[\w./-]+(?:\[\d+\])?:\s+)?"
)
_REPEATED = re.compile(_HEADER + r"message repeated (\d{1,6}) times: \[")
_PAM_MORE = re.compile(r"\bPAM (\d{1,6}) more authentication failures?;")
_SSH_PROCESS = re.compile(r"\bsshd(?:-session)?\[(\d+)\]:")
_SSH_PORT = re.compile(r"\bfrom \S+ port (\d+)\b")
_SSH_PAM = re.compile(
    r"\bpam_\w+\(sshd(?:-session)?:auth\): authentication failure;"
    r"|\bPAM \d+ more authentication failures?;.*\btty=ssh\b"
)
_SSH_ACCEPTED = re.compile(r"\bAccepted \S+ for \S+ from \S+ port \d+")
_PAM_SOURCE = re.compile(r"\brhost=(?P<ip>[0-9A-Fa-f:.]+)(?:\s|$|\])")

PASSWORD, PAM, OFFER, ACCEPTED = "password", "pam", "offer", "accepted"


def attempt_count(log: str) -> int:
    """Return how many occurrences one log line stands for."""
    repeated = _REPEATED.match(log)
    more = _PAM_MORE.search(log)
    return max(1, int(repeated[1]) if repeated else 1) * max(1, int(more[1]) if more else 1)


def unmatched_ssh_kind(log: str) -> str | None:
    """Classify the SSH lines that matter to brute force but raise no alert themselves."""
    if _SSH_PAM.search(log):
        return PAM
    if _SSH_ACCEPTED.search(log):
        return ACCEPTED
    return None


def pam_source_ip(log: str) -> str | None:
    match = _PAM_SOURCE.search(log)
    return match["ip"] if match else None


def connection_attempt(event: Any, fallback: str) -> dict[str, Any]:
    """Describe an SSH line for counting. ``fallback`` names a connection it does not identify."""
    log = event.log
    process = _SSH_PROCESS.search(log)
    process_id = process[1] if process else getattr(event, "process_id", None)
    port = _SSH_PORT.search(log)
    if process_id:
        connection = f"pid:{process_id}"
    else:
        connection = f"port:{port[1]}" if port else fallback
    kind = unmatched_ssh_kind(log)
    if kind is None:
        kind = PASSWORD if "Failed password for " in log else OFFER
    return {
        "connection": connection,
        "kind": kind,
        "channel": event.channel or "",
        "attempts": attempt_count(log),
    }


def _connection_total(items: Iterable[dict[str, Any]]) -> int:
    totals: dict[tuple[str, str], int] = defaultdict(int)
    for item in items:
        totals[item["kind"], item["channel"]] += item["attempts"]
    accepted = any(kind == ACCEPTED for kind, _channel in totals)
    counts = [0]
    for (kind, _channel), total in totals.items():
        if kind == PASSWORD:
            counts.append(total)
        elif not accepted and kind != ACCEPTED:
            # A client offers its keys, or names an unknown user, once per connection.
            counts.append(min(total, 1) if kind == OFFER else total)
    return max(counts)


def new_attempts(items: Iterable[dict[str, Any]]) -> int:
    """Count attempts that no earlier alert covered, over all connections.

    After a successful login only wrong passwords count: trying several keys, or
    several PAM modules, before one succeeds is normal.
    """
    connections: dict[str, list[dict[str, Any]]] = defaultdict(list)
    without_connection = 0
    for item in items:
        if "connection" in item:
            connections[item["connection"]].append(item)
        elif not item.get("alerted"):
            # Left in Redis by a version that stored one plain item per failure.
            without_connection += 1
    return without_connection + sum(
        max(
            0,
            _connection_total(group)
            - _connection_total(item for item in group if item.get("alerted")),
        )
        for group in connections.values()
    )
