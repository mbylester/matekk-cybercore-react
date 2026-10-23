"""Detection rules. First matching rule per event wins, so list specific rules first.

`source` must equal the event source; `rx` is searched in the event message.
A named group `ip` is used for correlation and stored as the alert's source IP.
"""
import re

RULES = [
    # --- auth logs
    dict(id=1001, level=3, source="log", desc="SSH authentication failed", group="ssh_fail",
         rx=r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1002, level=4, source="log", desc="SSH login attempt with invalid user", group="ssh_fail",
         rx=r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=1003, level=8, source="log", desc="Direct root login over SSH",
         rx=r"Accepted (?:password|publickey) for root from (?P<ip>[0-9a-fA-F.:]+)"),
    dict(id=2002, level=7, source="log", desc="sudo authentication failure",
         rx=r"sudo:.*(authentication failure|incorrect password)"),
    dict(id=2001, level=5, source="log", desc="sudo command executed",
         rx=r"sudo:.*COMMAND="),
    # --- file integrity monitoring (message is "<change>: <path>")
    dict(id=3002, level=12, source="fim", desc="Critical system file changed",
         rx=r"^(modified|created|deleted|creation_time_changed): /etc/(passwd|shadow|sudoers|ssh/sshd_config)"),
    dict(id=3001, level=7, source="fim", desc="Monitored file changed",
         rx=r"^(modified|created|deleted|creation_time_changed): "),
    # --- process monitoring (message is the command line)
    dict(id=4001, level=13, source="process", desc="Possible reverse shell",
         rx=r"(/dev/tcp/|\bnc(at)?\b.*\s-e\s|\bsocat\b.*exec:)"),
    dict(id=4002, level=10, source="process", desc="Download piped to shell",
         rx=r"(curl|wget)\b.*\|\s*(ba|z)?sh\b"),
    dict(id=4003, level=10, source="process", desc="Possible crypto miner",
         rx=r"\b(xmrig|minerd|cpuminer)\b"),
    dict(id=4004, level=8, source="process", desc="SUID bit set via chmod",
         rx=r"\bchmod\b.*\b[0-7]?[4-7][0-7]{3}\b|\bchmod\b.*\+s\b"),
]
for _r in RULES:
    _r["_rx"] = re.compile(_r["rx"], re.I)

# Correlation: `count` events of a group from one IP within `window` seconds -> new alert
CORRELATION = {
    "ssh_fail": dict(id=1100, level=10, count=5, window=60,
                     desc="SSH brute force: repeated failures from same source"),
}