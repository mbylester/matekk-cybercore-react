from collections import defaultdict, deque
import ntpath

from ..repositories.database import save_alert
from ..models.detection import Event, Batch
from ..rules.rule import RULES, CORRELATION

_hits: dict = defaultdict(deque)  # group -> deque of (ts, ip)

def analyze(batch: Batch, ev: Event) -> int:
    """Run one event through the rules. Returns the number of alerts raised."""
    fired = 0
    for rule in RULES:
        if rule["source"] != ev.source:
            continue
        if rule.get("platform") and rule["platform"] != ev.platform:
            continue

        matcher = rule.get("matcher")
        if matcher:
            if not matcher(ev):
                continue
            ip = None
            evidence = _process_evidence(ev)
        else:
            m = rule["_rx"].search(ev.log)
            if not m:
                continue
            ip = m.groupdict().get("ip")
            evidence = ev.log

        save_alert(batch.agent_id, batch.hostname, ev.ts,
                   rule["id"], rule["level"], rule["desc"], ip, evidence)
        fired += 1

        group = rule.get("group")
        if group and ip:
            fired += _correlate(batch, ev, group, ip)
        break  # first match wins
    return fired


def _process_evidence(ev: Event) -> str:
    image = getattr(ev, "process_name", None)
    parent_image = getattr(ev, "parent_process_name", None)
    if ev.event_id != "1" or not image or not parent_image:
        return ev.log

    fields = [
        f"ParentImage={parent_image}",
        f"Image={image}",
        f"CommandLine={getattr(ev, 'command_line', None) or ''}",
    ]
    for label, value in (
        ("ParentCommandLine", getattr(ev, "parent_command_line", None)),
        ("User", getattr(ev, "user", None)),
        ("ProcessId", getattr(ev, "pid", None)),
        ("ParentProcessId", getattr(ev, "parent_process_id", None)),
        ("ProcessGuid", getattr(ev, "process_guid", None)),
        ("ParentProcessGuid", getattr(ev, "parent_process_guid", None)),
    ):
        if value is not None:
            fields.append(f"{label}={value}")
    return f"Sysmon Event ID 1: {'; '.join(fields)}"


def _correlate(batch: Batch, ev: Event, group: str, ip: str) -> int:
    corr = CORRELATION[group]
    q = _hits[(group, ip)]
    q.append(ev.ts)
    while q and ev.ts - q[0] > corr["window"]:
        q.popleft()
    if len(q) < corr["count"]:
        return 0
    save_alert(batch.agent_id, batch.hostname, ev.ts, corr["id"], corr["level"],
               corr["desc"], ip, f"{len(q)} events in {corr['window']}s from {ip}")
    q.clear()  # avoid re-alerting on every following event
    return 1