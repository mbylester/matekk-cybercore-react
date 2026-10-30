from collections import defaultdict, deque
from typing import Callable

from ..repositories.database import save_alert
from ..models.detection import Event, Batch
from ..rules.rule import RULES, CORRELATION

_hits: dict = defaultdict(deque)  # group -> deque of (ts, ip)

def analyze(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    """Run one event through the rules. Returns the number of alerts raised."""
    save = alert_sink or save_alert
    fired = 0
    for rule in RULES:
        if rule["source"] != ev.source:
            continue
        m = rule["_rx"].search(ev.log)
        if not m:
            continue
 
        ip = m.groupdict().get("ip") or ev.src_ip
        save(batch.agent_id, batch.hostname, ev.ts,
             rule["id"], rule["level"], rule["desc"], ip, ev.log)
        fired += 1
 
        group = rule.get("group")
        if group and ip:
            fired += _correlate(batch, ev, group, ip, alert_sink=save)
        break  # first match wins
    return fired


def _correlate(
    batch: Batch,
    ev: Event,
    group: str,
    ip: str,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    save = alert_sink or save_alert
    corr = CORRELATION[group]
    q = _hits[(group, ip)]
    q.append(ev.ts)
    while q and ev.ts - q[0] > corr["window"]:
        q.popleft()
    if len(q) < corr["count"]:
        return 0
    save(
        batch.agent_id,
        batch.hostname,
        ev.ts,
        corr["id"],
        corr["level"],
        corr["desc"],
        ip,
        f"{len(q)} events in {corr['window']}s from {ip}; {ev.log}",
    )
    q.clear()  # avoid re-alerting on every following event
    return 1
