"""Run detections over an event batch and collect the alerts instead of saving them."""
from typing import Any, Callable, Sequence

from ..models.detection import Batch


def collect_batch_alerts(
    batches: Sequence[Batch],
    analyze: Callable[..., int],
    tokens: Sequence[str | None],
    skip: set[int] = frozenset(),
) -> tuple[int, list[dict[str, Any]]]:
    """Return the number of alerts fired and their rows, ready to save with the events.

    ``tokens`` holds one idempotency token per event across all batches, and
    ``skip`` the positions of events that were already processed.
    """
    fired = 0
    alert_records: list[dict[str, Any]] = []
    index = 0

    def collect_alert(
        alert_agent_id: str,
        alert_hostname: str,
        ts: float,
        rule_id: int,
        level: int,
        description: str,
        source_ip: str | None,
        log: str,
        event_id: str,
        synthetic: bool,
        user_name: str | None = None,
        threat_intel_matches: list[dict[str, Any]] | None = None,
        mitre_technique: str | None = None,
        matched_fields: dict[str, Any] | None = None,
        matched_events: list[dict[str, Any]] | None = None,
        confidence: str | None = None,
        occurrences: int = 1,
    ) -> None:
        if event_id and f"EventID={event_id}" not in log:
            log = f"{log}; EventID={event_id}"
        if event_id or synthetic:
            log = f"{log}; Synthetic={synthetic}"
        alert_records.append(
            {
                "agent_id": alert_agent_id,
                "hostname": alert_hostname,
                "ts": ts,
                "rule_id": rule_id,
                "level": level,
                "description": description,
                "source_ip": source_ip,
                "log": log,
                "event_id": event_id or None,
                "synthetic": synthetic,
                "user_name": user_name,
                "threat_intel_matches": threat_intel_matches,
                "mitre_technique": mitre_technique,
                "matched_fields": matched_fields,
                "matched_events": matched_events,
                "confidence": confidence,
                "occurrences": occurrences,
                "event_index": index,
            }
        )

    for batch in batches:
        for event in batch.events:
            if index not in skip:
                fired += analyze(
                    batch,
                    event,
                    alert_sink=collect_alert,
                    idempotency_key=tokens[index],
                )
            index += 1
    return fired, alert_records
