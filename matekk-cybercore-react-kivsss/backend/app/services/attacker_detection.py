"""Attacker-oriented views over persisted detection alerts and response history."""
from datetime import datetime, timezone
import ipaddress
import uuid
from typing import Any

from ..repositories import database

_MAX_HISTORY_EVENTS = 2_000
_MAX_SEEN_ALERT_IDS = 10_000


def _severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _validated_ip(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _attacks_from_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    attacks = []
    for alert in alerts:
        try:
            level = int(alert.get("level", 0))
        except (TypeError, ValueError):
            level = 0
        detected_at = alert.get("ts")
        if isinstance(detected_at, datetime):
            if detected_at.tzinfo is None:
                detected_at = detected_at.replace(tzinfo=timezone.utc)
            detected_at = detected_at.astimezone(timezone.utc).isoformat()
        elif detected_at is not None:
            detected_at = str(detected_at)
        source = str(alert.get("agent_id") or "unknown source")
        attacks.append(
            {
                "alertId": str(alert["id"]),
                "synthetic": bool(alert.get("synthetic", False)),
                "sourceIp": _validated_ip(alert.get("source_ip")),
                "source": source,
                "attackType": str(alert.get("description") or "Suspicious activity"),
                "severity": _severity(level),
                "severitySource": "detection rule",
                "target": str(alert.get("hostname") or "Unknown target"),
                "detectedAt": detected_at,
                "recordedAt": detected_at,
                "evidence": str(alert.get("log") or alert.get("description") or ""),
            }
        )
    return attacks


def _history(
    attacks: list[dict[str, Any]],
    state: dict[str, Any],
    *,
    updated_at: str | None = None,
    include_synthetic: bool = False,
) -> dict[str, Any]:
    attacker_ips = {
        attack["sourceIp"]
        for attack in attacks
        if attack["sourceIp"] is not None
    }
    approvals = {
        source_ip: [
            {
                key: value
                for key, value in approval.items()
                if key not in {"requestedBySub", "reviewedBySub"}
            }
            for approval in source_approvals
        ]
        for source_ip, source_approvals in state.get("approvals", {}).items()
    }
    response_events = [
        event
        for event in state.get("events", [])
        if bool(event.get("synthetic", False)) == include_synthetic
    ]
    return {
        "attacks": attacks,
        "attackers": len(attacker_ips),
        "totalAttacks": len(attacks),
        "updatedAt": updated_at
        or max(
            (
                str(value)
                for value in [
                    *(attack.get("recordedAt") for attack in attacks),
                    *(event.get("recordedAt") for event in response_events),
                ]
                if value
            ),
            default=None,
        ),
        "mitigations": state.get("mitigations", {}),
        "approvals": approvals,
        "events": response_events,
    }


def get_attacker_history(*, include_synthetic: bool = False) -> dict[str, Any]:
    alerts = database.get_alerts(limit=1000, synthetic=include_synthetic)
    return _history(
        _attacks_from_alerts(alerts),
        database.get_attacker_detection_state(),
        include_synthetic=include_synthetic,
    )


def run_attacker_detection(*, include_synthetic: bool = False) -> dict[str, Any]:
    alerts = database.get_alerts(limit=1000, synthetic=include_synthetic)
    attacks = _attacks_from_alerts(alerts)
    recorded_at = _utc_now()

    def record_new_findings(state: dict[str, Any]) -> dict[str, Any]:
        seen_ids = list(state.get("seenAlertIds", []))
        seen = set(seen_ids)
        for attack in attacks:
            alert_id = attack["alertId"]
            if alert_id in seen:
                continue
            seen.add(alert_id)
            seen_ids.append(alert_id)
            state.setdefault("events", []).append(
                {
                    "id": f"finding-{alert_id}",
                    "kind": "finding_detected",
                    "sourceIp": attack["sourceIp"],
                    "source": attack["source"],
                    "occurredAt": attack["detectedAt"],
                    "recordedAt": recorded_at,
                    "synthetic": attack["synthetic"],
                    "details": {
                        "alertId": alert_id,
                        "attackType": attack["attackType"],
                        "severity": attack["severity"],
                        "target": attack["target"],
                        "evidence": attack["evidence"],
                    },
                }
            )
        state["seenAlertIds"] = seen_ids[-_MAX_SEEN_ALERT_IDS:]
        state["events"] = state.get("events", [])[-_MAX_HISTORY_EVENTS:]
        return state

    state = database.update_attacker_detection_state(record_new_findings)
    return {
        "history": _history(
            attacks,
            state,
            updated_at=recorded_at,
            include_synthetic=include_synthetic,
        ),
        "scannedAt": recorded_at,
        "alertsScanned": len(attacks),
    }


def update_mitigation(
    source_ip: str,
    step_id: str,
    status: str,
    actor: dict[str, Any],
    *,
    include_synthetic: bool = False,
) -> dict[str, Any]:
    now = _utc_now()
    actor_name = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )

    def apply(state: dict[str, Any]) -> dict[str, Any]:
        step = state.setdefault("mitigations", {}).setdefault(source_ip, {}).setdefault(
            step_id, {}
        )
        previous_status = step.get("status", "not_started")
        step.update(
            {"status": status, "updatedAt": now, "updatedBy": actor_name}
        )
        state.setdefault("events", []).append(
            {
                "id": f"mitigation-{uuid.uuid4()}",
                "kind": "mitigation_updated",
                "sourceIp": source_ip,
                "occurredAt": now,
                "recordedAt": now,
                "details": {
                    "stepId": step_id,
                    "previousStatus": previous_status,
                    "status": status,
                    "updatedBy": actor_name,
                },
            }
        )
        state["events"] = state["events"][-_MAX_HISTORY_EVENTS:]
        return state

    state = database.update_attacker_detection_state(apply)
    return _history(
        _attacks_from_alerts(
            database.get_alerts(limit=1000, synthetic=include_synthetic)
        ),
        state,
        include_synthetic=include_synthetic,
    )


def request_block_approval(
    source_ip: str,
    reason: str,
    actor: dict[str, Any],
) -> dict[str, Any]:
    now = _utc_now()
    actor_sub = str(actor["sub"])
    actor_name = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    approval_id = str(uuid.uuid4())

    def apply(state: dict[str, Any]) -> dict[str, Any]:
        approvals = state.setdefault("approvals", {}).setdefault(source_ip, [])
        if any(approval.get("status") == "pending" for approval in approvals):
            raise ValueError("A block approval is already pending for this IP")
        approvals.append(
            {
                "id": approval_id,
                "action": "block_ip",
                "status": "pending",
                "requestedBy": actor_name,
                "requestedBySub": actor_sub,
                "requestedAt": now,
                "reason": reason.strip(),
                "reviewedBy": None,
                "reviewedBySub": None,
                "reviewedAt": None,
                "reviewNote": "",
            }
        )
        state.setdefault("events", []).append(
            {
                "id": f"approval-requested-{approval_id}",
                "kind": "approval_requested",
                "sourceIp": source_ip,
                "occurredAt": now,
                "recordedAt": now,
                "details": {
                    "requestedBy": actor_name,
                    "reason": reason.strip(),
                },
            }
        )
        state["events"] = state["events"][-_MAX_HISTORY_EVENTS:]
        return state

    state = database.update_attacker_detection_state(apply)
    return _history(
        _attacks_from_alerts(database.get_alerts(limit=1000, synthetic=False)), state
    )


def review_block_approval(
    source_ip: str,
    approval_id: str,
    decision: str,
    review_note: str,
    actor: dict[str, Any],
) -> dict[str, Any]:
    now = _utc_now()
    actor_sub = str(actor["sub"])
    actor_name = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )

    def apply(state: dict[str, Any]) -> dict[str, Any]:
        approvals = state.get("approvals", {}).get(source_ip, [])
        approval = next(
            (item for item in approvals if item.get("id") == approval_id), None
        )
        if approval is None:
            raise LookupError("Approval request not found")
        if approval.get("status") != "pending":
            raise ValueError("Approval request has already been reviewed")
        if approval.get("requestedBySub") == actor_sub:
            raise PermissionError("The requester cannot review their own request")
        approval.update(
            {
                "status": decision,
                "reviewedBy": actor_name,
                "reviewedBySub": actor_sub,
                "reviewedAt": now,
                "reviewNote": review_note.strip(),
            }
        )
        state.setdefault("events", []).append(
            {
                "id": f"approval-reviewed-{approval_id}",
                "kind": "approval_reviewed",
                "sourceIp": source_ip,
                "occurredAt": now,
                "recordedAt": now,
                "details": {
                    "decision": decision,
                    "reviewedBy": actor_name,
                    "reviewNote": review_note.strip(),
                },
            }
        )
        state["events"] = state["events"][-_MAX_HISTORY_EVENTS:]
        return state

    state = database.update_attacker_detection_state(apply)
    return _history(
        _attacks_from_alerts(database.get_alerts(limit=1000, synthetic=False)), state
    )
