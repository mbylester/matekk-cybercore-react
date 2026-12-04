"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
import json
import hashlib
import re
import uuid
from typing import Any, Callable, Optional, Sequence, TypeVar

from sqlalchemy import (
    JSON,
    String,
    Text,
    and_,
    cast,
    create_engine,
    delete,
    func,
    inspect,
    literal,
    or_,
    select,
    union_all,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload, sessionmaker
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..core.config import (
    ALERT_CREATED_WORKFLOWS_ENABLED,
    CASE_SLA_DUE_SOON_HOURS,
    CASE_SLA_TARGET_HOURS,
    DATABASE_URL,
    DETECTION_ENVIRONMENTS,
    EVENT_RETENTION_DAYS,
    SIMULATED_ATTACKS_ENABLED,
    TASK_SLA_DUE_SOON_HOURS,
    USING_DEFAULT_DATABASE,
)
from ..core.identity_directory import get_keycloak_assignment_directory
from ..models.database_models import (
    Agent, ApplicationState, AuditLog, Base, Case, CaseClosureReview, CaseDetectionFeedback, CaseDetectionFeedbackAction, CaseEvidence, CaseNote, CaseSlaNotification, CaseTask,
    CaseTaskDetectionFollowUp, DetectionAlert, DetectionEvaluationRun, DetectionIncident, DetectionRuleState,
    DetectionRuleStateHistory, EntityRiskState, IngestedEvent,
    ProcessedQueueMessage, SoarExecution, SoarWorkflow, ThreatIntelFeedState,
    ThreatIntelIndicator, ThreatIntelLookup,
)
from ..models.soar_models import (SoarConnector, SoarExecutionEvent, SoarOutbox,
                                  SoarStepRun, SoarWorkflowVersion)
from ..services.attack_taxonomy import classify_attack
from ..services.telemetry_correlation import CORRELATION_COVERAGE_EVENT_LIMIT

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set before starting the backend.")

engine = create_engine(
    DATABASE_URL,
    echo=False,
    future=True,
    pool_pre_ping=True,
    pool_recycle=1800,
)
if USING_DEFAULT_DATABASE or (
    SIMULATED_ATTACKS_ENABLED and engine.dialect.name == "sqlite"
):
    Base.metadata.create_all(engine)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

SEVERITY_LEVELS = {"low": 3, "medium": 6, "high": 10, "critical": 13}
_SEARCH_ATTACK_TYPE_TACTICS = {
    "recon": {"reconnaissance", "discovery"},
    "lateral_movement": {"lateral-movement"},
    "privilege_escalation": {"privilege-escalation"},
    "exfiltration": {"exfiltration"},
}
_DASHBOARD_STATE_KEY = "dashboard"
_SEED_PATH = Path(__file__).resolve().parents[1] / "data" / "mock_data.json"
_STATE_RESULT = TypeVar("_STATE_RESULT")
_ENTITY_RISK_HALF_LIFE_SECONDS = 6 * 60 * 60
_ENTITY_RISK_RETENTION_DAYS = 30
_MAX_ENTITY_RISK_STATES = 100_000
_INCIDENT_WINDOW_SECONDS = 10 * 60
_MAX_INCIDENT_TIMELINE_ENTRIES = 200
_MAX_INCIDENT_FINGERPRINTS = 2_000
_ATTACK_V14_DATA_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "attack_v14_techniques.json"
)
_ATTACKER_DETECTION_STATE_KEY = "attacker-detection"
_ATTACKER_DETECTION_DEFAULT = {
    "mitigations": {},
    "approvals": {},
    "events": [],
    "seenAlertIds": [],
}


class IncidentCaseConflict(ValueError):
    """An incident contains alerts that are already assigned to another case."""


class CaseAlertConflict(ValueError):
    """One or more selected alerts are already assigned to a case."""


def _seed_application_state() -> dict:
    """Load the bundled demo content once as initial persisted application data."""
    seed = json.loads(_SEED_PATH.read_text(encoding="utf-8"))
    seed["blocklist"] = []
    return seed


def _decode_application_state(payload: dict) -> dict:
    state = deepcopy(payload)
    state["blocklist"] = set(state.get("blocklist", []))
    return state


def _encode_application_state(state: dict) -> dict:
    payload = deepcopy(state)
    payload["blocklist"] = sorted(payload.get("blocklist", set()))
    return payload


def get_application_state() -> dict:
    """Read the persisted dashboard document, creating its initial seed once."""
    with SessionLocal() as session:
        row = session.get(ApplicationState, _DASHBOARD_STATE_KEY)
        if row is not None:
            return _decode_application_state(row.payload)
        row = ApplicationState(
            state_key=_DASHBOARD_STATE_KEY,
            payload=_seed_application_state(),
        )
        session.add(row)
        try:
            session.commit()
            return _decode_application_state(row.payload)
        except IntegrityError:
            # Another API worker may initialize the row at the same time.
            session.rollback()
            row = session.get(ApplicationState, _DASHBOARD_STATE_KEY)
            if row is None:
                raise
            return _decode_application_state(row.payload)


def update_application_state(
    update: Callable[[dict], _STATE_RESULT],
    *,
    audit: dict[str, Any] | None = None,
) -> _STATE_RESULT:
    """Apply one serialized state change and commit it to PostgreSQL."""
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _DASHBOARD_STATE_KEY)
            .with_for_update()
        )
        if row is None:
            row = ApplicationState(
                state_key=_DASHBOARD_STATE_KEY,
                payload=_seed_application_state(),
            )
            session.add(row)
            try:
                session.flush()
            except IntegrityError:
                # A concurrent first request initialized the state row.
                session.rollback()
                row = session.scalar(
                    select(ApplicationState)
                    .where(ApplicationState.state_key == _DASHBOARD_STATE_KEY)
                    .with_for_update()
                )
                if row is None:
                    raise
        state = _decode_application_state(row.payload)
        result = update(state)
        row.payload = _encode_application_state(state)
        if audit is not None:
            _record_audit(
                session,
                audit["entity_type"],
                audit["entity_id"],
                audit["action"],
                audit["actor"],
                audit["details"],
            )
        session.commit()
        return result


def get_attacker_detection_state() -> dict:
    """Read persisted attacker-response state without creating a row."""
    with SessionLocal() as session:
        row = session.get(ApplicationState, _ATTACKER_DETECTION_STATE_KEY)
        if row is None:
            return deepcopy(_ATTACKER_DETECTION_DEFAULT)
        return deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)


def update_attacker_detection_state(
    update: Callable[[dict], _STATE_RESULT],
) -> _STATE_RESULT:
    """Apply one serialized attacker-response state change."""
    try:
        with SessionLocal() as session:
            row = session.scalar(
                select(ApplicationState)
                .where(ApplicationState.state_key == _ATTACKER_DETECTION_STATE_KEY)
                .with_for_update()
            )
            if row is None:
                row = ApplicationState(
                    state_key=_ATTACKER_DETECTION_STATE_KEY,
                    payload=deepcopy(_ATTACKER_DETECTION_DEFAULT),
                )
                session.add(row)
                session.flush()
            state = deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)
            result = update(state)
            row.payload = state
            session.commit()
            return deepcopy(result)
    except IntegrityError:
        # If two first writes race, the winner created the state row; apply the
        # losing update against that row instead of losing analyst input.
        with SessionLocal() as session:
            row = session.scalar(
                select(ApplicationState)
                .where(ApplicationState.state_key == _ATTACKER_DETECTION_STATE_KEY)
                .with_for_update()
            )
            if row is None:
                raise
            state = deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)
            result = update(state)
            row.payload = state
            session.commit()
            return deepcopy(result)


def _severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _case_number(case_id: str) -> Optional[int]:
    prefix, separator, number = case_id.partition("-")
    if prefix != "C" or not separator or not number.isdecimal():
        return None
    value = int(number)
    return value if value > 0 else None


def _serialize_case_alert(alert: DetectionAlert) -> dict:
    matched_fields = alert.matched_fields or {}
    matched_events = alert.matched_events or []
    latest_event = next(
        (event for event in reversed(matched_events) if isinstance(event, dict)),
        {},
    )
    source_ip = alert.source_ip or latest_event.get("source_ip") or next((
        matched_fields.get(key) for key in (
            "source_ip", "src_ip", "SourceIp", "SourceAddress",
            "SourceNetworkAddress", "IpAddress",
        ) if matched_fields.get(key)
    ), None)
    target_ip = next((value for value in (
        latest_event.get("target_ip"), matched_fields.get("destination_ip"),
        matched_fields.get("dst_ip"), matched_fields.get("DestinationIp"),
        matched_fields.get("DestinationAddress"), latest_event.get("host_ip"),
        matched_fields.get("host_ip"),
    ) if value), None)
    return {
        "id": str(alert.id),
        "rule_id": alert.rule_id,
        "mitre_technique": alert.mitre_technique,
        "title": alert.description,
        "status": alert.status,
        "severity": _severity(alert.level),
        "createdAt": alert.ts.isoformat(),
        "hostname": alert.hostname or latest_event.get("hostname"),
        "source_ip": source_ip,
        "target_ip": target_ip,
        "event_id": alert.event_id or latest_event.get("event_id") or latest_event.get("EventID"),
        "source": latest_event.get("source_type") or latest_event.get("source"),
    }


def _serialize_case(case: Case) -> dict:
    opened = case.created_at
    if opened.tzinfo is not None:
        opened = opened.astimezone(timezone.utc)
    owner_sub = case.owner_sub
    return {
        "id": f"C-{case.id:03d}",
        "title": case.title,
        "summary": case.log or "",
        "owner": case.owner,
        "ownerSub": owner_sub,
        "ownerType": "user" if owner_sub else "unassigned" if case.owner == "Unassigned" else "team",
        "status": case.status,
        "severity": _severity(case.level),
        "openedAt": opened.isoformat(),
        "opened": opened.date().isoformat(),
        "recoveryChecklist": case.recovery_checklist or [],
        "closureReview": _serialize_case_closure_review(case.closure_review),
        "notes": [
            {
                "text": note.content,
                "author": note.author,
                "createdAt": note.created_at.isoformat(),
            }
            for note in sorted(
                case.notes,
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )
        ],
        "alerts": [
            _serialize_case_alert(alert)
            for alert in sorted(case.alerts, key=lambda item: item.id, reverse=True)
        ],
        "evidence": [
            {
                "id": evidence.id,
                "title": evidence.title,
                "uri": evidence.uri,
                "description": evidence.description,
                "createdBy": evidence.created_by_username,
                "createdAt": evidence.created_at.isoformat(),
            }
            for evidence in sorted(
                case.evidence,
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )
        ],
    }


def _serialize_case_closure_review(
    review: Optional[CaseClosureReview],
) -> Optional[dict[str, Any]]:
    if review is None:
        return None
    return {
        "outcome": review.outcome,
        "rootCause": review.root_cause,
        "impact": review.impact,
        "resolution": review.resolution,
        "lessonsLearned": review.lessons_learned,
        "updatedAt": _as_utc(review.updated_at).isoformat() if review.updated_at else None,
        "updatedBy": review.updated_by_username,
        "closedAt": _as_utc(review.closed_at).isoformat() if review.closed_at else None,
        "closedBy": review.closed_by_username,
    }


def _serialize_alert(alert: DetectionAlert) -> dict:
    intel_matches = alert.threat_intel_matches or []
    matched_fields = alert.matched_fields or {}
    matched_events = alert.matched_events or []
    latest_event = next(
        (event for event in reversed(matched_events) if isinstance(event, dict)),
        {},
    )
    attack = classify_attack(
        description=alert.description,
        mitre_technique=alert.mitre_technique,
        evidence=alert.log,
    )
    source_ip = alert.source_ip or latest_event.get("source_ip")
    if not source_ip:
        source_ip = next((matched_fields.get(key) for key in (
            "source_ip", "src_ip", "SourceIp", "SourceAddress", "SourceNetworkAddress", "IpAddress"
        ) if matched_fields.get(key)), None)
    target_ip = next((value for value in (
        latest_event.get("target_ip"), matched_fields.get("destination_ip"),
        matched_fields.get("dst_ip"), matched_fields.get("DestinationIp"),
        matched_fields.get("DestinationAddress"), matched_fields.get("host_ip"),
        latest_event.get("host_ip"),
    ) if value), None)
    return {
        "id": alert.id,
        "ts": alert.ts,
        "agent_id": alert.agent_id,
        "hostname": alert.hostname,
        "rule_id": alert.rule_id,
        "level": alert.level,
        "status": alert.status,
        "description": alert.description,
        "attack_type": attack["attack_type"],
        "attack_category": attack["attack_category"],
        "attack_tool": attack["attack_tool"],
        "source_ip": source_ip,
        "log": alert.log,
        "event_id": alert.event_id,
        "synthetic": alert.synthetic,
        "user_name": alert.user_name,
        "case_id": f"C-{alert.case_id:03d}" if alert.case_id else None,
        "incident_id": alert.incident_id,
        "risk_scores": alert.risk_scores or {},
        "threat_intel_matches": intel_matches,
        "threat_intel_confidence": max(
            (int(match.get("confidence", 0)) for match in intel_matches),
            default=None,
        ),
        "mitre_technique": alert.mitre_technique,
        "matched_fields": matched_fields,
        "matched_events": matched_events,
        "source": latest_event.get("source_type") or latest_event.get("source"),
        "target_ip": target_ip,
        "confidence": alert.confidence,
    }


def _serialize_incident(incident: DetectionIncident) -> dict:
    timeline = incident.event_timeline or []
    techniques = _attack_v14_techniques()
    mitre_chain = []
    for entry in timeline:
        for technique_id in entry.get("mitre_techniques", []):
            technique = techniques.get(technique_id, {})
            mitre_chain.append(
                {
                    "alert_id": entry.get("alert_id"),
                    "timestamp": entry.get("timestamp"),
                    "technique_id": technique_id,
                    "technique_name": technique.get("name"),
                    "tactics": technique.get("tactics", []),
                }
            )
    return {
        "id": incident.id,
        "title": incident.title,
        "hostname": incident.hostname,
        "status": incident.status,
        "severity": _severity(incident.level),
        "level": incident.level,
        "risk_score": round(incident.risk_score, 2),
        "started_at": _as_utc(incident.started_at).isoformat(),
        "last_seen": _as_utc(incident.last_seen).isoformat(),
        "synthetic": bool(incident.synthetic),
        "alert_count": incident.alert_count,
        "alerts": [
            {
                "id": entry.get("alert_id"),
                "rule_id": entry.get("rule_id"),
                "title": entry.get("title"),
                "timestamp": entry.get("timestamp"),
            }
            for entry in timeline
        ],
        "entities": incident.entities or {},
        "mitre_techniques": incident.mitre_techniques or [],
        "mitre_chain": mitre_chain,
        "timeline": timeline,
        "case_id": f"C-{incident.case_id:03d}" if incident.case_id else None,
    }


@lru_cache(maxsize=1)
def _attack_v14_techniques() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(_ATTACK_V14_DATA_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"could not load ATT&CK v14 technique metadata: {_ATTACK_V14_DATA_PATH}"
        ) from exc
    if (
        not isinstance(data, dict)
        or data.get("version") != "14"
        or data.get("release") != "14.1"
        or not isinstance(data.get("techniques"), list)
    ):
        raise RuntimeError(
            f"invalid ATT&CK v14.1 technique metadata: {_ATTACK_V14_DATA_PATH}"
        )
    return {
        item["id"]: {
            "name": item.get("name"),
            "tactics": item.get("tactics", []),
        }
        for item in data["techniques"]
        if isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("tactics", []), list)
    }


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _entity_risk_values(alert: DetectionAlert) -> list[tuple[str, str]]:
    entities = [("host", alert.hostname)]
    if alert.user_name:
        entities.append(("user", alert.user_name))
    if alert.source_ip:
        entities.append(("source_ip", alert.source_ip))
    return [
        (entity_type, value[:256].casefold())
        for entity_type, value in entities
        if value and value.strip()
    ]


def _update_entity_risk(session, alert: DetectionAlert) -> dict[str, float]:
    event_time = _as_utc(alert.ts)
    observed_at = datetime.now(timezone.utc)
    contribution = min(30.0, max(1.0, float(alert.level * 2)))
    scores: dict[str, float] = {}
    duplicate_id = session.scalar(
        select(DetectionAlert.id)
        .where(
            DetectionAlert.id != alert.id,
            DetectionAlert.hostname == alert.hostname,
            DetectionAlert.ts == alert.ts,
            DetectionAlert.rule_id == alert.rule_id,
            DetectionAlert.level == alert.level,
            DetectionAlert.event_id == alert.event_id,
            DetectionAlert.source_ip == alert.source_ip,
            DetectionAlert.user_name == alert.user_name,
            DetectionAlert.log == alert.log,
            DetectionAlert.synthetic.is_(bool(alert.synthetic)),
        )
        .limit(1)
    )
    for entity_type, entity_value in _entity_risk_values(alert):
        state = session.scalar(
            select(EntityRiskState)
            .where(
                EntityRiskState.entity_type == entity_type,
                EntityRiskState.entity_value == entity_value,
                EntityRiskState.synthetic.is_(bool(alert.synthetic)),
            )
            .with_for_update()
        )
        if duplicate_id is not None:
            if state is not None:
                scores[entity_type] = round(state.risk_score, 2)
            continue
        if state is None:
            candidate = EntityRiskState(
                entity_type=entity_type,
                entity_value=entity_value,
                synthetic=bool(alert.synthetic),
                risk_score=contribution,
                last_seen=event_time,
                updated_at=observed_at,
            )
            try:
                with session.begin_nested():
                    session.add(candidate)
                    session.flush()
                state = candidate
                score = contribution
            except IntegrityError:
                state = session.scalar(
                    select(EntityRiskState)
                    .where(
                        EntityRiskState.entity_type == entity_type,
                        EntityRiskState.entity_value == entity_value,
                        EntityRiskState.synthetic.is_(bool(alert.synthetic)),
                    )
                    .with_for_update()
                )
                if state is None:
                    raise
                score = _accumulate_entity_risk(
                    state, event_time, contribution, observed_at
                )
        else:
            score = _accumulate_entity_risk(
                state, event_time, contribution, observed_at
            )
        scores[entity_type] = round(score, 2)
    return scores


def _accumulate_entity_risk(
    state: EntityRiskState,
    event_time: datetime,
    contribution: float,
    observed_at: datetime,
) -> float:
    previous_time = _as_utc(state.last_seen)
    elapsed = (event_time - previous_time).total_seconds()
    if elapsed >= 0:
        state.risk_score = state.risk_score * (
            2 ** (-elapsed / _ENTITY_RISK_HALF_LIFE_SECONDS)
        ) + contribution
        state.last_seen = event_time
    else:
        state.risk_score += contribution * (
            2 ** (elapsed / _ENTITY_RISK_HALF_LIFE_SECONDS)
        )
    state.risk_score = min(100.0, state.risk_score)
    state.updated_at = observed_at
    return state.risk_score


def _incident_fingerprint(alert: DetectionAlert) -> str:
    identity = {
        "event_id": alert.event_id or "",
        "hostname": alert.hostname.casefold(),
        "level": alert.level,
        "log": alert.log or "",
        "rule_id": alert.rule_id,
        "source_ip": alert.source_ip or "",
        "synthetic": bool(alert.synthetic),
        "ts": _as_utc(alert.ts).isoformat(),
        "user_name": (alert.user_name or "").casefold(),
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()


def _incident_timeline_entry(alert: DetectionAlert, fingerprint: str) -> dict[str, Any]:
    evidence = alert.log or ""
    technique_values = set()
    for match in re.findall(r"MITRE=([A-Za-z0-9.,_-]+)", evidence):
        technique_values.update(
            value for value in match.split(",") if value.startswith("T")
        )
    if alert.mitre_technique:
        technique_values.add(alert.mitre_technique)
    return {
        "fingerprint": fingerprint,
        "alert_id": alert.id,
        "timestamp": _as_utc(alert.ts).isoformat(),
        "rule_id": alert.rule_id,
        "title": alert.description,
        "level": alert.level,
        "event_id": alert.event_id,
        "source_ip": alert.source_ip,
        "user": alert.user_name,
        "mitre_techniques": sorted(technique_values),
        "matched_fields": alert.matched_fields or {},
        "matched_events": alert.matched_events or [],
        "confidence": alert.confidence,
        "evidence": evidence,
    }


def _update_alert_incident(
    session,
    alert: DetectionAlert,
    risk_scores: dict[str, float],
) -> DetectionIncident | None:
    event_time = _as_utc(alert.ts)
    lower_bound = event_time - timedelta(seconds=_INCIDENT_WINDOW_SECONDS)
    upper_bound = event_time + timedelta(seconds=120)
    nearby_alerts = session.scalars(
        select(DetectionAlert)
        .where(
            DetectionAlert.hostname == alert.hostname,
            DetectionAlert.synthetic.is_(bool(alert.synthetic)),
            DetectionAlert.ts >= lower_bound,
            DetectionAlert.ts <= upper_bound,
        )
        .order_by(DetectionAlert.ts, DetectionAlert.id)
        .limit(500)
    ).all()
    distinct: dict[str, DetectionAlert] = {}
    for row in nearby_alerts:
        distinct.setdefault(_incident_fingerprint(row), row)
    if not distinct:
        distinct[_incident_fingerprint(alert)] = alert

    incident = session.scalar(
        select(DetectionIncident)
        .where(
            DetectionIncident.hostname == alert.hostname,
            DetectionIncident.synthetic.is_(bool(alert.synthetic)),
            DetectionIncident.last_seen >= lower_bound,
            DetectionIncident.started_at <= upper_bound,
        )
        .order_by(DetectionIncident.last_seen.desc())
        .limit(1)
        .with_for_update()
    )
    if incident is None and len(distinct) < 2 and alert.level < 10 and max(
        risk_scores.values(), default=0.0
    ) < 20:
        return None

    if incident is None:
        incident = DetectionIncident(
            incident_key=uuid.uuid4().hex,
            hostname=alert.hostname,
            title=f"Correlated detection activity on {alert.hostname}"[:256],
            status="open",
            level=alert.level,
            risk_score=max(risk_scores.values(), default=0.0),
            started_at=event_time,
            last_seen=event_time,
            synthetic=bool(alert.synthetic),
            alert_count=0,
            event_timeline=[],
            event_fingerprints=[],
            entities={},
            mitre_techniques=[],
        )
        session.add(incident)
        session.flush()

    fingerprints = list(incident.event_fingerprints or [])
    fingerprint_set = set(fingerprints)
    timeline = list(incident.event_timeline or [])
    for fingerprint, row in distinct.items():
        if fingerprint in fingerprint_set:
            continue
        fingerprints.append(fingerprint)
        fingerprint_set.add(fingerprint)
        timeline.append(_incident_timeline_entry(row, fingerprint))
    timeline.sort(key=lambda item: (item["timestamp"], item["alert_id"]))
    incident.event_timeline = timeline[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    incident.event_fingerprints = fingerprints[-_MAX_INCIDENT_FINGERPRINTS:]
    incident.alert_count = min(len(fingerprints), _MAX_INCIDENT_FINGERPRINTS)
    if timeline:
        incident.started_at = min(
            _as_utc(incident.started_at),
            datetime.fromisoformat(timeline[0]["timestamp"]),
        )
        incident.last_seen = max(
            _as_utc(incident.last_seen),
            datetime.fromisoformat(timeline[-1]["timestamp"]),
        )
    incident.level = max(
        [incident.level, *(row.level for row in distinct.values())]
    )
    incident.risk_score = max(
        incident.risk_score, max(risk_scores.values(), default=0.0)
    )
    entities = dict(incident.entities or {})
    entities["host"] = alert.hostname
    if alert.user_name:
        entities["users"] = sorted(
            set(entities.get("users", [])) | {alert.user_name}
        )[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    if alert.source_ip:
        entities["source_ips"] = sorted(
            set(entities.get("source_ips", [])) | {alert.source_ip}
        )[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    incident.entities = entities
    techniques = set(incident.mitre_techniques or [])
    for entry in incident.event_timeline:
        techniques.update(entry.get("mitre_techniques", []))
    incident.mitre_techniques = sorted(techniques)
    for row in nearby_alerts:
        row.incident_id = incident.id
    alert.incident_id = incident.id
    return incident


def _persist_alert_correlation_state(session, alerts: list[DetectionAlert]) -> None:
    for alert in alerts:
        alert.risk_scores = _update_entity_risk(session, alert)
        _update_alert_incident(session, alert, alert.risk_scores)


def _record_audit(
    session,
    entity_type: str,
    entity_id: str,
    action: str,
    actor: dict[str, Any],
    details: dict[str, Any],
) -> None:
    actor_sub = str(actor["sub"])
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    session.add(
        AuditLog(
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            actor_sub=actor_sub,
            actor_username=username,
            user=username[:64],
            details=json.dumps(details, ensure_ascii=True),
            payload=details,
        )
    )


def _serialize_audit_entry(entry: AuditLog) -> dict:
    return {
        "id": entry.id,
        "entityType": entry.entity_type,
        "entityId": entry.entity_id,
        "action": entry.action,
        "actorSub": entry.actor_sub,
        "actorUsername": entry.actor_username or entry.user,
        "details": entry.payload or {},
        "createdAt": entry.timestamp.isoformat(),
    }


def touch_agent(agent_id: str, hostname: str) -> None:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            agent = Agent(agent_id=agent_id, hostname=hostname, last_seen=now)
            session.add(agent)
            try:
                session.commit()
                return
            except IntegrityError:
                session.rollback()
                agent = session.get(Agent, agent_id)
                if agent is None:
                    raise

                agent.hostname = hostname
                agent.last_seen = now
        else:
            agent.hostname = hostname
            agent.last_seen = now

        session.commit()


def save_alert(
    agent_id: str,
    hostname: str,
    ts: float,
    rule_id: int,
    level: int,
    desc: str,
    ip: Optional[str],
    log: str,
    event_id: str = "",
    synthetic: bool = False,
    user_name: Optional[str] = None,
    threat_intel_matches: Optional[list[dict]] = None,
    mitre_technique: Optional[str] = None,
    matched_fields: Optional[dict[str, Any]] = None,
    matched_events: Optional[list[dict[str, Any]]] = None,
    confidence: Optional[str] = None,
) -> None:
    if event_id and f"EventID={event_id}" not in log:
        log = f"{log}; EventID={event_id}"
    if event_id or synthetic:
        log = f"{log}; Synthetic={synthetic}"
    with SessionLocal() as session:
        alert = DetectionAlert(
                agent_id=agent_id,
                hostname=hostname,
                ts=datetime.fromtimestamp(ts, tz=timezone.utc),
                rule_id=rule_id,
                level=level,
                description=desc,
                source_ip=ip,
                log=log[:1000],
                event_id=event_id or None,
                synthetic=synthetic,
                user_name=user_name,
                threat_intel_matches=threat_intel_matches,
                mitre_technique=mitre_technique,
                matched_fields=matched_fields,
                matched_events=matched_events,
                confidence=confidence,
            )
        session.add(alert)
        session.flush()
        _persist_alert_correlation_state(session, [alert])
        _enqueue_alert_created_workflows(session, [alert])
        session.commit()


def _enqueue_alert_created_workflows(session, alerts: list[DetectionAlert]) -> None:
    """Atomically queue enabled alert-triggered workflows with their alert."""
    if not ALERT_CREATED_WORKFLOWS_ENABLED:
        return
    workflows = session.scalars(select(SoarWorkflow).where(SoarWorkflow.enabled.is_(True))).all()
    for alert in alerts:
        for workflow in workflows:
            trigger = (workflow.definition or {}).get("trigger") or {}
            if trigger.get("type", "manual") != "alert_created":
                continue
            request_id = f"alert:{alert.id}:workflow:{workflow.id}"
            existing = session.scalar(select(SoarExecution.id).where(SoarExecution.request_id == request_id))
            if existing is not None:
                continue
            intel_matches = alert.threat_intel_matches or []
            intel_confidence = max(
                (int(match.get("confidence", 0)) for match in intel_matches),
                default=None,
            )
            alert_payload = {"id": alert.id, "agent_id": alert.agent_id, "hostname": alert.hostname,
                "source_ip": alert.source_ip, "level": alert.level, "description": alert.description,
                "synthetic": bool(alert.synthetic),
                "threat_intel_matches": intel_matches,
                "threat_intel_confidence": intel_confidence,
                "mitre_technique": alert.mitre_technique,
                "matched_fields": alert.matched_fields or {},
                "matched_events": alert.matched_events or [],
                "confidence": alert.confidence}
            context = {
                "trigger_type": "alert_created",
                "trigger": {"type": "alert_created", "alert_id": alert.id, "alert": alert_payload,
                    "ip": alert.source_ip, "hostname": alert.hostname, "synthetic": bool(alert.synthetic)},
                "alert_id": alert.id,
                "alert": alert_payload,
                "ip": alert.source_ip, "hostname": alert.hostname,
                "synthetic": bool(alert.synthetic),
                "_actor": {"sub": "system:alert-trigger", "username": "Alert trigger"},
                "_request_id": request_id,
            }
            version = session.scalar(select(SoarWorkflowVersion).where(
                SoarWorkflowVersion.workflow_id == workflow.id,
                SoarWorkflowVersion.definition_version == workflow.definition_version))
            execution = SoarExecution(workflow_id=workflow.id, status="queued", request_id=request_id,
                workflow_version_id=version.id if version else None, correlation_id=request_id,
                trigger_type="alert_created", trigger_ref=str(alert.id), trigger_payload=context,
                actor_sub="system:alert-trigger", actor_username="Alert trigger",
                mode=workflow.mode, input=context, synthetic=bool(alert.synthetic),
                dry_run=bool(alert.synthetic or workflow.dry_run_default))
            session.add(execution)
            session.flush()
            session.add(SoarOutbox(topic="workflow.execute",
                idempotency_key=f"workflow.execute:{request_id}", aggregate_type="execution",
                aggregate_id=str(execution.id), payload={"request_id": request_id,
                    "workflow_id": workflow.id, "execution_id": execution.id, "context": context},
                status="pending"))
            session.add(SoarExecutionEvent(execution_id=execution.id, event_type="execution_queued",
                data={"request_id": request_id, "trigger_type": "alert_created", "alert_id": alert.id}))


def save_ingested_events(records: list[dict]) -> None:
    """Persist normalized inputs and their OCSF mappings in one transaction."""
    if not records:
        return
    with SessionLocal() as session:
        session.add_all(IngestedEvent(**record) for record in records)
        session.commit()


def persist_queue_message(
    message_id: str,
    agent_id: str,
    hostname: str,
    records: list[dict],
    alerts: list[dict],
) -> bool:
    """Atomically persist one queue message's effects and its dedupe marker.

    Returns False when another attempt already committed this message. The
    unique marker and all event/alert rows share one database transaction, so
    a worker crash cannot commit the effects without also recording completion.
    """
    try:
        with SessionLocal() as session:
            if session.get(ProcessedQueueMessage, message_id) is not None:
                return False

            session.add(ProcessedQueueMessage(message_id=message_id))
            session.flush()

            agent = session.get(Agent, agent_id)
            now = datetime.now(timezone.utc)
            if agent is None:
                session.add(Agent(agent_id=agent_id, hostname=hostname, last_seen=now))
            else:
                agent.hostname = hostname
                agent.last_seen = now
            session.flush()

            session.add_all(IngestedEvent(**record) for record in records)
            alert_rows = [
                DetectionAlert(
                    agent_id=agent_id,
                    hostname=hostname,
                    ts=datetime.fromtimestamp(float(alert["ts"]), tz=timezone.utc),
                    rule_id=int(alert["rule_id"]),
                    level=int(alert["level"]),
                    description=str(alert["description"]),
                    source_ip=alert.get("source_ip"),
                    user_name=alert.get("user_name"),
                    event_id=alert.get("event_id"),
                    synthetic=bool(alert.get("synthetic", False)),
                    log=str(alert.get("log") or "")[:1000],
                    threat_intel_matches=alert.get("threat_intel_matches"),
                    mitre_technique=alert.get("mitre_technique"),
                    matched_fields=alert.get("matched_fields"),
                    matched_events=alert.get("matched_events"),
                    confidence=alert.get("confidence"),
                )
                for alert in alerts
            ]
            session.add_all(alert_rows)
            session.flush()
            _persist_alert_correlation_state(session, alert_rows)
            _enqueue_alert_created_workflows(session, alert_rows)
            session.commit()
            return True
    except IntegrityError:
        # A concurrent worker may have committed this message after our first
        # lookup. Treat only that unique-key collision as a duplicate; re-raise
        # all unrelated integrity errors so the queue retries the message.
        with SessionLocal() as session:
            if session.get(ProcessedQueueMessage, message_id) is not None:
                return False
        raise


def ping_database() -> bool:
    """Return True when PostgreSQL responds to a trivial query."""
    try:
        with SessionLocal() as session:
            session.execute(select(1))
        return True
    except Exception:  # noqa: BLE001
        return False


def cleanup_ingested_events(retention_days: int = EVENT_RETENTION_DAYS) -> int:
    """Delete retained event payloads older than the configured window."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with SessionLocal() as session:
        result = session.execute(
            delete(IngestedEvent).where(IngestedEvent.received_at < cutoff)
        )
        session.commit()
        return result.rowcount or 0


def cleanup_entity_risk_states(
    retention_days: int = _ENTITY_RISK_RETENTION_DAYS,
    max_states: int = _MAX_ENTITY_RISK_STATES,
) -> int:
    """Expire stale risk state and enforce a bounded persistent entity catalog."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if max_states < 1:
        raise ValueError("max_states must be at least 1")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with SessionLocal() as session:
        removed = session.execute(
            delete(EntityRiskState).where(EntityRiskState.updated_at < cutoff)
        ).rowcount or 0
        count = session.scalar(select(func.count()).select_from(EntityRiskState)) or 0
        excess = count - max_states
        if excess > 0:
            stale_ids = session.scalars(
                select(EntityRiskState.id)
                .order_by(EntityRiskState.updated_at.asc(), EntityRiskState.id.asc())
                .limit(excess)
            ).all()
            if stale_ids:
                removed += session.execute(
                    delete(EntityRiskState).where(EntityRiskState.id.in_(stale_ids))
                ).rowcount or 0
        session.commit()
        return removed


def get_ingested_events(
    limit: int = 100,
    agent_id: Optional[str] = None,
    source_type: Optional[str] = None,
    source_types: Optional[Sequence[str]] = None,
    after_id: Optional[int] = None,
) -> list[dict]:
    """Return newest retained normalized events for the authenticated API."""
    stmt = select(IngestedEvent)
    if agent_id:
        stmt = stmt.where(IngestedEvent.agent_id == agent_id)
    if source_types is not None:
        if not source_types:
            return []
        stmt = stmt.where(IngestedEvent.source_type.in_(source_types))
    elif source_type:
        stmt = stmt.where(IngestedEvent.source_type == source_type)
    if after_id is not None:
        stmt = stmt.where(IngestedEvent.id > after_id).order_by(IngestedEvent.id.asc())
    else:
        stmt = stmt.order_by(IngestedEvent.id.desc())
    stmt = stmt.limit(max(1, min(limit, 500)))

    with SessionLocal() as session:
        rows = session.scalars(stmt).all()
        return [
            _serialize_ingested_event(row)
            for row in rows
        ]


def get_recent_correlation_coverage_events(
    *,
    start_time: datetime,
    limit: int = CORRELATION_COVERAGE_EVENT_LIMIT,
) -> list[dict]:
    """Return bounded recent events used for endpoint correlation coverage."""
    stmt = (
        select(
            IngestedEvent.id,
            IngestedEvent.agent_id,
            IngestedEvent.hostname,
            IngestedEvent.event_time,
            IngestedEvent.source_type,
            IngestedEvent.normalized_event,
        )
        .where(
            IngestedEvent.event_time >= start_time,
            IngestedEvent.synthetic.is_(False),
            or_(
                and_(
                    IngestedEvent.source_type == "log",
                    IngestedEvent.event_id == "3",
                ),
                and_(
                    IngestedEvent.source_type == "process",
                    IngestedEvent.event_id == "1",
                ),
            ),
        )
        .order_by(IngestedEvent.event_time.desc(), IngestedEvent.id.desc())
        .limit(max(1, min(limit, CORRELATION_COVERAGE_EVENT_LIMIT)))
    )
    with SessionLocal() as session:
        rows = session.execute(stmt).all()
    return [
        {
            "id": row.id,
            "agent_id": row.agent_id,
            "hostname": row.hostname,
            "event_time": row.event_time,
            "source_type": row.source_type,
            "normalized_event": row.normalized_event,
        }
        for row in rows
    ]


def _serialize_ingested_event(row: IngestedEvent) -> dict:
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "hostname": row.hostname,
        "event_time": row.event_time,
        "source_type": row.source_type,
        "normalized_event": row.normalized_event,
        "ocsf_event": row.ocsf_event,
        "received_at": row.received_at,
    }


def get_ingested_events_in_window(
    *,
    agent_id: str,
    hostname: str,
    start_time: datetime,
    end_time: datetime,
    limit: int = 1000,
) -> list[dict]:
    """Return bounded normalized telemetry for one endpoint and time window."""
    stmt = (
        select(IngestedEvent)
        .where(
            IngestedEvent.agent_id == agent_id,
            IngestedEvent.hostname == hostname,
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time <= end_time,
            IngestedEvent.synthetic.is_(False),
        )
        .order_by(IngestedEvent.event_time.asc(), IngestedEvent.id.asc())
        .limit(max(1, min(limit, 2000)))
    )
    with SessionLocal() as session:
        return [
            _serialize_ingested_event(row)
            for row in session.scalars(stmt).all()
        ]


def get_process_creation_events_by_guid(
    *,
    agent_id: str,
    hostname: str,
    process_guids: Sequence[str],
    start_time: datetime,
    end_time: datetime,
) -> list[dict]:
    """Find retained process-create events joined by Sysmon ProcessGuid."""
    normalized_guids = [str(guid).strip("{}").casefold() for guid in process_guids if guid]
    if not normalized_guids:
        return []

    process_guid = IngestedEvent.normalized_event["fields"]["ProcessGuid"].as_string()
    stmt = (
        select(IngestedEvent)
        .where(
            IngestedEvent.agent_id == agent_id,
            IngestedEvent.hostname == hostname,
            IngestedEvent.source_type == "process",
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time <= end_time,
            IngestedEvent.synthetic.is_(False),
            func.lower(func.replace(func.replace(process_guid, "{", ""), "}", "")).in_(
                normalized_guids
            ),
        )
        .order_by(IngestedEvent.event_time.desc(), IngestedEvent.id.desc())
        .limit(100)
    )
    with SessionLocal() as session:
        return [
            _serialize_ingested_event(row)
            for row in session.scalars(stmt).all()
        ]


def search_records(
    *,
    query: str,
    start_time: datetime,
    end_time: datetime,
    hostname: Optional[str] = None,
    agent_id: Optional[str] = None,
    source_type: Optional[str] = None,
    event_id: Optional[str] = None,
    record_type: str = "all",
    attack_types: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Search PostgreSQL's authoritative event and alert records."""
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    if end_time.tzinfo is None:
        end_time = end_time.replace(tzinfo=timezone.utc)
    if end_time <= start_time or end_time - start_time > timedelta(days=90):
        raise ValueError("search window must be positive and no longer than 90 days")
    if record_type not in {"all", "events", "alerts"}:
        raise ValueError("record_type must be all, events, or alerts")
    if attack_types is not None and attack_types not in _SEARCH_ATTACK_TYPE_TACTICS:
        raise ValueError("unsupported attack type")
    if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
        raise ValueError("search pagination is outside the supported bounds")

    technique_ids = set()
    if attack_types:
        attack_tactics = _SEARCH_ATTACK_TYPE_TACTICS[attack_types]
        technique_ids = {
            technique_id
            for technique_id, technique in _attack_v14_techniques().items()
            if attack_tactics.intersection(technique["tactics"])
        }

    def literal_contains(value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    events = None
    if record_type in {"all", "events"} and attack_types is None:
        event_filters = [
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time < end_time,
        ]
        if query.strip():
            event_filters.append(
                cast(IngestedEvent.normalized_event, Text).ilike(
                    literal_contains(query.strip()), escape="\\"
                )
            )
        if hostname:
            event_filters.append(
                IngestedEvent.hostname.ilike(literal_contains(hostname.strip()), escape="\\")
            )
        if agent_id:
            event_filters.append(IngestedEvent.agent_id == agent_id.strip())
        if source_type:
            event_filters.append(IngestedEvent.source_type == source_type)
        if event_id:
            event_filters.append(
                IngestedEvent.normalized_event["event_id"].as_string() == event_id
            )

        events = select(
            literal("event", type_=String).label("record_type"),
            IngestedEvent.id.label("id"),
            IngestedEvent.event_time.label("timestamp"),
            IngestedEvent.hostname.label("hostname"),
            IngestedEvent.agent_id.label("agent_id"),
            IngestedEvent.source_type.label("source_type"),
            IngestedEvent.normalized_event["event_id"].as_string().label("event_id"),
            IngestedEvent.normalized_event["log"].as_string().label("message"),
            literal(None, type_=String).label("source_ip"),
            literal(None, type_=String).label("mitre_technique"),
            IngestedEvent.normalized_event.label("normalized_event"),
            IngestedEvent.ocsf_event.label("ocsf_event"),
        ).where(*event_filters)

    alerts = None
    if record_type in {"all", "alerts"} and source_type is None:
        alert_filters = [
            DetectionAlert.ts >= start_time,
            DetectionAlert.ts < end_time,
        ]
        if query.strip():
            search_pattern = literal_contains(query.strip())
            alert_filters.append(
                or_(
                    DetectionAlert.description.ilike(search_pattern, escape="\\"),
                    DetectionAlert.log.ilike(search_pattern, escape="\\"),
                    DetectionAlert.source_ip.ilike(search_pattern, escape="\\"),
                )
            )
        if hostname:
            alert_filters.append(
                DetectionAlert.hostname.ilike(
                    literal_contains(hostname.strip()), escape="\\"
                )
            )
        if agent_id:
            alert_filters.append(DetectionAlert.agent_id == agent_id.strip())
        if event_id:
            alert_filters.append(
                DetectionAlert.log.ilike(
                    literal_contains(f"EventID={event_id}"), escape="\\"
                )
            )
        if attack_types is not None:
            alert_filters.append(DetectionAlert.mitre_technique.in_(technique_ids))

        alerts = select(
            literal("alert", type_=String).label("record_type"),
            DetectionAlert.id.label("id"),
            DetectionAlert.ts.label("timestamp"),
            DetectionAlert.hostname.label("hostname"),
            DetectionAlert.agent_id.label("agent_id"),
            literal(None, type_=String).label("source_type"),
            literal(None, type_=String).label("event_id"),
            (func.coalesce(DetectionAlert.description, "") + " "
             + func.coalesce(DetectionAlert.log, "")).label("message"),
            DetectionAlert.source_ip.label("source_ip"),
            DetectionAlert.mitre_technique.label("mitre_technique"),
            literal(None, type_=JSON).label("normalized_event"),
            literal(None, type_=JSON).label("ocsf_event"),
        ).where(*alert_filters)

    statements = [statement for statement in (events, alerts) if statement is not None]
    records = union_all(*statements).subquery()
    with SessionLocal() as session:
        total = session.scalar(select(func.count()).select_from(records)) or 0
        rows = session.execute(
            select(records)
            .order_by(
                records.c.timestamp.desc(),
                records.c.id.desc(),
                records.c.record_type.asc(),
            )
            .offset(offset)
            .limit(limit)
        ).mappings()
        results = [dict(row) for row in rows]

    techniques = _attack_v14_techniques()
    for result in results:
        technique = techniques.get(result.pop("mitre_technique", None), {})
        result["mitre_tactics"] = technique.get("tactics", [])

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": offset + limit if offset + limit < total else None,
        "results": results,
    }


def get_alerts(
    min_level: int = 0,
    agent_id: Optional[str] = None,
    limit: int = 100,
    synthetic: bool = False,
    *,
    exclude_agent_id: Optional[str] = None,
    max_level: Optional[int] = None,
    hostname: Optional[str] = None,
    source_ip: Optional[str] = None,
    rule_id: Optional[int] = None,
    status: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    include_synthetic: bool = False,
) -> list[dict]:
    stmt = select(DetectionAlert).where(DetectionAlert.level >= min_level)
    if not include_synthetic:
        stmt = stmt.where(DetectionAlert.synthetic.is_(synthetic))

    if agent_id:
        stmt = stmt.where(DetectionAlert.agent_id == agent_id)
    if exclude_agent_id:
        stmt = stmt.where(DetectionAlert.agent_id != exclude_agent_id)
    if max_level is not None:
        stmt = stmt.where(DetectionAlert.level <= max_level)
    if hostname:
        stmt = stmt.where(DetectionAlert.hostname.ilike(f"%{hostname}%"))
    if source_ip:
        stmt = stmt.where(DetectionAlert.source_ip == source_ip)
    if rule_id is not None:
        stmt = stmt.where(DetectionAlert.rule_id == rule_id)
    if status:
        stmt = stmt.where(DetectionAlert.status == status)
    if since is not None:
        stmt = stmt.where(DetectionAlert.ts >= since)
    if until is not None:
        stmt = stmt.where(DetectionAlert.ts <= until)

    stmt = stmt.order_by(DetectionAlert.id.desc()).limit(max(1, min(limit, 1000)))

    with SessionLocal() as session:
        alerts = session.scalars(stmt).all()
        return [_serialize_alert(alert) for alert in alerts]


def get_detection_incidents(
    *,
    limit: int = 100,
    offset: int = 0,
    include_synthetic: bool = False,
) -> list[dict]:
    stmt = select(DetectionIncident)
    if not include_synthetic:
        stmt = stmt.where(DetectionIncident.synthetic.is_(False))
    stmt = stmt.order_by(
        DetectionIncident.last_seen.desc(), DetectionIncident.id.desc()
    ).offset(max(0, offset)).limit(max(1, min(limit, 200)))
    with SessionLocal() as session:
        return [_serialize_incident(row) for row in session.scalars(stmt).all()]


def get_detection_incident(
    incident_id: int,
    *,
    include_synthetic: bool = False,
) -> dict | None:
    stmt = select(DetectionIncident).where(DetectionIncident.id == incident_id)
    if not include_synthetic:
        stmt = stmt.where(DetectionIncident.synthetic.is_(False))
    with SessionLocal() as session:
        incident = session.scalar(stmt)
        return _serialize_incident(incident) if incident is not None else None


def get_entity_risk_scores(
    *,
    limit: int = 100,
    include_synthetic: bool = False,
) -> list[dict]:
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        stmt = select(EntityRiskState)
        if not include_synthetic:
            stmt = stmt.where(EntityRiskState.synthetic.is_(False))
        rows = session.scalars(stmt).all()
    scored = []
    for row in rows:
        last_seen = _as_utc(row.last_seen)
        age_seconds = max(0.0, (now - last_seen).total_seconds())
        score = row.risk_score * (2 ** (-age_seconds / _ENTITY_RISK_HALF_LIFE_SECONDS))
        if score < 0.1:
            continue
        scored.append(
            {
                "entity_type": row.entity_type,
                "entity_value": row.entity_value,
                "risk_score": round(score, 2),
                "last_seen": last_seen.isoformat(),
                "synthetic": bool(row.synthetic),
            }
        )
    scored.sort(key=lambda item: (-item["risk_score"], item["entity_type"], item["entity_value"]))
    return scored[: max(1, min(limit, 500))]


def create_case_from_incident(
    incident_id: int,
    actor: dict[str, Any],
) -> dict | None:
    with SessionLocal() as session:
        incident = session.scalar(
            select(DetectionIncident)
            .where(
                DetectionIncident.id == incident_id,
                DetectionIncident.synthetic.is_(False),
            )
            .with_for_update()
        )
        if incident is None:
            return None
        if incident.case_id is not None:
            case = session.scalar(
                select(Case)
                .options(
                    selectinload(Case.notes),
                    selectinload(Case.alerts),
                    selectinload(Case.evidence),
                )
                .where(Case.id == incident.case_id)
            )
            return _serialize_case(case) if case is not None else None

        alerts = session.scalars(
            select(DetectionAlert)
            .where(
                DetectionAlert.incident_id == incident.id,
                DetectionAlert.id.in_(
                    [
                        entry["alert_id"]
                        for entry in incident.event_timeline or []
                        if isinstance(entry.get("alert_id"), int)
                    ]
                ),
            )
            .order_by(DetectionAlert.ts, DetectionAlert.id)
        ).all()
        if any(alert.case_id is not None for alert in alerts):
            raise IncidentCaseConflict(
                "one or more incident alerts are already linked to a case"
            )

        username = str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        )
        case = Case(
            title=incident.title[:128],
            status="open",
            level=incident.level,
            owner=username[:64],
            owner_sub=str(actor["sub"]),
        )
        session.add(case)
        session.flush()
        for alert in alerts:
            alert.case_id = case.id
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "case_linked",
                actor,
                {"fromCaseId": None, "toCaseId": f"C-{case.id:03d}"},
            )
        incident.case_id = case.id
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "case_created_from_incident",
            actor,
            {
                "incidentId": incident.id,
                "status": case.status,
                "severity": _severity(incident.level),
                "title": case.title,
                "alertCount": len(alerts),
            },
        )
        _record_audit(
            session,
            "incident",
            str(incident.id),
            "case_linked",
            actor,
            {"caseId": f"C-{case.id:03d}"},
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved) if saved is not None else None


def get_alert(alert_id: str) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None
    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        return _serialize_alert(alert) if alert is not None else None


def update_alert_status(
    alert_id: str,
    status: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None

    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        if alert is None:
            return None
        if status is not None and status != alert.status:
            previous_status = alert.status
            alert.status = status
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "status_changed",
                actor,
                {"from": previous_status, "to": status},
            )
            session.commit()
        session.refresh(alert)
        return _serialize_alert(alert)


def get_agents() -> list[dict]:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agents = session.scalars(select(Agent)).all()
        result = []

        for agent in agents:
            last_seen = agent.last_seen
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)

            result.append(
                {
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "last_seen": agent.last_seen,
                    "status": (
                        "active"
                        if (now - last_seen).total_seconds() < 60
                        else "disconnected"
                    ),
                }
            )

        return result


CASE_ASSIGNMENT_TEAMS = (
    "Tier 1 Analyst",
    "Tier 2 Analyst",
    "Threat Hunter",
    "Incident Responder",
)


def _case_assignee_directory(
    session,
    actor: dict[str, Any],
    identity_directory: dict[str, Any] | None = None,
) -> dict[str, list[dict]]:
    if identity_directory is not None:
        return {
            "users": identity_directory["users"],
            "teams": identity_directory["teams"],
        }

    users: dict[str, str] = {}
    audit_rows = session.scalars(
        select(AuditLog)
        .where(
            AuditLog.entity_type == "case",
            AuditLog.actor_sub.is_not(None),
            AuditLog.actor_username.is_not(None),
        )
        .order_by(AuditLog.id.desc())
        .limit(5000)
    ).all()
    for entry in audit_rows:
        sub = str(entry.actor_sub or "").strip()
        username = str(entry.actor_username or "").strip()
        if sub and username and not sub.startswith("system:"):
            users.setdefault(sub, username)

    teams = list(CASE_ASSIGNMENT_TEAMS)
    team_set = set(teams)
    for owner_sub, owner in session.execute(
        select(Case.owner_sub, Case.owner).where(Case.owner_sub.is_not(None))
    ):
        if owner_sub and owner:
            users.setdefault(str(owner_sub), str(owner))
    for owner in session.scalars(
        select(Case.owner).where(Case.owner_sub.is_(None), Case.owner.is_not(None))
    ):
        if owner and owner != "Unassigned" and owner not in team_set:
            teams.append(owner)
            team_set.add(owner)

    actor_sub = str(actor["sub"])
    actor_username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    users[actor_sub] = actor_username
    return {
        "users": [
            {"sub": sub, "username": username}
            for sub, username in sorted(users.items(), key=lambda item: item[1].casefold())
        ],
        "teams": teams,
    }


def get_case_assignees(actor: dict[str, Any]) -> dict[str, list[dict]]:
    identity_directory = get_keycloak_assignment_directory()
    with SessionLocal() as session:
        return _case_assignee_directory(session, actor, identity_directory)


def resolve_case_assignment(
    actor: dict[str, Any],
    *,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
    owner: Optional[str] = None,
) -> tuple[str, Optional[str]]:
    if assignment_type is None:
        legacy_owner = (owner or "Tier 1 Analyst").strip()
        if legacy_owner == "__me__":
            return (
                str(actor.get("preferred_username") or actor.get("name") or actor["sub"])[:64],
                str(actor["sub"]),
            )
        if legacy_owner == "Unassigned":
            return "Unassigned", None
        if legacy_owner in CASE_ASSIGNMENT_TEAMS:
            return legacy_owner, None
        return legacy_owner[:64], str(actor["sub"])

    if assignment_type == "unassigned":
        return "Unassigned", None
    if assignment_type == "team":
        selected_team = (team or "").strip()
        directory = get_case_assignees(actor)
        if selected_team not in directory["teams"]:
            raise ValueError("Selected team is not available for case assignment.")
        return selected_team, None
    if assignment_type == "user":
        selected_sub = (assignee_sub or "").strip()
        directory = get_case_assignees(actor)
        assignee = next(
            (item for item in directory["users"] if item["sub"] == selected_sub),
            None,
        )
        if assignee is None:
            raise ValueError("Selected analyst is not in the case assignment roster.")
        return assignee["username"][:64], assignee["sub"]
    raise ValueError("Unsupported case assignment type.")


def get_cases() -> list[dict]:
    stmt = select(Case).options(
        selectinload(Case.notes),
        selectinload(Case.alerts),
        selectinload(Case.evidence),
    ).order_by(Case.id.desc())
    with SessionLocal() as session:
        return [_serialize_case(case) for case in session.scalars(stmt).all()]


def case_exists(case_id: str) -> bool:
    number = _case_number(case_id)
    if number is None:
        return False
    with SessionLocal() as session:
        return session.get(Case, number) is not None


def create_case(
    title: str,
    severity: str,
    actor: dict[str, Any],
    *,
    summary: Optional[str] = None,
    owner: Optional[str] = None,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> dict:
    owner, owner_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
        owner=owner,
    )
    with SessionLocal() as session:
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner=owner,
            owner_sub=owner_sub,
            log=summary,
        )
        session.add(case)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "case_created",
            actor,
            {"status": case.status, "severity": severity, "title": title},
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def create_case_from_alerts(
    alert_ids: list[str],
    title: str,
    severity: str,
    actor: dict[str, Any],
    *,
    summary: Optional[str] = None,
    owner: Optional[str] = None,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> Optional[dict]:
    if (
        not alert_ids
        or len(alert_ids) > 50
        or len(set(alert_ids)) != len(alert_ids)
        or any(
            not alert_id.isascii()
            or not alert_id.isdecimal()
            or len(alert_id) > 19
            or alert_id.startswith("0")
            for alert_id in alert_ids
        )
    ):
        raise ValueError("alert_ids must contain 1 to 50 unique positive integer IDs")

    alert_numbers = [int(alert_id) for alert_id in alert_ids]
    with SessionLocal() as session:
        alerts = session.scalars(
            select(DetectionAlert)
            .where(DetectionAlert.id.in_(alert_numbers))
            .order_by(DetectionAlert.id)
            .with_for_update()
        ).all()
        if len(alerts) != len(alert_numbers):
            return None

        linked_alerts = [alert for alert in alerts if alert.case_id is not None]
        if linked_alerts:
            ids = ", ".join(str(alert.id) for alert in linked_alerts)
            raise CaseAlertConflict(f"alerts already linked to a case: {ids}")

        owner, owner_sub = resolve_case_assignment(
            actor,
            assignment_type=assignment_type,
            assignee_sub=assignee_sub,
            team=team,
            owner=owner,
        )
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner=owner,
            owner_sub=owner_sub,
            log=summary,
        )
        session.add(case)
        session.flush()

        case_id = f"C-{case.id:03d}"
        for alert in alerts:
            alert.case_id = case.id
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "case_linked",
                actor,
                {"fromCaseId": None, "toCaseId": case_id},
            )
        _record_audit(
            session,
            "case",
            case_id,
            "case_created_from_alerts",
            actor,
            {
                "status": case.status,
                "severity": severity,
                "title": title,
                "alertIds": [str(alert.id) for alert in alerts],
                "alertCount": len(alerts),
            },
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def _save_case_closure_review(
    session,
    case: Case,
    actor: dict[str, Any],
    values: dict[str, Any],
) -> Optional[CaseClosureReview]:
    fields = {
        "outcome": "outcome",
        "root_cause": "root_cause",
        "impact": "impact",
        "resolution": "resolution",
        "lessons_learned": "lessons_learned",
    }
    review = case.closure_review
    changes = {}
    for field in fields:
        if field not in values:
            continue
        value = values[field]
        if isinstance(value, str):
            value = value.strip() or None
        if review is None or getattr(review, field) != value:
            changes[field] = value
    if not changes:
        return review

    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    if review is None:
        review = CaseClosureReview(case_id=case.id)
        case.closure_review = review
        session.add(review)
    for field, value in changes.items():
        setattr(review, field, value)
    review.updated_at = datetime.now(timezone.utc)
    review.updated_by_sub = str(actor["sub"])
    review.updated_by_username = username
    _record_audit(
        session,
        "case",
        f"C-{case.id:03d}",
        "closure_review_updated",
        actor,
        {
            "fields_changed": sorted(changes),
            "outcome": review.outcome,
        },
    )
    return review


def _validate_case_closure_review(review: Optional[CaseClosureReview]) -> None:
    if review is None or not review.outcome or not (review.resolution or "").strip():
        raise ValueError(
            "Record a closure outcome and resolution before closing the case."
        )


def _record_case_closure(
    review: CaseClosureReview,
    actor: dict[str, Any],
) -> None:
    now = datetime.now(timezone.utc)
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    review.closed_at = now
    review.closed_by_sub = str(actor["sub"])
    review.closed_by_username = username
    review.updated_at = now
    review.updated_by_sub = str(actor["sub"])
    review.updated_by_username = username


def _record_case_detection_feedback(
    session,
    case: Case,
    review: CaseClosureReview,
    actor: dict[str, Any],
) -> None:
    alerts = session.scalars(
        select(DetectionAlert).where(
            DetectionAlert.case_id == case.id,
            DetectionAlert.synthetic.is_(False),
        )
    ).all()
    alert_ids = sorted(alert.id for alert in alerts)
    rule_ids = sorted({alert.rule_id for alert in alerts if alert.rule_id is not None})
    technique_ids = sorted({
        alert.mitre_technique.strip().upper()
        for alert in alerts
        if alert.mitre_technique
        and re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", alert.mitre_technique.strip().upper())
    })
    mapped_alerts = {
        alert.id
        for alert in alerts
        if alert.mitre_technique
        and re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", alert.mitre_technique.strip().upper())
    }
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    feedback = CaseDetectionFeedback(
        case_id=case.id,
        case_title=case.title,
        closed_at=review.closed_at,
        outcome=review.outcome,
        root_cause=review.root_cause,
        impact=review.impact,
        resolution=review.resolution or "",
        lessons_learned=review.lessons_learned,
        alert_ids=alert_ids,
        rule_ids=rule_ids,
        technique_ids=technique_ids,
        unmapped_alert_ids=sorted(set(alert_ids) - mapped_alerts),
        submitted_by_sub=str(actor["sub"]),
        submitted_by_username=username,
    )
    session.add(feedback)
    session.flush()
    _record_audit(
        session,
        "case_detection_feedback",
        str(feedback.id),
        "case_closure_queued_for_detection_review",
        actor,
        {
            "case_id": case.id,
            "closure_at": review.closed_at.isoformat(),
            "outcome": review.outcome,
            "alert_ids": alert_ids,
            "technique_ids": technique_ids,
        },
    )


def update_case(
    case_id: str,
    actor: dict[str, Any],
    status: Optional[str] = None,
    owner: Optional[str] = None,
    note: Optional[str] = None,
    title: Optional[str] = None,
    severity: Optional[str] = None,
    summary: Optional[str] = None,
    closure_review: Optional[dict[str, Any]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None

        if closure_review is not None:
            _save_case_closure_review(session, case, actor, closure_review)

        if title is not None and title.strip():
            next_title = title.strip()
            if next_title != case.title:
                previous_title = case.title
                case.title = next_title
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "title_changed",
                    actor,
                    {"from": previous_title, "to": next_title},
                )
        if severity is not None:
            next_level = SEVERITY_LEVELS[severity]
            if next_level != case.level:
                previous_severity = _severity(case.level)
                case.level = next_level
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "severity_changed",
                    actor,
                    {"from": previous_severity, "to": severity},
                )
        if summary is not None:
            next_summary = summary.strip() or None
            if next_summary != case.log:
                case.log = next_summary
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "summary_changed",
                    actor,
                    {},
                )
        if status is not None and status != case.status:
            closure = None
            if status == "closed":
                closure = case.closure_review
                _validate_case_closure_review(closure)
                _record_case_closure(closure, actor)
                _record_case_detection_feedback(session, case, closure, actor)
            previous_status = case.status
            case.status = status
            status_details = {"from": previous_status, "to": status}
            if closure is not None:
                status_details["closure_outcome"] = closure.outcome
                status_details["closed_at"] = closure.closed_at.isoformat()
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "status_changed",
                actor,
                status_details,
            )
        if owner is not None and owner.strip():
            next_owner = owner.strip()
            if next_owner != case.owner:
                previous_owner = case.owner
                case.owner = next_owner
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "owner_changed",
                    actor,
                    {"from": previous_owner, "to": next_owner},
                )
        if note is not None and note.strip():
            username = str(
                actor.get("preferred_username")
                or actor.get("name")
                or actor["sub"]
            )
            note_record = CaseNote(author=username, content=note.strip())
            case.notes.append(note_record)
            session.flush()
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "note_added",
                actor,
                {"note_id": note_record.id},
            )

        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == number)
        )
        return _serialize_case(saved)


def assign_case(
    case_id: str,
    actor: dict[str, Any],
    *,
    assignment_type: str,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None
    owner, owner_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
    )

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        previous_owner_sub = case.owner_sub
        if case.owner != owner or previous_owner_sub != owner_sub:
            previous_owner = case.owner
            case.owner = owner
            case.owner_sub = owner_sub
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "assignment_changed",
                actor,
                {
                    "from": previous_owner or "Unassigned",
                    "to": owner,
                    "from_sub": previous_owner_sub,
                    "to_sub": owner_sub,
                },
            )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == number)
        )
        return _serialize_case(saved)


def _serialize_case_task(task: CaseTask) -> dict:
    due_at = task.due_at
    if due_at is not None and due_at.tzinfo is None:
        due_at = due_at.replace(tzinfo=timezone.utc)
    created_at = task.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    updated_at = task.updated_at
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return {
        "id": task.id,
        "caseId": f"C-{task.case_id:03d}",
        "title": task.title,
        "description": task.description or "",
        "assignee": task.assignee,
        "assigneeSub": task.assignee_sub,
        "assigneeType": "user" if task.assignee_sub else (
            "unassigned" if task.assignee == "Unassigned" else "team"
        ),
        "status": task.status,
        "dueAt": due_at.isoformat() if due_at else None,
        "createdAt": created_at.isoformat(),
        "updatedAt": updated_at.isoformat(),
        "createdBy": task.created_by_username,
        "detectionFollowUp": _serialize_case_task_detection_follow_up(
            task.detection_follow_up
        ),
    }


def _serialize_case_task_detection_follow_up(
    follow_up: Optional[CaseTaskDetectionFollowUp],
) -> Optional[dict[str, Any]]:
    if follow_up is None:
        return None
    return {
        "techniqueIds": follow_up.technique_ids or [],
        "validationRunId": follow_up.validation_run_id,
        "reviewNote": follow_up.review_note,
        "reviewedBy": follow_up.reviewed_by_username,
        "reviewedAt": (
            _as_utc(follow_up.reviewed_at).isoformat()
            if follow_up.reviewed_at
            else None
        ),
    }


def get_case_tasks(case_id: str) -> Optional[list[dict]]:
    number = _case_number(case_id)
    if number is None:
        return None
    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        tasks = session.scalars(
            select(CaseTask)
            .options(selectinload(CaseTask.detection_follow_up))
            .where(CaseTask.case_id == number)
            .order_by(CaseTask.due_at.is_(None), CaseTask.due_at, CaseTask.id)
        ).all()
        return [_serialize_case_task(task) for task in tasks]


def get_case_sla_policy() -> dict[str, Any]:
    defaults = {
        "caseTargetHours": dict(CASE_SLA_TARGET_HOURS),
        "caseDueSoonHours": CASE_SLA_DUE_SOON_HOURS,
        "taskDueSoonHours": TASK_SLA_DUE_SOON_HOURS,
        "escalationTeam": None,
    }
    configured = get_application_state().get("case_sla_policy")
    if configured is None:
        return defaults
    if not isinstance(configured, dict):
        raise RuntimeError("Persisted case SLA policy is malformed.")
    return {**defaults, **configured}


def update_case_sla_policy(
    *,
    case_target_hours: dict[str, int],
    case_due_soon_hours: int,
    task_due_soon_hours: int,
    escalation_team: Optional[str],
    actor: dict[str, Any],
) -> dict[str, Any]:
    updated = {
        "caseTargetHours": dict(case_target_hours),
        "caseDueSoonHours": case_due_soon_hours,
        "taskDueSoonHours": task_due_soon_hours,
        "escalationTeam": escalation_team,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
        "updatedBy": str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        ),
    }
    audit = {
        "entity_type": "settings",
        "entity_id": "case-sla-policy",
        "action": "sla_policy_updated",
        "actor": actor,
        "details": {},
    }

    def update(state: dict[str, Any]) -> dict[str, Any]:
        previous = state.get("case_sla_policy") or {
            "caseTargetHours": dict(CASE_SLA_TARGET_HOURS),
            "caseDueSoonHours": CASE_SLA_DUE_SOON_HOURS,
            "taskDueSoonHours": TASK_SLA_DUE_SOON_HOURS,
            "escalationTeam": None,
        }
        audit["details"] = {"previous": previous, "updated": updated}
        state["case_sla_policy"] = updated
        return updated

    update_application_state(update, audit=audit)
    return updated


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _sla_recipient(
    *,
    assignee_sub: Optional[str],
    assignee: Optional[str],
    fallback_sub: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    if assignee_sub:
        return assignee_sub, None
    if assignee and assignee != "Unassigned":
        return None, assignee[:64]
    return fallback_sub, None


def _sla_notification_key(
    entity: str,
    entity_id: int,
    kind: str,
    due_at: datetime,
    recipient_sub: Optional[str],
    recipient_team: Optional[str],
) -> str:
    recipient = f"user:{recipient_sub}" if recipient_sub else f"team:{recipient_team or ''}"
    recipient_hash = hashlib.sha256(recipient.encode("utf-8")).hexdigest()[:16]
    return f"{entity}:{entity_id}:{kind}:{due_at.isoformat()}:{recipient_hash}"


def _append_sla_candidate(
    candidates: list[dict[str, Any]],
    notification: dict[str, Any],
    entity: str,
    entity_id: int,
    policy: dict[str, Any],
) -> None:
    candidates.append(notification)
    team = policy.get("escalationTeam")
    if (
        notification["kind"] != "overdue"
        or not team
        or notification["recipient_team"] == team
    ):
        return
    escalated = dict(notification)
    escalated["notification_key"] = _sla_notification_key(
        entity,
        entity_id,
        "overdue",
        notification["due_at"],
        None,
        team,
    )
    escalated["title"] = f"{notification['title']} escalation"
    escalated["message"] = f"Escalated to {team}: {notification['message']}"
    escalated["recipient_sub"] = None
    escalated["recipient_team"] = team
    candidates.append(escalated)


def run_case_sla_escalations(
    now: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Persist each case, task, and detection-action SLA transition once."""
    current_time = _as_utc(now or datetime.now(timezone.utc))
    policy = get_case_sla_policy()
    notifications: list[dict[str, Any]] = []
    with SessionLocal() as session:
        cases = session.scalars(
            select(Case).where(Case.status.notin_(("closed", "recovered", "investigating")))
        ).all()
        tasks = session.execute(
            select(CaseTask, Case)
            .join(Case, Case.id == CaseTask.case_id)
            .where(
                CaseTask.status != "done",
                Case.status.notin_(("closed", "recovered")),
                CaseTask.due_at.is_not(None),
            )
        ).all()
        actions = session.execute(
            select(CaseDetectionFeedbackAction, CaseDetectionFeedback, Case)
            .join(
                CaseDetectionFeedback,
                CaseDetectionFeedback.id == CaseDetectionFeedbackAction.feedback_id,
            )
            .join(Case, Case.id == CaseDetectionFeedback.case_id)
            .where(
                CaseDetectionFeedback.review_status == "reviewed",
                CaseDetectionFeedbackAction.action_status.in_(
                    ("open", "in_progress", "blocked")
                ),
                CaseDetectionFeedbackAction.action_due_at.is_not(None),
            )
        ).all()

        candidates: list[dict[str, Any]] = []
        for case in cases:
            if case.created_at is None:
                continue
            opened_at = _as_utc(case.created_at)
            target_hours = policy["caseTargetHours"][_severity(case.level)]
            due_at = opened_at + timedelta(hours=target_hours)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "response SLA is overdue"
            elif remaining <= timedelta(hours=policy["caseDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = f"response SLA is due within {policy['caseDueSoonHours']}h"
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=case.owner_sub,
                assignee=case.owner,
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "case", case.id, kind, due_at, recipient_sub, recipient_team
                ),
                "case_id": case.id,
                "task_id": None,
                "kind": kind,
                "severity": severity,
                "title": f"{case_id} {kind.replace('_', ' ')}",
                "message": f"{case_id} - {case.title}: {status_text} (assigned to {case.owner}).",
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "case", case.id, policy)

        for task, case in tasks:
            due_at = _as_utc(task.due_at)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "task is overdue"
            elif remaining <= timedelta(hours=policy["taskDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = f"task is due within {policy['taskDueSoonHours']}h"
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=task.assignee_sub,
                assignee=task.assignee,
                fallback_sub=task.created_by_sub,
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "task", task.id, kind, due_at, recipient_sub, recipient_team
                ),
                "case_id": case.id,
                "task_id": task.id,
                "kind": kind,
                "severity": severity,
                "title": f"{case_id} task {kind.replace('_', ' ')}",
                "message": (
                    f"{case_id} - {task.title}: {status_text} "
                    f"(assigned to {task.assignee})."
                ),
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "task", task.id, policy)

        for action, feedback, case in actions:
            if action.action_due_at is None:
                continue
            due_at = _as_utc(action.action_due_at)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "improvement action is overdue"
            elif remaining <= timedelta(hours=policy["taskDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = (
                    "improvement action is due within "
                    f"{policy['taskDueSoonHours']}h"
                )
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=action.action_owner_sub,
                assignee=action.action_owner_username,
            )
            if recipient_sub is None and recipient_team is None:
                continue
            assigned_to = (
                action.action_owner_username
                or action.action_owner_sub
                or recipient_team
            )
            action_label = action.disposition.replace("_", " ")
            action_description = (
                f"improvement action #{feedback.id} ({action_label})"
            )
            message = (
                f"{case_id} - {feedback.case_title}: {action_description} "
                f"{status_text} (assigned to {assigned_to})."
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "case_detection_action",
                    feedback.id,
                    kind,
                    due_at,
                    recipient_sub,
                    recipient_team,
                ),
                "case_id": case.id,
                "task_id": None,
                "kind": kind,
                "severity": severity,
                "title": (
                    f"{case_id} action #{feedback.id} "
                    f"{kind.replace('_', ' ')}"
                ),
                "message": message,
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "case_detection_action", feedback.id, policy)

        insert = (
            postgresql_insert
            if engine.dialect.name == "postgresql"
            else sqlite_insert
            if engine.dialect.name == "sqlite"
            else None
        )
        if insert is None:
            raise RuntimeError(
                f"SLA notification persistence does not support {engine.dialect.name}."
            )
        table = CaseSlaNotification.__table__
        for item in candidates:
            statement = (
                insert(table)
                .values(**item, created_at=current_time)
                .on_conflict_do_nothing(index_elements=[table.c.notification_key])
                .returning(table.c.notification_key)
            )
            inserted_key = session.execute(statement).scalar_one_or_none()
            if inserted_key is None:
                continue
            case_id = f"C-{item['case_id']:03d}"
            details = {
                "notification_key": inserted_key,
                "kind": item["kind"],
                "task_id": item["task_id"],
                "due_at": item["due_at"].isoformat(),
                "recipient_sub": item["recipient_sub"],
                "recipient_team": item["recipient_team"],
                "message": item["message"],
            }
            session.add(AuditLog(
                entity_type="case",
                entity_id=case_id,
                action=f"sla_{item['kind']}",
                actor_sub="system:sla-escalation",
                actor_username="SLA Escalation",
                user="SLA Escalation",
                details=json.dumps(details, ensure_ascii=True),
                payload=details,
                timestamp=current_time,
            ))
            notifications.append({
                "notificationKey": inserted_key,
                "caseId": case_id,
                "taskId": item["task_id"],
                "kind": item["kind"],
                "severity": item["severity"],
                "title": item["title"],
                "message": item["message"],
                "recipientSub": item["recipient_sub"],
                "recipientTeam": item["recipient_team"],
                "dueAt": item["due_at"].isoformat(),
                "createdAt": current_time.isoformat(),
            })
        if notifications:
            session.commit()
        return notifications


def get_case_sla_notifications(
    actor: dict[str, Any],
    limit: int = 50,
) -> list[dict[str, Any]]:
    statement = (
        select(CaseSlaNotification)
        .where(
            or_(
                CaseSlaNotification.recipient_sub == str(actor["sub"]),
                CaseSlaNotification.recipient_team.is_not(None),
            )
        )
        .order_by(CaseSlaNotification.created_at.desc())
        .limit(limit)
    )
    with SessionLocal() as session:
        records = session.scalars(statement).all()
        return [{
            "notificationKey": record.notification_key,
            "caseId": f"C-{record.case_id:03d}",
            "taskId": record.task_id,
            "kind": record.kind,
            "severity": record.severity,
            "title": record.title,
            "message": record.message,
            "recipientSub": record.recipient_sub,
            "recipientTeam": record.recipient_team,
            "dueAt": _as_utc(record.due_at).isoformat(),
            "createdAt": _as_utc(record.created_at).isoformat(),
        } for record in records]


def get_case_task_queue(
    actor: dict[str, Any],
    *,
    queue: str = "mine",
    team: Optional[str] = None,
    status: str = "open",
    query: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict:
    now = datetime.now(timezone.utc)
    due_soon_end = now + timedelta(hours=get_case_sla_policy()["taskDueSoonHours"])
    active = CaseTask.status != "done"
    conditions = []

    if queue == "mine":
        conditions.append(CaseTask.assignee_sub == str(actor["sub"]))
    elif queue == "team":
        conditions.extend((
            CaseTask.assignee_sub.is_(None),
            CaseTask.assignee != "Unassigned",
        ))
        if team:
            conditions.append(CaseTask.assignee == team)
    elif queue == "due_soon":
        conditions.extend((
            active,
            CaseTask.due_at >= now,
            CaseTask.due_at <= due_soon_end,
        ))
    elif queue == "overdue":
        conditions.extend((active, CaseTask.due_at < now))

    if status == "open":
        conditions.append(active)
    elif status != "all":
        conditions.append(CaseTask.status == status)

    normalized_query = query.strip()
    if normalized_query:
        pattern = f"%{normalized_query}%"
        conditions.append(or_(
            CaseTask.title.ilike(pattern),
            CaseTask.description.ilike(pattern),
            Case.title.ilike(pattern),
            cast(Case.id, String).ilike(pattern),
        ))

    def count_tasks(*filters) -> int:
        return session.scalar(
            select(func.count(CaseTask.id)).where(*filters)
        ) or 0

    mine_filter = CaseTask.assignee_sub == str(actor["sub"])
    team_filter = and_(
        CaseTask.assignee_sub.is_(None),
        CaseTask.assignee != "Unassigned",
    )
    due_soon_filter = and_(
        active,
        CaseTask.due_at >= now,
        CaseTask.due_at <= due_soon_end,
    )
    overdue_filter = and_(active, CaseTask.due_at < now)

    with SessionLocal() as session:
        total = session.scalar(
            select(func.count(CaseTask.id))
            .select_from(CaseTask)
            .join(Case, Case.id == CaseTask.case_id)
            .where(*conditions)
        ) or 0
        summary = {
            "total": count_tasks(),
            "open": count_tasks(active),
            "mine": count_tasks(active, mine_filter),
            "team": count_tasks(active, team_filter),
            "dueSoon": count_tasks(due_soon_filter),
            "overdue": count_tasks(overdue_filter),
        }
        rows = session.execute(
            select(CaseTask, Case)
            .options(selectinload(CaseTask.detection_follow_up))
            .join(Case, Case.id == CaseTask.case_id)
            .where(*conditions)
            .order_by(
                CaseTask.due_at.is_(None),
                CaseTask.due_at,
                CaseTask.created_at.desc(),
                CaseTask.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        items = []
        for task, case in rows:
            serialized = _serialize_case_task(task)
            serialized.update({
                "caseTitle": case.title,
                "caseSeverity": _severity(case.level),
                "caseStatus": case.status,
                "caseOwner": case.owner,
            })
            items.append(serialized)
        return {"items": items, "total": total, "summary": summary}


def create_case_task(
    case_id: str,
    *,
    title: str,
    description: Optional[str],
    due_at: Optional[datetime],
    status: str,
    assignment_type: str,
    assignee_sub: Optional[str],
    team: Optional[str],
    actor: dict[str, Any],
    detection_follow_up: bool = False,
    detection_technique_ids: Optional[list[str]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None
    if detection_follow_up and status == "done":
        raise ValueError("A detection follow-up task cannot be completed without validation evidence.")

    assignee, assignee_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
    )
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        task = CaseTask(
            case_id=number,
            title=title.strip(),
            description=description.strip() if description and description.strip() else None,
            assignee=assignee,
            assignee_sub=assignee_sub,
            status=status,
            due_at=due_at,
            created_by_sub=str(actor["sub"]),
            created_by_username=username,
        )
        if detection_follow_up:
            task.detection_follow_up = CaseTaskDetectionFollowUp(
                technique_ids=list(dict.fromkeys(detection_technique_ids or []))
            )
        session.add(task)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{number:03d}",
            "task_created",
            actor,
            {
                "task_id": task.id,
                "title": task.title,
                "assignee": task.assignee,
                "assignee_sub": task.assignee_sub,
                "status": task.status,
                "due_at": task.due_at.isoformat() if task.due_at else None,
                "detection_follow_up": detection_follow_up,
                "detection_technique_ids": detection_technique_ids or [],
            },
        )
        session.commit()
        return _serialize_case_task(task)


def _validate_case_task_detection_follow_up(
    session,
    follow_up: CaseTaskDetectionFollowUp,
) -> None:
    if follow_up.validation_run_id is None:
        raise ValueError("Link a verified detection evaluation run before completing this task.")
    if not (follow_up.review_note or "").strip() or len(follow_up.review_note.strip()) < 10:
        raise ValueError("Add an analyst review note of at least 10 characters before completing this task.")
    if not follow_up.reviewed_by_sub or follow_up.reviewed_at is None:
        raise ValueError("Save the analyst review note before completing this task.")

    run = session.get(DetectionEvaluationRun, follow_up.validation_run_id)
    if run is None:
        raise ValueError("The linked detection evaluation run no longer exists.")
    verified_techniques = set(run.verified_techniques or [])
    if run.verified_at is None or not run.verified_by_sub or not verified_techniques:
        raise ValueError("The linked detection evaluation run must be verified by an administrator.")

    required_techniques = set(follow_up.technique_ids or [])
    missing_techniques = sorted(required_techniques - verified_techniques)
    if missing_techniques:
        raise ValueError(
            "The linked validation run does not verify all task techniques: "
            + ", ".join(missing_techniques)
        )


def update_case_task(
    case_id: str,
    task_id: int,
    *,
    changes: dict[str, Any],
    actor: dict[str, Any],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    updates = dict(changes)
    assignment_type = updates.pop("assignment_type", None)
    assignee_sub = updates.pop("assignee_sub", None)
    team = updates.pop("team", None)
    has_validation_run_update = "validation_run_id" in updates
    validation_run_id = updates.pop("validation_run_id", None)
    has_review_note_update = "review_note" in updates
    review_note = updates.pop("review_note", None)
    if assignment_type is not None:
        assignee, assignee_sub = resolve_case_assignment(
            actor,
            assignment_type=assignment_type,
            assignee_sub=assignee_sub,
            team=team,
        )
        updates["assignee"] = assignee
        updates["assignee_sub"] = assignee_sub

    if "title" in updates:
        updates["title"] = (updates["title"] or "").strip()
        if not updates["title"]:
            raise ValueError("title cannot be blank")
    if "description" in updates:
        description = updates["description"]
        updates["description"] = description.strip() if description and description.strip() else None

    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        task = session.scalar(
            select(CaseTask).where(
                CaseTask.id == task_id,
                CaseTask.case_id == number,
            )
        )
        if task is None:
            return None

        changes_for_audit = {}
        follow_up = task.detection_follow_up
        if (has_validation_run_update or has_review_note_update) and follow_up is None:
            raise ValueError("Validation evidence can only be added to a detection follow-up task.")

        if has_validation_run_update and validation_run_id is not None:
            if session.get(DetectionEvaluationRun, validation_run_id) is None:
                raise ValueError("The selected detection evaluation run does not exist.")
        if has_validation_run_update and follow_up.validation_run_id != validation_run_id:
            previous_run_id = follow_up.validation_run_id
            follow_up.validation_run_id = validation_run_id
            changes_for_audit["validation_run_id"] = {
                "from": previous_run_id,
                "to": validation_run_id,
            }
            if follow_up.review_note is not None:
                changes_for_audit["review_note"] = {
                    "from": follow_up.review_note,
                    "to": None,
                }
            follow_up.review_note = None
            follow_up.reviewed_by_sub = None
            follow_up.reviewed_by_username = None
            follow_up.reviewed_at = None

        if has_review_note_update:
            normalized_review_note = review_note.strip() if review_note else None
            if normalized_review_note and len(normalized_review_note) < 10:
                raise ValueError("Review notes must be at least 10 characters.")
            if follow_up.review_note != normalized_review_note:
                changes_for_audit["review_note"] = {
                    "from": follow_up.review_note,
                    "to": normalized_review_note,
                }
                follow_up.review_note = normalized_review_note
                if normalized_review_note:
                    follow_up.reviewed_by_sub = str(actor["sub"])
                    follow_up.reviewed_by_username = str(
                        actor.get("preferred_username") or actor.get("name") or actor["sub"]
                    )
                    follow_up.reviewed_at = datetime.now(timezone.utc)
                else:
                    follow_up.reviewed_by_sub = None
                    follow_up.reviewed_by_username = None
                    follow_up.reviewed_at = None

        for field, value in updates.items():
            previous = getattr(task, field)
            comparable_previous = previous
            comparable_value = value
            if field == "due_at":
                if comparable_previous is not None and comparable_previous.tzinfo is None:
                    comparable_previous = comparable_previous.replace(tzinfo=timezone.utc)
                if comparable_value is not None and comparable_value.tzinfo is None:
                    comparable_value = comparable_value.replace(tzinfo=timezone.utc)
                value = comparable_value
            if comparable_previous != comparable_value:
                task_value = value.isoformat() if field == "due_at" and value else value
                previous_value = (
                    comparable_previous.isoformat()
                    if field == "due_at" and comparable_previous
                    else comparable_previous
                )
                changes_for_audit[field] = {
                    "from": previous_value,
                    "to": task_value,
                }
                setattr(task, field, value)

        if task.status == "done" and follow_up is not None:
            _validate_case_task_detection_follow_up(session, follow_up)

        if changes_for_audit:
            _record_audit(
                session,
                "case",
                f"C-{number:03d}",
                "task_updated",
                actor,
                {"task_id": task.id, "changes": changes_for_audit},
            )
        session.commit()
        return _serialize_case_task(task)


def update_case_mitigation_checklist(
    case_id: str,
    actor: dict[str, Any],
    steps: list[dict],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        if case.status == "recovered":
            raise ValueError("Reopen the case before changing its recovery checklist.")

        case.recovery_checklist = steps
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "mitigation_checklist_updated",
            actor,
            {
                "step_count": len(steps),
                "completed_count": sum(step["status"] == "done" for step in steps),
            },
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def mark_case_fully_recovered(
    case_id: str,
    actor: dict[str, Any],
    closure_review: Optional[dict[str, Any]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None

        steps = case.recovery_checklist or []
        if not steps or any(step.get("status") != "done" for step in steps):
            raise ValueError("Complete every mitigation checklist item before marking this case fully recovered.")

        if closure_review is not None:
            _save_case_closure_review(session, case, actor, closure_review)

        if case.status != "recovered":
            review = case.closure_review
            _validate_case_closure_review(review)
            _record_case_closure(review, actor)
            _record_case_detection_feedback(session, case, review, actor)
            previous_status = case.status
            case.status = "recovered"
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "status_changed",
                actor,
                {
                    "from": previous_status,
                    "to": "recovered",
                    "checklist_step_count": len(steps),
                    "closure_outcome": review.outcome,
                    "closed_at": review.closed_at.isoformat(),
                },
            )

        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def link_alert_to_case(
    alert_id: str,
    case_id: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None
    case_number = _case_number(case_id) if case_id is not None else None
    if case_id is not None and case_number is None:
        return None

    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        case = session.get(Case, case_number) if case_number is not None else None
        if alert is None or (case_number is not None and case is None):
            return None

        old_case_id = alert.case_id
        if old_case_id == case_number:
            return _serialize_alert(alert)

        old_case = session.get(Case, old_case_id) if old_case_id is not None else None
        alert.case_id = case_number
        alert_entity_id = str(alert.id)
        action = "case_linked" if case is not None else "case_unlinked"
        details = {
            "fromCaseId": f"C-{old_case_id:03d}" if old_case_id else None,
            "toCaseId": case_id,
        }
        _record_audit(session, "alert", alert_entity_id, action, actor, details)
        if old_case is not None:
            _record_audit(
                session,
                "case",
                f"C-{old_case.id:03d}",
                "alert_unlinked",
                actor,
                {"alertId": alert_entity_id},
            )
        if case is not None:
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "alert_linked",
                actor,
                {"alertId": alert_entity_id, "alertTitle": alert.description},
            )
        session.commit()
        session.refresh(alert)
        return _serialize_alert(alert)


def add_case_evidence(
    case_id: str,
    title: str,
    uri: str,
    description: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        username = str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        )
        evidence = CaseEvidence(
            case_id=case.id,
            title=title,
            uri=uri,
            description=description,
            created_by_sub=str(actor["sub"]),
            created_by_username=username,
        )
        session.add(evidence)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "evidence_added",
            actor,
            {"evidenceId": evidence.id, "title": title, "uri": uri},
        )
        session.commit()
        return {
            "id": evidence.id,
            "title": evidence.title,
            "uri": evidence.uri,
            "description": evidence.description,
            "createdBy": evidence.created_by_username,
            "createdAt": evidence.created_at.isoformat(),
        }


def get_audit_history(
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    limit: int = 200,
) -> list[dict]:
    stmt = select(AuditLog).where(AuditLog.entity_type.is_not(None))
    if entity_type is not None:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if entity_id is not None:
        stmt = stmt.where(AuditLog.entity_id == entity_id)
    stmt = stmt.order_by(AuditLog.id.desc()).limit(max(1, min(limit, 500)))
    with SessionLocal() as session:
        return [_serialize_audit_entry(entry) for entry in session.scalars(stmt).all()]


def get_threat_intel_lookup(
    indicator: str, source: str = "AbuseIPDB"
) -> Optional[dict]:
    stmt = (
        select(ThreatIntelLookup)
        .where(
            ThreatIntelLookup.indicator == indicator,
            ThreatIntelLookup.source == source,
        )
        .order_by(ThreatIntelLookup.id.desc())
        .limit(1)
    )
    with SessionLocal() as session:
        record = session.scalar(stmt)
        if record is None:
            return None
        return {
            "indicator": record.indicator,
            "source": record.source,
            "confidence": record.confidence,
            "lookedUpAt": record.looked_up_at.isoformat(),
            "expiresAt": record.expires_at.isoformat(),
            "evidence": record.evidence,
            "actorUsername": record.actor_username,
        }


def is_alert_indicator(indicator: str) -> bool:
    with SessionLocal() as session:
        return (
            session.scalar(
                select(DetectionAlert.id)
                .where(DetectionAlert.source_ip == indicator)
                .limit(1)
            )
            is not None
        )


def is_managed_agent_hostname(hostname: str) -> bool:
    with SessionLocal() as session:
        return (
            session.scalar(
                select(Agent.agent_id)
                .where(Agent.hostname == hostname)
                .limit(1)
            )
            is not None
        )


def save_threat_intel_lookup(
    indicator: str,
    confidence: Optional[int],
    looked_up_at: datetime,
    expires_at: datetime,
    evidence: dict,
    actor: dict[str, Any],
    source: str = "AbuseIPDB",
    persist_indicator: bool = True,
) -> dict:
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    with SessionLocal() as session:
        record = ThreatIntelLookup(
            indicator=indicator,
            source=source,
            confidence=confidence,
            looked_up_at=looked_up_at,
            expires_at=expires_at,
            evidence=evidence,
            actor_sub=str(actor["sub"]),
            actor_username=username,
        )
        session.add(record)
        if persist_indicator and confidence is not None and confidence > 0:
            _merge_threat_intel_indicator(
                session,
                {
                    "indicator_type": "ip",
                    "indicator_value": indicator,
                    "source": "AbuseIPDB",
                    "confidence": confidence,
                    "first_seen": looked_up_at,
                    "last_seen": looked_up_at,
                    "expires_at": expires_at,
                    "tags": ["abuseipdb"],
                    "context": evidence,
                },
            )
        elif persist_indicator:
            session.execute(
                delete(ThreatIntelIndicator).where(
                    ThreatIntelIndicator.indicator_type == "ip",
                    ThreatIntelIndicator.indicator_value == indicator,
                    ThreatIntelIndicator.source == "AbuseIPDB",
                )
            )
        _record_audit(
            session,
            "indicator",
            indicator,
            "threat_intel_lookup",
            actor,
            {
                "source": source,
                **({"confidence": confidence} if confidence is not None else {}),
                "lookedUpAt": looked_up_at.isoformat(),
                "expiresAt": expires_at.isoformat(),
            },
        )
        session.commit()
        return {
            "indicator": record.indicator,
            "source": record.source,
            "confidence": record.confidence,
            "lookedUpAt": record.looked_up_at.isoformat(),
            "expiresAt": record.expires_at.isoformat(),
            "evidence": record.evidence,
            "actorUsername": record.actor_username,
        }


def record_threat_intel_external_request(
    indicator: str, actor: dict[str, Any], source: str = "AbuseIPDB"
) -> None:
    with SessionLocal() as session:
        _record_audit(
            session,
            "indicator",
            indicator,
            "threat_intel_lookup.requested",
            actor,
            {"source": source, "indicator": indicator},
        )
        session.commit()


def _merge_threat_intel_indicator(session, item: dict[str, Any]) -> None:
    record = session.scalar(
        select(ThreatIntelIndicator).where(
            ThreatIntelIndicator.indicator_type == item["indicator_type"],
            ThreatIntelIndicator.indicator_value == item["indicator_value"],
            ThreatIntelIndicator.source == item["source"],
        )
    )
    if record is None:
        session.add(ThreatIntelIndicator(**item))
        return
    record.confidence = int(item["confidence"])
    existing_first = record.first_seen
    existing_last = record.last_seen
    if existing_first.tzinfo is None:
        existing_first = existing_first.replace(tzinfo=timezone.utc)
    if existing_last.tzinfo is None:
        existing_last = existing_last.replace(tzinfo=timezone.utc)
    record.first_seen = min(existing_first, item["first_seen"])
    record.last_seen = max(existing_last, item["last_seen"])
    record.expires_at = item["expires_at"]
    record.tags = item.get("tags", [])
    record.context = item.get("context")


def upsert_threat_intel_indicators(
    indicators: list[dict[str, Any]],
    actor: Optional[dict[str, Any]] = None,
) -> int:
    if not indicators:
        return 0
    with SessionLocal() as session:
        for item in indicators:
            _merge_threat_intel_indicator(session, item)
        if actor is not None:
            _record_audit(
                session,
                "threat_intel",
                "indicators",
                "threat_intel.indicators.upserted",
                actor,
                {
                    "count": len(indicators),
                    "sources": sorted({str(item["source"]) for item in indicators}),
                },
            )
        session.commit()
    return len(indicators)


def lookup_threat_intel_indicators(
    indicators: list[tuple[str, str]],
    now: datetime,
) -> list[dict[str, Any]]:
    if not indicators:
        return []
    predicates = [
        (
            ThreatIntelIndicator.indicator_type == indicator_type,
            ThreatIntelIndicator.indicator_value == indicator_value,
        )
        for indicator_type, indicator_value in indicators
    ]
    with SessionLocal() as session:
        rows = session.scalars(
            select(ThreatIntelIndicator).where(
                ThreatIntelIndicator.expires_at > now,
                or_(
                    *[
                        (indicator_type_predicate & value_predicate)
                        for indicator_type_predicate, value_predicate in predicates
                    ]
                ),
            )
        ).all()
        return [
            {
                "type": row.indicator_type,
                "value": row.indicator_value,
                "source": row.source,
                "confidence": row.confidence,
                "firstSeen": row.first_seen.isoformat(),
                "lastSeen": row.last_seen.isoformat(),
                "expiresAt": row.expires_at.isoformat(),
                "tags": row.tags or [],
                "context": row.context or {},
            }
            for row in rows
        ]


def list_threat_intel_indicators(
    indicator_type: Optional[str] = None, limit: int = 100
) -> list[dict[str, Any]]:
    stmt = select(ThreatIntelIndicator)
    if indicator_type:
        stmt = stmt.where(ThreatIntelIndicator.indicator_type == indicator_type)
    stmt = stmt.where(ThreatIntelIndicator.expires_at > datetime.now(timezone.utc))
    stmt = stmt.order_by(ThreatIntelIndicator.updated_at.desc()).limit(
        max(1, min(limit, 500))
    )
    with SessionLocal() as session:
        return [
            {
                "id": row.id,
                "type": row.indicator_type,
                "value": row.indicator_value,
                "source": row.source,
                "confidence": row.confidence,
                "firstSeen": row.first_seen.isoformat(),
                "lastSeen": row.last_seen.isoformat(),
                "expiresAt": row.expires_at.isoformat(),
                "tags": row.tags or [],
                "context": row.context or {},
            }
            for row in session.scalars(stmt).all()
        ]


def get_threat_intel_feed_state(feed_id: str) -> Optional[dict[str, Any]]:
    with SessionLocal() as session:
        row = session.get(ThreatIntelFeedState, feed_id)
        if row is None:
            return None
        return {
            "feedId": row.feed_id,
            "lastAttemptAt": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
            "lastSuccessAt": row.last_success_at.isoformat() if row.last_success_at else None,
            "indicatorCount": row.indicator_count,
            "lastError": row.last_error,
        }


def list_threat_intel_feed_states() -> list[dict[str, Any]]:
    with SessionLocal() as session:
        rows = session.scalars(
            select(ThreatIntelFeedState).order_by(ThreatIntelFeedState.feed_id)
        ).all()
        return [
            {
                "feedId": row.feed_id,
                "lastAttemptAt": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
                "lastSuccessAt": row.last_success_at.isoformat() if row.last_success_at else None,
                "indicatorCount": row.indicator_count,
                "lastError": row.last_error,
            }
            for row in rows
        ]


def record_threat_intel_feed_sync(
    feed_id: str,
    actor: dict[str, Any],
    attempted_at: datetime,
    *,
    indicator_count: int = 0,
    error: Optional[str] = None,
) -> None:
    with SessionLocal() as session:
        row = session.get(ThreatIntelFeedState, feed_id)
        if row is None:
            row = ThreatIntelFeedState(feed_id=feed_id)
            session.add(row)
        row.last_attempt_at = attempted_at
        row.last_error = error[:512] if error else None
        if error is None:
            row.last_success_at = attempted_at
            row.indicator_count = indicator_count
        _record_audit(
            session,
            "threat_intel_feed",
            feed_id,
            "threat_intel.feed.sync",
            actor,
            {
                "status": "failed" if error else "success",
                "indicatorCount": indicator_count,
                "error": error[:256] if error else None,
            },
        )
        session.commit()


def cleanup_expired_threat_intel_indicators(
    now: Optional[datetime] = None,
) -> int:
    current_time = now or datetime.now(timezone.utc)
    with SessionLocal() as session:
        result = session.execute(
            delete(ThreatIntelIndicator).where(
                ThreatIntelIndicator.expires_at <= current_time
            )
        )
        session.commit()
        return int(result.rowcount or 0)


def record_response_action(
    actor: dict[str, Any],
    action: str,
    target: str,
    reason: str,
    outcome: str,
    request_id: str,
    provider_status: Optional[int] = None,
) -> None:
    with SessionLocal() as session:
        _record_audit(
            session,
            "response_action",
            request_id,
            action,
            actor,
            {
                "target": target,
                "reason": reason,
                "outcome": outcome,
                "provider": "Shuffle",
                "providerStatus": provider_status,
            },
        )
        session.commit()



def create_soar_workflow(name: str, description: str | None, definition: dict, enabled: bool = True,
                         mode: str = "native", dry_run_default: bool = True,
                         shuffle_workflow_id: str | None = None) -> dict:
    with SessionLocal() as session:
        workflow = SoarWorkflow(name=name, description=description, definition=definition, enabled=enabled,
                                mode=mode, dry_run_default=dry_run_default,
                                shuffle_workflow_id=shuffle_workflow_id)
        session.add(workflow)
        session.flush()
        canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        workflow.definition_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        session.add(SoarWorkflowVersion(workflow_id=workflow.id, definition_version=workflow.definition_version,
            mode=workflow.mode, schema_version=workflow.schema_version, definition=definition,
            definition_hash=workflow.definition_hash, dry_run_default=workflow.dry_run_default))
        session.commit()
        session.refresh(workflow)
        return {
            "id": workflow.id,
            "name": workflow.name,
            "description": workflow.description,
            "definition": workflow.definition,
            "enabled": workflow.enabled,
            "mode": workflow.mode,
            "dry_run_default": workflow.dry_run_default,
            "definition_version": workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id,
        }


def list_soar_workflows() -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarWorkflow).order_by(SoarWorkflow.id)).all()
        return [
            {
                "id": row.id,
                "name": row.name,
                "description": row.description,
                "definition": row.definition,
                "enabled": row.enabled,
                "mode": row.mode,
                "dry_run_default": row.dry_run_default,
                "definition_version": row.definition_version,
                "shuffle_workflow_id": row.shuffle_workflow_id,
            }
            for row in rows
        ]


def get_soar_workflow(workflow_id: int) -> dict | None:
    with SessionLocal() as session:
        row = session.get(SoarWorkflow, workflow_id)
        if row is None:
            return None
        return {
            "id": row.id,
            "name": row.name,
            "description": row.description,
            "definition": row.definition,
            "enabled": row.enabled,
            "mode": row.mode,
            "dry_run_default": row.dry_run_default,
            "definition_version": row.definition_version,
            "shuffle_workflow_id": row.shuffle_workflow_id,
        }


def get_soar_workflow_for_execution(workflow_id: int, execution_id: int) -> dict | None:
    """Read the immutable workflow snapshot captured when an execution was queued."""
    with SessionLocal() as session:
        workflow = session.get(SoarWorkflow, workflow_id)
        execution = session.get(SoarExecution, execution_id)
        if workflow is None or execution is None or execution.workflow_id != workflow_id:
            return None
        version = session.get(SoarWorkflowVersion, execution.workflow_version_id) if execution.workflow_version_id else None
        return {
            "id": workflow.id, "name": workflow.name, "description": workflow.description,
            "definition": version.definition if version else workflow.definition,
            "enabled": workflow.enabled,
            "mode": version.mode if version else workflow.mode,
            "dry_run_default": version.dry_run_default if version else workflow.dry_run_default,
            "definition_version": version.definition_version if version else workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id,
        }


def update_soar_workflow(workflow_id: int, name: str, description: str | None,
                         definition: dict, enabled: bool = True,
                         mode: str = "native", dry_run_default: bool = True,
                         shuffle_workflow_id: str | None = None) -> dict | None:
    """Update a workflow and append a version snapshot without rewriting history."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    definition_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        workflow = session.get(SoarWorkflow, workflow_id)
        if workflow is None:
            return None
        workflow.name = name
        workflow.description = description
        workflow.definition = definition
        workflow.enabled = enabled
        workflow.mode = mode
        workflow.dry_run_default = dry_run_default
        workflow.shuffle_workflow_id = shuffle_workflow_id
        workflow.definition_version += 1
        workflow.definition_hash = definition_hash
        session.add(SoarWorkflowVersion(workflow_id=workflow.id,
            definition_version=workflow.definition_version, mode=workflow.mode,
            schema_version=workflow.schema_version, definition=definition,
            definition_hash=definition_hash, dry_run_default=workflow.dry_run_default,
            created_by_sub=workflow.created_by_sub, created_by_username=workflow.created_by_username))
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise ValueError("A workflow with this name already exists") from exc
        session.refresh(workflow)
        return {"id": workflow.id, "name": workflow.name, "description": workflow.description,
            "definition": workflow.definition, "enabled": workflow.enabled, "mode": workflow.mode,
            "dry_run_default": workflow.dry_run_default,
            "definition_version": workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id}


def delete_soar_workflow(workflow_id: int) -> bool:
    with SessionLocal() as session:
        row = session.get(SoarWorkflow, workflow_id)
        if row is None:
            return False
        session.delete(row)
        session.commit()
        return True


def create_soar_execution(workflow_id: int | None, status: str = "pending", result: dict | None = None) -> dict:
    with SessionLocal() as session:
        execution = SoarExecution(workflow_id=workflow_id, status=status, result=result)
        session.add(execution)
        session.commit()
        session.refresh(execution)
        return {
            "id": execution.id,
            "workflow_id": execution.workflow_id,
            "status": execution.status,
            "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
        }


def update_soar_execution(execution_id: int, status: str, result: dict | None = None) -> dict | None:
    with SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        if execution is None:
            return None
        execution.status = status
        execution.result = result
        if status in {"completed", "failed", "denied", "rejected", "dry_run", "expired", "cancelled"}:
            execution.finished_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(execution)
        return {
            "id": execution.id,
            "workflow_id": execution.workflow_id,
            "status": execution.status,
            "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
        }


def list_soar_executions(limit: int = 50) -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarExecution).order_by(SoarExecution.id.desc()).limit(limit)).all()
        return [
            {
                "id": row.id,
                "workflow_id": row.workflow_id,
                "status": row.status,
                "started_at": row.started_at.isoformat() if row.started_at else None,
                "finished_at": row.finished_at.isoformat() if row.finished_at else None,
                "result": row.result,
            }
            for row in rows
        ]


def get_soar_execution(execution_id: int) -> dict | None:
    with SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        if execution is None:
            return None
        steps = session.scalars(select(SoarStepRun).where(
            SoarStepRun.execution_id == execution_id).order_by(SoarStepRun.created_at, SoarStepRun.id)).all()
        return {
            "id": execution.id, "workflow_id": execution.workflow_id,
            "workflow_version_id": execution.workflow_version_id,
            "request_id": execution.request_id, "status": execution.status,
            "synthetic": execution.synthetic, "dry_run": execution.dry_run,
            "mode": execution.mode, "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
            "steps": [{"id": row.step_id, "type": row.step_type, "attempt": row.attempt,
                       "status": row.status, "input": row.input, "output": row.output,
                       "error": row.error, "dry_run": row.dry_run,
                       "started_at": row.started_at.isoformat() if row.started_at else None,
                       "finished_at": row.finished_at.isoformat() if row.finished_at else None}
                      for row in steps],
        }


def enqueue_soar_execution(workflow_id: int, context: dict, request_id: str,
                           trigger_type: str = "manual") -> dict:
    """Atomically persist an execution and its durable worker message."""
    with SessionLocal() as session:
        existing = session.scalar(select(SoarExecution).where(SoarExecution.request_id == request_id))
        if existing:
            return {"id": existing.id, "workflow_id": existing.workflow_id, "status": existing.status,
                    "request_id": request_id, "duplicate": True}
        workflow = session.get(SoarWorkflow, workflow_id)
        if workflow is None:
            return None
        context = dict(context or {})
        context["_request_id"] = request_id
        alert_input = context.get("alert") if isinstance(context.get("alert"), dict) else {}
        alert_id = context.get("alert_id") or alert_input.get("id")
        if alert_id is not None:
            try:
                alert = session.get(DetectionAlert, int(alert_id))
            except (TypeError, ValueError):
                alert = None
            if alert is None:
                raise ValueError("alert_id must reference an existing detection alert")
            context["alert"] = {"id": alert.id, "source_ip": alert.source_ip,
                "hostname": alert.hostname, "agent_id": alert.agent_id, "level": alert.level,
                "description": alert.description, "synthetic": bool(alert.synthetic)}
            context["synthetic"] = bool(alert.synthetic)
            context["ip"] = alert.source_ip or context.get("ip")
            context["hostname"] = alert.hostname or context.get("hostname")
        else:
            # Client-supplied alert fields cannot change the authoritative
            # synthetic flag or impersonate a persisted detection record.
            context.pop("alert", None)
            context.pop("alert_id", None)
            context["synthetic"] = bool(context.get("synthetic", False))
        version = session.scalar(select(SoarWorkflowVersion).where(
            SoarWorkflowVersion.workflow_id == workflow_id,
            SoarWorkflowVersion.definition_version == workflow.definition_version))
        execution = SoarExecution(workflow_id=workflow_id, status="queued", request_id=request_id,
                                  workflow_version_id=version.id if version else None,
                                  correlation_id=request_id, trigger_type=trigger_type, trigger_payload=context,
                                  actor_sub=(context.get("_actor") or {}).get("sub"),
                                  actor_username=(context.get("_actor") or {}).get("username"),
                                  input=context, synthetic=bool(context.get("synthetic") or
                                      (context.get("alert") or {}).get("synthetic")),
                                  dry_run=bool(context.get("synthetic") or
                                      (context.get("alert") or {}).get("synthetic") or workflow.dry_run_default),
                                  mode=workflow.mode)
        session.add(execution)
        session.flush()
        session.add(SoarOutbox(topic="workflow.execute", idempotency_key=f"workflow.execute:{request_id}",
                               aggregate_type="execution", aggregate_id=str(execution.id),
                               payload={"execution_id": execution.id, "workflow_id": workflow_id,
                                        "context": context}, status="pending"))
        session.add(SoarExecutionEvent(execution_id=execution.id, event_type="execution_queued",
                                       data={"request_id": request_id}))
        session.commit()
        return {"id": execution.id, "workflow_id": workflow_id, "status": "queued",
                "request_id": request_id, "duplicate": False}


def claim_soar_outbox(worker_id: str = "api-worker") -> dict | None:
    """Claim the oldest available SOAR message, recovering stale worker locks."""
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        row = session.scalar(select(SoarOutbox).where(
            ((SoarOutbox.status == "pending") & (SoarOutbox.available_at <= now)) |
            ((SoarOutbox.status == "processing") & (SoarOutbox.locked_at < now - timedelta(minutes=5)))
        ).order_by(SoarOutbox.id).with_for_update(skip_locked=True).limit(1))
        if row is None:
            return None
        row.status, row.locked_at, row.locked_by = "processing", now, worker_id
        row.attempts += 1
        session.commit()
        return {"id": row.id, "topic": row.topic, "payload": row.payload,
                "attempts": row.attempts, "max_attempts": row.max_attempts}


def soar_outbox_schema_available() -> bool:
    """Return whether the SOAR queue migration is present in the active database."""
    try:
        return inspect(engine).has_table("soar_outbox")
    except Exception:
        return False


def finish_soar_outbox(message_id: int, error: str | None = None) -> None:
    from datetime import timedelta
    with SessionLocal() as session:
        row = session.get(SoarOutbox, message_id)
        if row is None:
            return
        if error is None:
            row.status, row.completed_at = "completed", datetime.now(timezone.utc)
        elif row.attempts >= row.max_attempts:
            row.status, row.last_error = "dead", error[:500]
            if row.aggregate_type == "execution" and row.aggregate_id:
                execution = session.get(SoarExecution, int(row.aggregate_id))
                if execution is not None and execution.status in {"queued", "running"}:
                    execution.status = "failed"
                    execution.error = "queue_delivery_failed"
                    execution.finished_at = datetime.now(timezone.utc)
        else:
            row.status, row.last_error = "pending", error[:500]
            row.available_at = datetime.now(timezone.utc) + timedelta(seconds=min(2 ** row.attempts, 300))
        row.locked_at, row.locked_by = None, None
        session.commit()


def list_soar_connectors() -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarConnector).order_by(SoarConnector.name)).all()
        return [{"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                 "config": row.config, "credentials_configured": bool(row.secret_ciphertext),
                 "last_test_at": row.last_test_at.isoformat() if row.last_test_at else None,
                 "last_test_status": row.last_test_status, "last_test_error": row.last_test_error}
                for row in rows]


def get_soar_connector(name: str) -> dict | None:
    """Internal-only read including ciphertext; callers must never serialize it."""
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            return None
        return {"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                "config": row.config, "secret_ciphertext": row.secret_ciphertext,
                "secret_key_version": row.secret_key_version}


def upsert_soar_connector(name: str, connector_type: str, config: dict, enabled: bool,
                          secret_ciphertext: str | None, secret_key_version: str | None,
                          actor: dict) -> dict:
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            row = SoarConnector(name=name, connector_type=connector_type, config=config,
                                enabled=enabled, created_by_sub=actor.get("sub"),
                                created_by_username=actor.get("preferred_username"))
            session.add(row)
        row.connector_type = connector_type
        row.config = config
        row.enabled = enabled
        if secret_ciphertext is not None:
            row.secret_ciphertext = secret_ciphertext
            row.secret_key_version = secret_key_version
        row.updated_by_sub = actor.get("sub")
        row.updated_by_username = actor.get("preferred_username")
        row.last_test_at = None
        row.last_test_status = None
        row.last_test_error = None
        session.commit()
        session.refresh(row)
        return {"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                "config": row.config, "credentials_configured": bool(row.secret_ciphertext),
                "last_test_status": row.last_test_status}


def update_soar_connector_test(name: str, status: str, error: str | None = None) -> None:
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            return
        row.last_test_at = datetime.now(timezone.utc)
        row.last_test_status = status
        row.last_test_error = error[:500] if error else None
        session.commit()
def _normalize_suppression_value(value):
    if value is None:
        return None
    return str(value).strip().casefold()


def create_suppression(rule_id, hostname, user_name, reason, expires_at):
    def update(state):
        records = state.setdefault("detection_suppressions", [])
        next_id = int(state.get("detection_suppression_next_id", 1))
        record = {
            "id": next_id, "rule_id": int(rule_id), "hostname": hostname,
            "user_name": user_name, "reason": reason,
            "expires_at": expires_at, "active": True, "revoked_at": None,
        }
        records.append(record)
        state["detection_suppression_next_id"] = next_id + 1
        return dict(record)
    record = update_application_state(update)
    with SessionLocal() as session:
        _record_audit(session, "detection_suppression", str(record["id"]),
                      "suppression.created", {"sub": "api-key", "preferred_username": "API key"}, record)
        session.commit()
    return record


def list_suppressions():
    now = datetime.now(timezone.utc)
    records = [dict(record) for record in get_application_state().get("detection_suppressions", [])]
    for record in records:
        expires_at = record.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except ValueError:
                expires_at = None
        if expires_at is not None and expires_at <= now:
            record["active"] = False
            record["expired"] = True
    return records


def revoke_suppression(suppression_id):
    def update(state):
        for record in state.get("detection_suppressions", []):
            if int(record["id"]) == int(suppression_id):
                record["active"] = False
                record["revoked_at"] = datetime.now(timezone.utc).isoformat()
                return dict(record)
        return None
    record = update_application_state(update)
    if record:
        with SessionLocal() as session:
            _record_audit(session, "detection_suppression", str(record["id"]),
                          "suppression.revoked", {"sub": "api-key", "preferred_username": "API key"}, record)
            session.commit()
    return record


def is_alert_suppressed(rule_id, hostname, user_name):
    now = datetime.now(timezone.utc)
    for record in list_suppressions():
        if not record.get("active"):
            continue
        expires_at = record.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except ValueError:
                expires_at = None
        if expires_at is not None and expires_at <= now:
            record["active"] = False
            continue
        if int(record["rule_id"]) != int(rule_id):
            continue
        if _normalize_suppression_value(record.get("hostname")) != _normalize_suppression_value(hostname):
            continue
        if _normalize_suppression_value(record.get("user_name")) != _normalize_suppression_value(user_name):
            continue
        return True
    return False


def get_detection_rule_states(environment: str) -> dict[str, dict[str, Any]]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    with SessionLocal() as session:
        rows = session.scalars(
            select(DetectionRuleState).where(
                DetectionRuleState.environment == environment
            )
        ).all()
    return {
        str(row.rule_id): {
            "rule_id": row.rule_id,
            "environment": row.environment,
            "enabled": row.enabled,
            "tuning": row.tuning or {},
            "reason": row.reason,
            "updated_by_sub": row.updated_by_sub,
            "updated_by_username": row.updated_by_username,
            "updated_at": row.updated_at.isoformat(),
        }
        for row in rows
    }


def get_detection_rule_state_history(
    rule_id: int,
    environment: str,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    if not 1 <= limit <= 500 or not 0 <= offset <= 10_000:
        raise ValueError("history pagination is outside the supported bounds")
    with SessionLocal() as session:
        rows = session.scalars(
            select(DetectionRuleStateHistory)
            .where(
                DetectionRuleStateHistory.rule_id == int(rule_id),
                DetectionRuleStateHistory.environment == environment,
            )
            .order_by(
                DetectionRuleStateHistory.changed_at.desc(),
                DetectionRuleStateHistory.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
    return [
        {
            "id": row.id,
            "rule_id": row.rule_id,
            "environment": row.environment,
            "enabled": row.enabled,
            "tuning": row.tuning or {},
            "reason": row.reason,
            "changed_by_sub": row.changed_by_sub,
            "changed_by_username": row.changed_by_username,
            "changed_at": row.changed_at.isoformat(),
        }
        for row in rows
    ]


def set_detection_rule_state(
    rule_id: int,
    environment: str,
    enabled: bool,
    tuning: dict[str, Any],
    reason: str,
    actor: dict[str, Any],
) -> dict[str, Any]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    rule_id = int(rule_id)
    if rule_id < 1:
        raise ValueError("rule_id must be positive")
    changed_at = datetime.now(timezone.utc)
    actor_sub = str(actor["sub"])
    actor_username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    saved = {
        "rule_id": rule_id,
        "environment": environment,
        "enabled": bool(enabled),
        "tuning": dict(tuning),
        "reason": reason,
        "updated_by_sub": actor_sub,
        "updated_by_username": actor_username,
        "updated_at": changed_at.isoformat(),
    }
    row_values = {
        **saved,
        "updated_at": changed_at,
    }

    with SessionLocal() as session:
        dialect = session.get_bind().dialect.name
        if dialect == "postgresql":
            statement = postgresql_insert(DetectionRuleState).values(**row_values)
            statement = statement.on_conflict_do_update(
                index_elements=["rule_id", "environment"],
                set_={
                    "enabled": statement.excluded.enabled,
                    "tuning": statement.excluded.tuning,
                    "reason": statement.excluded.reason,
                    "updated_by_sub": statement.excluded.updated_by_sub,
                    "updated_by_username": statement.excluded.updated_by_username,
                    "updated_at": statement.excluded.updated_at,
                },
            )
            session.execute(statement)
        elif dialect == "sqlite":
            statement = sqlite_insert(DetectionRuleState).values(**row_values)
            statement = statement.on_conflict_do_update(
                index_elements=["rule_id", "environment"],
                set_={
                    "enabled": statement.excluded.enabled,
                    "tuning": statement.excluded.tuning,
                    "reason": statement.excluded.reason,
                    "updated_by_sub": statement.excluded.updated_by_sub,
                    "updated_by_username": statement.excluded.updated_by_username,
                    "updated_at": statement.excluded.updated_at,
                },
            )
            session.execute(statement)
        else:
            row = session.get(
                DetectionRuleState,
                {"rule_id": rule_id, "environment": environment},
            )
            if row is None:
                session.add(DetectionRuleState(**row_values))
            else:
                for key in (
                    "enabled",
                    "tuning",
                    "reason",
                    "updated_by_sub",
                    "updated_by_username",
                    "updated_at",
                ):
                    setattr(row, key, row_values[key])

        session.add(
            DetectionRuleStateHistory(
                rule_id=rule_id,
                environment=environment,
                enabled=bool(enabled),
                tuning=dict(tuning),
                reason=reason,
                changed_by_sub=actor_sub,
                changed_by_username=actor_username,
                changed_at=changed_at,
            )
        )
        _record_audit(
            session,
            "detection_rule",
            f"{environment}:{rule_id}",
            "rule.state.updated",
            actor,
            saved,
        )
        session.commit()
    return saved
