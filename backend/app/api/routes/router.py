"""HTTP API endpoints."""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import json
import logging
import math
import threading
import unicodedata
from typing import Any, Literal, Optional

import time

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator
from sqlalchemy.exc import DBAPIError

from ...repositories import database, operations_repository, rule_repository
from ...services.detection_engine import THREAT_INTEL_RULE, analyze, Batch
from ...core.security import require_event_read_key, require_key, require_agent_key
from ...core.oidc import require_admin, require_scoped_analyst, require_viewer, require_scoped_viewer
from ...ingestion.detection_pass import collect_batch_alerts
from ...ingestion.event_identity import repeated_indexes, stable_event_key
from ...ingestion.normalization import normalize_event
from ...ingestion.records import event_records as _event_records
from ...ingestion.required_fields import flag_incomplete_events
from ...services.mitre_coverage import get_mitre_coverage
from ...services import mitre_heatmap
from ...services.detectability_test import run_synthetic_rule_check
from ...services.pipeline_validation import run_pipeline_validation
from ...services.correlation_engine import correlation_engine
from ...services.telemetry_correlation import (
    CORRELATION_COVERAGE_ALERT_LIMIT,
    CORRELATION_COVERAGE_EVENT_LIMIT,
    build_correlation_coverage,
    correlate_web_alert,
    correlation_query,
    matching_process_guids,
)
from ...services.metrics import record_ingest, record_rejected_fluent_bit_events
from ...rules.sigma_loader import normalized_field_name
from .dashboard import query_paginated_alerts, router as dashboard_router
from .attacker_detection import router as attacker_detection_router
from .soar import router as soar_router
from .integrations import router as integrations_router
from .operations import router as operations_router
from .evidence import router as evidence_router
from .reports import router as reports_router

from ...queue.redis_stream import (
    EventQueue,
    REDIS_EVENT_QUEUE_ENABLED,
    get_event_queue_for_host,
    is_outage_error,
)

router = APIRouter()
router.include_router(dashboard_router)
router.include_router(attacker_detection_router)
router.include_router(soar_router)
router.include_router(integrations_router)
router.include_router(operations_router)
router.include_router(evidence_router)
router.include_router(reports_router)

FLUENT_BIT_MAX_RECORDS = 20000
INGESTION_BATCH_SIZE = 500
QUEUE_FULL_THRESHOLD_MULTIPLIER = 4
FLUENT_BIT_REJECTION_LOG_INTERVAL_SECONDS = 60
_fluent_bit_rejection_log_lock = threading.Lock()
# None until the first warning. time.monotonic() counts from boot, so a 0.0
# start would hide every rejection in the first minute after a host boots.
_last_fluent_bit_rejection_log_at: float | None = None
logger = logging.getLogger(__name__)


def _database_safe_json_value(value: Any) -> bool:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return False
        return all(
            unicodedata.category(character) not in {"Cc", "Cs"}
            or character in "\t\n\r"
            for character in value
        )
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and _database_safe_json_value(key)
            and _database_safe_json_value(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return all(_database_safe_json_value(item) for item in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, (bool, int))


def _record_fluent_bit_rejections(count: int) -> None:
    global _last_fluent_bit_rejection_log_at
    if count <= 0:
        return
    record_rejected_fluent_bit_events(count)
    now = time.monotonic()
    with _fluent_bit_rejection_log_lock:
        if (
            _last_fluent_bit_rejection_log_at is not None
            and now - _last_fluent_bit_rejection_log_at
            < FLUENT_BIT_REJECTION_LOG_INTERVAL_SECONDS
        ):
            return
        _last_fluent_bit_rejection_log_at = now
    logger.warning(
        "Rejected %s Fluent Bit event record(s); raw record content omitted",
        count,
    )


def _require_suppression_reader(
    authorization: str = Header(default=""),
):
    scheme, separator, token = authorization.partition(" ")
    credentials = (
        HTTPAuthorizationCredentials(scheme=scheme, credentials=token)
        if separator and token
        else None
    )
    return require_viewer(credentials)


def _require_suppression_admin(
    actor: dict = Depends(_require_suppression_reader),
):
    return require_admin(actor)


def _event_queue_is_full(queue: EventQueue) -> bool:
    memory = queue.client.info("memory")
    used_memory = int(memory.get("used_memory", 0) or 0)
    max_memory = int(memory.get("maxmemory", 0) or 0)
    if max_memory and used_memory >= max_memory * 0.8:
        return True
    return queue.length() >= queue.maxlen * QUEUE_FULL_THRESHOLD_MULTIPLIER


def _ensure_event_queue_capacity(queue: EventQueue) -> None:
    try:
        is_full = _event_queue_is_full(queue)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Redis event-queue capacity check failed")
        raise HTTPException(
            status_code=503, detail="Redis queue is unavailable"
        ) from exc
    if is_full:
        raise HTTPException(status_code=503, detail="Redis queue is full")


def _process_directly(
    agent_id: str, hostname: str, batches: list[Batch], keep_valid: bool
) -> tuple[int, list[int]]:
    """Detect and save events without the queue: either all of it happens or none.

    Detections run first because they need Redis. Events, alerts and event keys
    are then saved in one transaction, so a sender can retry a failed request.
    Returns the alert count and the positions of records the database rejected,
    which fail the whole request unless ``keep_valid`` is set.
    """
    events = [event for batch in batches for event in batch.events]
    try:
        database.touch_agent(agent_id, hostname)
        event_keys = [stable_event_key(agent_id, event) for event in events]
        repeated = repeated_indexes(
            event_keys, database.find_processed_event_keys(event_keys)
        )
        # Tokens stay the same when this request is retried, so correlation state
        # written before a failure is not counted again.
        fingerprint = hashlib.sha256(
            json.dumps(
                [agent_id, [event.raw_event or event.model_dump(mode="json") for event in events]],
                default=str,
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        tokens = [
            key.hex() if key else f"{fingerprint}:{index}"
            for index, key in enumerate(event_keys)
        ]
        alerts, alert_records = collect_batch_alerts(batches, analyze, tokens, repeated)
        rejected = database.persist_direct_events(
            agent_id,
            hostname,
            [record for batch in batches for record in _event_records(batch)],
            alert_records,
            event_keys,
            keep_valid,
        )
    except Exception as exc:
        if not is_outage_error(exc):
            raise
        logger.warning("Direct event processing unavailable (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=503,
            detail="Event processing is unavailable; nothing was saved, retry the request",
        ) from exc
    return alerts, rejected


@router.post("/events")
def ingest(batch: Batch, agent_identity: dict[str, Any] = Depends(require_agent_key)):
    if agent_identity.get("per_agent"):
        batch.agent_id = agent_identity["agent_id"]
        batch.hostname = agent_identity["hostname"]
    if agent_identity.get("hostname") and batch.hostname != agent_identity["hostname"]:
        raise HTTPException(status_code=403, detail="batch hostname does not match authenticated agent")
    if agent_identity.get("per_agent") and agent_identity.get("agent_id") and batch.agent_id != agent_identity["agent_id"]:
        raise HTTPException(status_code=403, detail="batch agent_id does not match authenticated agent")
    # Bind event-level attribution too. The batch is the authenticated
    # identity boundary; event payloads may contain stale or forged hosts.
    for event in batch.events:
        event.hostname = batch.hostname
    incomplete = flag_incomplete_events(batch.events)
    if not REDIS_EVENT_QUEUE_ENABLED:
        alerts, _ = _process_directly(batch.agent_id, batch.hostname, [batch], False)
        record_ingest(len(batch.events))
        return {"received": len(batch.events), "alerts": alerts, **incomplete}

    queue = get_event_queue_for_host(batch.hostname)
    _ensure_event_queue_capacity(queue)
    try:
        message_id = queue.publish(
            batch.model_dump(mode="json"),
            agent_id=batch.agent_id,
            hostname=batch.hostname,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="Redis queue write failed") from exc

    record_ingest(len(batch.events))
    return {
        "received": len(batch.events),
        "queued": True,
        "message_id": message_id,
        **incomplete,
    }

@router.post("/events/fluent-bit")
def ingest_fluent_bit(
    records: list[Any] = Body(max_length=FLUENT_BIT_MAX_RECORDS),
    agent_id: str = Header(default=""),
    hostname: str = Header(default=""),
    agent_identity: dict[str, Any] = Depends(require_agent_key),
):
    """Ingest events from Fluent Bit."""
    if agent_identity.get("per_agent"):
        agent_id = agent_identity["agent_id"]
        hostname = agent_identity["hostname"]
    if not agent_id or not hostname:
        raise HTTPException(status_code=422, detail="agent identity headers are required for legacy SIEM key ingestion")
    if agent_identity.get("hostname") and hostname != agent_identity["hostname"]:
        raise HTTPException(status_code=403, detail="hostname header does not match authenticated agent")
    if agent_identity.get("per_agent") and agent_identity.get("agent_id") and agent_id != agent_identity["agent_id"]:
        raise HTTPException(status_code=403, detail="agent_id header does not match authenticated agent")
    if (
        len(agent_id) > 64
        or len(hostname) > 128
        or not _database_safe_json_value(agent_id)
        or not _database_safe_json_value(hostname)
    ):
        raise HTTPException(status_code=422, detail="Invalid agent identity headers")

    events: list[dict[str, Any]] = []
    rejected = 0
    for record in records:
        if not isinstance(record, dict) or not _database_safe_json_value(record):
            rejected += 1
            continue
        fields = record.get("event", record)
        if not isinstance(fields, dict):
            rejected += 1
            continue
        try:
            normalized = normalize_event(fields, hostname=hostname, raw_event=record)
            # The authenticated agent registry is authoritative for host
            # attribution. Do not let an event payload split a batch across
            # arbitrary hostnames.
            event_hostname = hostname
            normalized["hostname"] = hostname
            Batch(agent_id=agent_id, hostname=event_hostname, events=[normalized])
        except (OverflowError, TypeError, ValueError, ValidationError):
            rejected += 1
            continue
        events.append(normalized)

    _record_fluent_bit_rejections(rejected)
    if rejected and not events:
        record_ingest(0)
        return {"received": 0, "accepted": 0, "rejected": rejected, "alerts": 0}
    if not events:
        return {"received": 0, "accepted": 0, "rejected": 0, "alerts": 0}

    batches_by_host: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        event_hostname = str(event.get("hostname") or hostname)
        batches_by_host.setdefault(event_hostname, []).append(event)

    batches = [
        Batch(agent_id=agent_id, hostname=event_hostname, events=chunk)
        for event_hostname, host_events in batches_by_host.items()
        for chunk in [
            host_events[index:index + INGESTION_BATCH_SIZE]
            for index in range(0, len(host_events), INGESTION_BATCH_SIZE)
        ]
    ]
    incomplete = flag_incomplete_events(
        event for batch in batches for event in batch.events
    )

    if not REDIS_EVENT_QUEUE_ENABLED:
        alerts, rejected_indices = _process_directly(agent_id, hostname, batches, True)
        rejected += len(rejected_indices)
        accepted = len(events) - len(rejected_indices)
        _record_fluent_bit_rejections(len(rejected_indices))
        record_ingest(accepted)
        return {
            "received": accepted,
            "accepted": accepted,
            "rejected": rejected,
            "alerts": alerts,
            **incomplete,
        }

    # Publish in bounded chunks instead of one giant stream entry. A single
    # 5,000-event message produced multi-megabyte entries that made health
    # checks and Redis memory usage balloon. The chunks are queued together, so
    # a failed request leaves nothing behind for its retry to duplicate.
    queue = get_event_queue_for_host(hostname)
    _ensure_event_queue_capacity(queue)
    payloads = [
        {
            "agent_id": agent_id,
            "hostname": hostname,
            "events": [event.model_dump(mode="json") for event in batch.events],
        }
        for batch in batches
    ]
    try:
        if len(payloads) == 1:
            message_ids = [queue.publish(payloads[0], agent_id=agent_id, hostname=hostname)]
        else:
            message_ids = queue.publish_all(payloads, agent_id=agent_id, hostname=hostname)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="Redis queue write failed") from exc

    accepted = len(events)
    record_ingest(accepted)
    return {
        "received": accepted,
        "accepted": accepted,
        "rejected": rejected,
        "queued": True,
        "message_id": message_ids[0],
        "message_ids": message_ids,
        **incomplete,
    }


class DetectionSuppressionRequest(BaseModel):
    rule_id: int
    hostname: str = Field(min_length=1)
    user_name: str = Field(min_length=1)
    reason: str
    expires_at: datetime

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 characters")
        return normalized

    @model_validator(mode="after")
    def validate_expiry(self):
        if self.expires_at.tzinfo is None:
            self.expires_at = self.expires_at.replace(tzinfo=timezone.utc)
        if self.expires_at <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return self


class DetectionRuleStateRequest(BaseModel):
    environment: str | None = None
    enabled: bool
    tuning: dict = Field(default_factory=dict)
    reason: str = Field(min_length=10, max_length=1000)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str | None):
        if value is None:
            return value
        return rule_repository.normalize_environment(value)

    @field_validator("tuning")
    @classmethod
    def validate_tuning(cls, value: dict):
        unknown = set(value) - {
            "allowlist",
            "threshold",
            "window_seconds",
            "min_confidence",
        }
        if unknown:
            raise ValueError(f"unsupported tuning key(s): {', '.join(sorted(unknown))}")
        allowlist = value.get("allowlist", {})
        normalized_allowlist = []
        if "allowlist" not in value:
            entries = []
        elif isinstance(allowlist, list):
            entries = allowlist
        elif isinstance(allowlist, dict):
            entries = [] if not allowlist else [allowlist]
        else:
            raise ValueError("allowlist must be a mapping or list of mappings")
        for entry in entries:
            if not isinstance(entry, dict) or not entry:
                raise ValueError("each allowlist entry must be a non-empty mapping")
            reason = entry.get("reason")
            expires_at = entry.get("expires_at")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError("allowlist entries require a non-empty reason")
            if not isinstance(expires_at, str) or not expires_at.strip():
                raise ValueError("allowlist entries require a non-empty expires_at")
            try:
                parsed_expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("allowlist expires_at must be ISO-8601") from exc
            if parsed_expiry.tzinfo is None:
                parsed_expiry = parsed_expiry.replace(tzinfo=timezone.utc)
            if parsed_expiry <= datetime.now(timezone.utc):
                raise ValueError("allowlist expires_at must be in the future")
            normalized_entry = {"reason": reason.strip(), "expires_at": parsed_expiry.isoformat()}
            for field, values in entry.items():
                if field in {"reason", "expires_at"}:
                    continue
                normalized_field = normalized_field_name(field)
                if normalized_field is None:
                    raise ValueError(f"allowlist field {field!r} has no normalized mapping")
                if not isinstance(values, list) or not values or not all(
                    isinstance(item, str) and item.strip() for item in values
                ):
                    raise ValueError("allowlist values must be non-empty lists of non-empty strings")
                normalized_entry[normalized_field] = [item.strip() for item in values]
            normalized_allowlist.append(normalized_entry)
        if "allowlist" in value:
            value = {**value, "allowlist": normalized_allowlist}
        for key, minimum in (("threshold", 2), ("window_seconds", 1)):
            number = value.get(key)
            if number is not None and (
                not isinstance(number, int)
                or isinstance(number, bool)
                or number < minimum
            ):
                raise ValueError(f"{key} must be an integer >= {minimum}")
            if key == "window_seconds" and number is not None and number > 86_400:
                raise ValueError("window_seconds cannot exceed 86400")
        min_confidence = value.get("min_confidence")
        if min_confidence is not None and (
            not isinstance(min_confidence, int)
            or isinstance(min_confidence, bool)
            or min_confidence < 0
            or min_confidence > 100
        ):
            raise ValueError("min_confidence must be an integer from 0 to 100")
        return value

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str):
        value = value.strip()
        if len(value) < 10:
            raise ValueError("reason must be at least 10 characters")
        return value


def _rule_severity(rule: dict[str, Any]) -> str:
    level = rule.get("level")
    # The threat-intelligence rule sets its level from each indicator's confidence.
    return "varies" if level is None else database._severity(level)


@router.get("/detection/rules/state", dependencies=[Depends(_require_suppression_reader)])
def list_detection_rule_state(environment: str | None = None):
    try:
        selected = rule_repository.normalize_environment(environment)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    states = rule_repository.get_states(selected)
    rules = mitre_heatmap._all_rules()
    response = []
    for rule in rules:
        rule_id = int(rule["id"])
        custom_rule = next(
            (item for item in correlation_engine.rules if int(item["id"]) == rule_id),
            None,
        )
        if custom_rule is not None:
            tuning_fields = {"allowlist"}
            if custom_rule["type"] == "sequence":
                tuning_fields.add("window_seconds")
        elif rule_id == THREAT_INTEL_RULE["id"]:
            tuning_fields = {"allowlist", "min_confidence"}
        else:
            tuning_fields = {"allowlist"}
            if rule.get("aggregation") or rule.get("count") is not None:
                tuning_fields.update({"threshold", "window_seconds"})
        lifecycle = rule_repository.lifecycle_state(rule["id"], selected)
        response.append({
            "rule_id": rule_id,
            "title": rule.get("desc") or rule.get("title"),
            "source": rule.get("source"),
            "platform": rule.get("platform"),
            "severity": _rule_severity(rule),
            **lifecycle,
            "tuning": states.get(str(rule["id"]), {}).get("tuning", {}),
            "tuning_fields": sorted(tuning_fields),
            "environment": selected,
            "metadata": rule.get("metadata", {}),
        })
    return response


@router.put("/detection/rules/{rule_id}/state")
def update_detection_rule_state(
    rule_id: int,
    body: DetectionRuleStateRequest,
    actor: dict = Depends(require_admin),
):
    rules = {
        int(rule["id"]): rule
        for rule in mitre_heatmap._all_rules()
    }
    if rule_id not in rules:
        raise HTTPException(status_code=404, detail="rule not found")
    rule = rules[rule_id]
    custom_rule = next(
        (rule for rule in correlation_engine.rules if rule["id"] == rule_id),
        None,
    )
    if custom_rule is not None:
        unsupported_tuning = set(body.tuning) - {
            "allowlist",
            *(
                {"window_seconds"}
                if custom_rule["type"] == "sequence"
                else set()
            ),
        }
        if unsupported_tuning:
            raise HTTPException(
                status_code=422,
                detail=(
                    "unsupported tuning key(s) for custom correlation rule: "
                    + ", ".join(sorted(unsupported_tuning))
                ),
            )
    elif rule_id == THREAT_INTEL_RULE["id"]:
        unsupported_tuning = set(body.tuning) - {"allowlist", "min_confidence"}
        if unsupported_tuning:
            raise HTTPException(
                status_code=422,
                detail=(
                    "unsupported tuning key(s) for threat-intelligence rule: "
                    + ", ".join(sorted(unsupported_tuning))
                ),
            )
    else:
        supported_tuning = {"allowlist"}
        if rule.get("aggregation") or rule.get("count") is not None:
            supported_tuning.update({"threshold", "window_seconds"})
        unsupported_tuning = set(body.tuning) - supported_tuning
        if unsupported_tuning:
            raise HTTPException(
                status_code=422,
                detail=(
                    "unsupported tuning key(s) for this rule: "
                    + ", ".join(sorted(unsupported_tuning))
                ),
            )
    environment = rule_repository.normalize_environment(body.environment)
    saved = rule_repository.set_state(
        rule_id, environment, body.enabled, body.tuning, body.reason, actor
    )
    mitre_heatmap.clear_matrix_cache()
    if any(
        rule["id"] == rule_id and rule["type"] == "sequence"
        for rule in correlation_engine.rules
    ):
        correlation_engine.reset_sequences()
    return saved


@router.get("/detection/rules/{rule_id}/history")
def list_detection_rule_state_history(
    rule_id: int,
    environment: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=10_000),
    _actor: dict = Depends(require_admin),
):
    known_rule_ids = {
        int(rule["id"])
        for rule in mitre_heatmap._all_rules()
    }
    if rule_id not in known_rule_ids:
        raise HTTPException(status_code=404, detail="rule not found")
    try:
        selected = rule_repository.normalize_environment(environment)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return database.get_detection_rule_state_history(
        rule_id, selected, limit=limit, offset=offset
    )


@router.get("/detection/suppressions")
def list_detection_suppressions(_actor: dict = Depends(_require_suppression_reader)):
    return database.list_suppressions()


@router.post("/detection/suppressions", status_code=201)
def create_detection_suppression(
    body: DetectionSuppressionRequest,
    actor: dict = Depends(_require_suppression_admin),
):
    record = database.create_suppression(
        body.rule_id,
        body.hostname,
        body.user_name,
        body.reason,
        body.expires_at.isoformat(),
        actor=actor,
    )
    mitre_heatmap.clear_matrix_cache()
    record["active"] = True
    record["revoked_at"] = None
    return record


@router.delete("/detection/suppressions/{suppression_id}")
def revoke_detection_suppression(
    suppression_id: int,
    actor: dict = Depends(_require_suppression_admin),
):
    record = database.revoke_suppression(suppression_id, actor=actor)
    if record is None:
        raise HTTPException(status_code=404, detail="suppression not found")
    mitre_heatmap.clear_matrix_cache()
    return record


@router.get("/events/normalized", dependencies=[Depends(require_event_read_key), Depends(require_scoped_viewer)])
def list_ingested_events(
    agent_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    """Read retained normalized and OCSF events for investigation."""
    return database.get_ingested_events(limit=limit, agent_id=agent_id)


@router.get("/network-inventory", dependencies=[Depends(require_scoped_viewer)])
def get_network_inventory():
    """Return the latest passive Windows neighbor-table snapshot, if available."""
    records = database.get_ingested_events(
        limit=1,
        source_type="network_inventory",
    )
    if not records:
        return {
            "available": False,
            "snapshot_at": None,
            "collector_hostname": None,
            "devices": [],
        }

    record = records[0]
    event = record.get("normalized_event") or {}
    fields = event.get("fields") or {}
    devices = fields.get("neighbors") or []
    if not isinstance(devices, list):
        devices = []
    devices = [
        {**device, "vendor": _lookup_mac_vendor(str(device.get("mac") or ""))}
        for device in devices
        if isinstance(device, dict)
    ]
    snapshot_at = record.get("event_time")
    return {
        "available": True,
        "snapshot_at": snapshot_at.isoformat() if snapshot_at else None,
        "collector_hostname": record.get("hostname"),
        "devices": devices,
    }


@lru_cache(maxsize=1)
def _mac_vendor_parser():
    from manuf import manuf

    return manuf.MacParser()


def _lookup_mac_vendor(mac_address: str) -> str | None:
    if not mac_address:
        return None
    try:
        return _mac_vendor_parser().get_manuf(mac_address)
    except (TypeError, ValueError):
        return None


@router.get("/recon/telemetry", dependencies=[Depends(require_scoped_viewer)])
def list_recon_telemetry(
    after_id: Optional[int] = Query(default=None, ge=0),
    limit: int = Query(default=500, ge=1, le=500),
):
    """Read network and application telemetry fields for the reconnaissance dashboard."""
    records = database.get_ingested_events(
        limit=limit,
        source_types=(
            "firewall",
            "web_server",
            "dns",
            "email",
            "suricata",
            "suricata_alert",
            "suricata_flow",
            "zeek",
        ),
        after_id=after_id,
    )
    telemetry = []
    for record in records:
        event = record.get("normalized_event") or {}
        fields = event.get("fields") or {}
        value = lambda *keys: next(
            (
                source[key]
                for source in (event, fields)
                for key in keys
                if source.get(key) is not None and source.get(key) != ""
            ),
            None,
        )
        telemetry.append(
            {
                "id": record["id"],
                "timestamp": record.get("event_time"),
                "source_type": record.get("source_type"),
                "source_ip": value("src_ip", "ip_address", "source_ip"),
                "dest_ip": value("dst_ip", "destination_ip", "dest_ip"),
                "dest_port": value("dst_port", "dest_port", "destination_port"),
                "action": value("action", "AlertAction"),
                "direction": value("direction"),
                "severity": value("level", "alert_severity", "AlertSeverity"),
                "protocol": value("protocol", "Protocol", "proto"),
                "url": value("url", "URL", "url_path", "email_url", "EmailURL", "link"),
                "query": value("DNSQuery", "dns_query", "query"),
                "status_code": value("http_status", "HTTPStatus", "status_code"),
                "user_agent": value("user_agent", "UserAgent"),
                "alert_signature": value("alert_signature", "AlertSignature"),
                "technique_id": value("technique_id"),
            }
        )
    return telemetry


@router.get("/detection/alerts", dependencies=[Depends(require_scoped_viewer)])
def list_alerts(
    min_level: int = Query(default=0, ge=0, le=15),
    max_level: Optional[int] = Query(default=None, ge=0, le=15),
    agent_id: Optional[str] = None,
    exclude_agent_id: Optional[str] = None,
    hostname: Optional[str] = Query(default=None, max_length=128),
    source_ip: Optional[str] = Query(default=None, max_length=45),
    rule_id: Optional[int] = Query(default=None, ge=1),
    status: Optional[Literal["new", "acknowledged", "investigating", "closed"]] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    synthetic: bool = False,
    include_synthetic: bool = False,
    before_id: Optional[int] = Query(default=None, ge=1),
    before_ts: Optional[datetime] = None,
):
    if since is not None and until is not None and since > until:
        raise HTTPException(
            status_code=422,
            detail="since must be earlier than or equal to until",
        )
    alerts = query_paginated_alerts(
        min_level=min_level,
        max_level=max_level,
        agent_id=agent_id,
        exclude_agent_id=exclude_agent_id,
        hostname=hostname,
        source_ip=source_ip,
        rule_id=rule_id,
        status=status,
        since=since,
        until=until,
        limit=limit,
        synthetic=synthetic,
        include_synthetic=include_synthetic,
        before_id=before_id,
        before_ts=before_ts,
        frontend_shape=False,
        include_event_details=False,
    )
    reports = operations_repository.get_reported_tool_attributions(
        [alert["id"] for alert in alerts]
    )
    return [
        (
            {**alert, "reportedToolAttribution": reports[str(alert["id"])]}
            if str(alert["id"]) in reports
            else alert
        )
        for alert in alerts
    ]


@router.get("/detection/agents", dependencies=[Depends(require_scoped_viewer)])
def list_agents():
    return database.get_agents()


@router.get("/detection/alerts/{alert_id}", dependencies=[Depends(require_scoped_viewer)])
def get_detection_alert(alert_id: str):
    """Return one alert with its stored event fields and original log evidence."""
    alert = database.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Detection alert not found")
    report = operations_repository.get_reported_tool_attributions([alert_id]).get(
        str(alert_id)
    )
    if report is None:
        return alert
    return {**alert, "reportedToolAttribution": report}


@router.get(
    "/detection/alerts/{alert_id}/process-correlation",
    dependencies=[Depends(require_scoped_viewer)],
)
def get_alert_process_correlation(alert_id: str):
    """Correlate a web alert with same-endpoint Sysmon network/process telemetry."""
    alert = database.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Detection alert not found")

    query = correlation_query(alert)
    if query is None:
        return correlate_web_alert(alert, [])

    network_records = database.get_ingested_events_in_window(
        agent_id=query["agent_id"],
        hostname=query["hostname"],
        start_time=query["start_time"],
        end_time=query["end_time"],
    )
    process_guids = matching_process_guids(alert, network_records)
    process_records = database.get_process_creation_events_by_guid(
        agent_id=query["agent_id"],
        hostname=query["hostname"],
        process_guids=process_guids,
        start_time=query["process_start_time"],
        end_time=query["end_time"],
    )
    return correlate_web_alert(alert, network_records, process_records)


@router.get(
    "/detection/correlation-coverage",
    dependencies=[Depends(require_scoped_viewer)],
)
def detection_correlation_coverage():
    """Summarize recent per-endpoint Sysmon availability and web-alert matches."""
    generated_at = datetime.now(timezone.utc)
    start_time = generated_at - timedelta(hours=24)
    events = database.get_recent_correlation_coverage_events(
        start_time=start_time,
        limit=CORRELATION_COVERAGE_EVENT_LIMIT,
    )
    alerts = database.get_alerts(
        limit=CORRELATION_COVERAGE_ALERT_LIMIT,
        since=start_time,
    )
    return build_correlation_coverage(
        database.get_agents(),
        events,
        alerts,
        generated_at=generated_at.isoformat(),
        event_limit=CORRELATION_COVERAGE_EVENT_LIMIT,
        alert_limit=CORRELATION_COVERAGE_ALERT_LIMIT,
    )


@router.get("/detection/coverage", dependencies=[Depends(require_scoped_viewer)])
def detection_coverage():
    """Report rule-, test-, and collector-backed ATT&CK coverage."""
    return get_mitre_coverage(operations_repository.get_verified_techniques())


def _mitre_actor_id(actor: dict) -> str:
    return str(actor.get("sub") or actor.get("preferred_username") or "analyst")


def _check_mitre_rate_limit(request: Request, actor: dict) -> None:
    client_ip = request.client.host if request.client else "unknown"
    retry_after = mitre_heatmap.mitre_rate_limiter.consume(
        f"{_mitre_actor_id(actor)}:{client_ip}"
    )
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail={
                "code": "mitre_rate_limited",
                "detail": "MITRE coverage request limit exceeded; retry shortly.",
            },
            headers={"Retry-After": str(retry_after)},
        )


def _mitre_matrix_or_504(
    actor_id: str,
    environment: str,
    sources: tuple[str, ...],
    include_subtechniques: bool,
) -> tuple[dict, dict]:
    try:
        return mitre_heatmap.get_matrix_snapshot(
            actor_id=actor_id,
            environment=environment,
            sources=sources,
            include_subtechniques=include_subtechniques,
        )
    except DBAPIError as exc:
        if not mitre_heatmap.is_statement_timeout(exc):
            raise
        raise HTTPException(
            status_code=504,
            detail={
                "code": "mitre_coverage_timeout",
                "detail": "The MITRE coverage state query timed out.",
            },
        ) from exc


def _mitre_query_filters(
    sources: list[str] | None,
    environment: str | None,
) -> tuple[tuple[str, ...], str]:
    try:
        return (
            mitre_heatmap.normalize_sources(sources),
            mitre_heatmap.normalize_environment(environment),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/detection/mitre/matrix")
def detection_mitre_matrix(
    request: Request,
    source: list[str] | None = Query(default=None),
    environment: str | None = Query(default=None),
    include_subtechniques: bool = True,
    actor: dict = Depends(require_scoped_viewer),
):
    _check_mitre_rate_limit(request, actor)
    sources, selected_environment = _mitre_query_filters(source, environment)
    matrix, _inputs = _mitre_matrix_or_504(
        _mitre_actor_id(actor),
        selected_environment,
        sources,
        include_subtechniques,
    )
    return matrix


@router.get("/detection/mitre/techniques/{technique_id}")
def detection_mitre_technique(
    technique_id: str,
    request: Request,
    source: list[str] | None = Query(default=None),
    environment: str | None = Query(default=None),
    include_subtechniques: bool = True,
    actor: dict = Depends(require_scoped_viewer),
):
    _check_mitre_rate_limit(request, actor)
    if not mitre_heatmap.is_valid_technique_id(technique_id):
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_technique_id",
                "detail": "technique_id must use ATT&CK form T1234 or T1234.001.",
            },
        )
    sources, selected_environment = _mitre_query_filters(source, environment)
    matrix, inputs = _mitre_matrix_or_504(
        _mitre_actor_id(actor),
        selected_environment,
        sources,
        include_subtechniques,
    )
    detail = mitre_heatmap.get_technique(matrix, inputs, technique_id)
    if detail is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "technique_not_found", "detail": "ATT&CK technique not found in the pinned snapshot."},
        )
    return detail


@router.get("/detection/mitre/navigator")
def detection_mitre_navigator(
    request: Request,
    source: list[str] | None = Query(default=None),
    environment: str | None = Query(default=None),
    include_subtechniques: bool = True,
    state: str = Query(default="all"),
    q: str = Query(default="", max_length=200),
    actor: dict = Depends(require_scoped_viewer),
):
    _check_mitre_rate_limit(request, actor)
    if state not in {"all", "covered", "partial", "none"}:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_coverage_state",
                "detail": "state must be all, covered, partial, or none.",
            },
        )
    sources, selected_environment = _mitre_query_filters(source, environment)
    matrix, _inputs = _mitre_matrix_or_504(
        _mitre_actor_id(actor),
        selected_environment,
        sources,
        include_subtechniques,
    )
    return mitre_heatmap.build_navigator_layer(
        matrix,
        state_filter=state,
        query=q,
    )


@router.post(
    "/detection/coverage/{technique_id}/test",
    dependencies=[Depends(require_scoped_analyst)],
)
def run_detection_coverage_test(technique_id: str):
    coverage = get_mitre_coverage(operations_repository.get_verified_techniques())
    technique = next(
        (item for item in coverage["techniques"] if item["id"] == technique_id),
        None,
    )
    if technique is None:
        raise HTTPException(status_code=404, detail="ATT&CK technique not found")
    return run_synthetic_rule_check(technique)


@router.post(
    "/detection/pipeline-validation",
    dependencies=[Depends(require_scoped_analyst)],
)
def run_detection_pipeline_validation():
    """Run one synthetic alert through the isolated Fluent Bit intake."""
    return run_pipeline_validation()
