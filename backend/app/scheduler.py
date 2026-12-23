"""Background jobs: partitions, retention, SOAR, SLA, saved searches and health.

Run them in their own process with ``python -m app.scheduler``, or inside the API
with ``SCHEDULER_ENABLED=true``. Each run takes a database lock first, so a second
process skips a job that is already running. ``python -m app.scheduler --preview``
counts what the jobs would delete or run, and changes nothing.
"""

import argparse
import asyncio
import json
import logging
import os
import signal
from collections.abc import Awaitable, Callable
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic
from typing import Any

from sqlalchemy import func, select

from .api.routes.dashboard import broadcast
from .api.routes.reports import cleanup_expired_reports, run_due_report_schedules
from .core.config import (
    EVENT_RETENTION_DAYS,
    NON_ALERT_EVENT_RETENTION_DAYS,
    SLA_ESCALATION_SCAN_SECONDS,
)
from .core.identity_directory import get_keycloak_assignment_directory
from .core.oidc import sees_all_agents
from .models.database_models import (
    EvidenceFile,
    IngestedEvent,
    ReportRecord,
    ThreatIntelIndicator,
)
from .models.soar_models import SoarOutbox
from .queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    STREAM_PREFIX,
    get_event_queue,
)
from .repositories import database
from .repositories.evidence_repository import purge_expired_evidence
from .services.metrics import record_job
from .services.operations_dashboard import run_source_health_check
from .services.safety import expire_due_blocks
from .services.search_query import SearchRequest, execute_search
from .services.soar import RESPONSE_TOPICS, WORKFLOW_TOPICS, process_one_queued_workflow

logger = logging.getLogger("app.scheduler")

DAY_SECONDS = 24 * 60 * 60
PARTITION_RETRY_SECONDS = 5 * 60
HEARTBEAT_SECONDS = 10
HEARTBEAT_PATH = Path(os.getenv("SCHEDULER_HEARTBEAT_PATH", "/tmp/scheduler-heartbeat"))

# Database lock numbers. Never reuse or renumber one: during a deploy, the old
# and new versions run side by side.
JOB_LOCK_KEYS = {
    "event_partition_maintenance": 1,
    "retention": 2,
    "evidence_retention": 3,
    "soar_worker": 4,
    "soar_response_worker": 5,
    "soar_resume_worker": 6,
    "response_expiry": 7,
    "case_sla": 8,
    "saved_searches": 9,
    "source_health": 10,
}


def _run_locked(job: str, function: Callable[..., Any], *args: Any) -> tuple[bool, Any]:
    """Run ``function`` unless another process is running ``job``."""
    with database.background_job_lock(JOB_LOCK_KEYS[job]) as acquired:
        if not acquired:
            logger.debug("Skipped %s: another process is running it", job)
            return False, None
        return True, function(*args)


async def _run_job(job: str, function: Callable[..., Any], *args: Any) -> tuple[bool, Any]:
    return await asyncio.to_thread(_run_locked, job, function, *args)


def _maintain_event_partitions() -> bool:
    """Create the coming partitions; return whether every one of them exists."""
    try:
        created = database.ensure_ingested_event_partitions()
        if created:
            logger.info("Created %s daily ingested-event partitions", created)
    finally:
        missing = database.missing_ingested_event_partitions()
        if missing:
            logger.warning(
                "Event partitions are missing for %s; ingestion fails on those days",
                ", ".join(missing),
            )
    return not missing


async def _event_partition_maintenance_loop():
    while True:
        complete = False
        try:
            ran, complete = await _run_job(
                "event_partition_maintenance", _maintain_event_partitions
            )
            if ran:
                record_job(
                    "event_partition_maintenance", "success" if complete else "failure"
                )
        except Exception:
            record_job("event_partition_maintenance", "failure")
            logger.exception("Daily ingested-event partition maintenance failed")
        await asyncio.sleep(DAY_SECONDS if complete else PARTITION_RETRY_SECONDS)


def _clean_up_expired_records() -> None:
    for label, cleanup in (
        (
            "ingested event logs",
            lambda: database.cleanup_ingested_events(
                EVENT_RETENTION_DAYS, NON_ALERT_EVENT_RETENTION_DAYS
            ),
        ),
        ("processed queue markers", database.cleanup_processed_queue_messages),
        ("processed event keys", database.cleanup_processed_event_keys),
        ("entity risk records", database.cleanup_entity_risk_states),
        ("threat-intelligence indicators", database.cleanup_expired_threat_intel_indicators),
    ):
        deleted = cleanup()
        if deleted:
            logger.info("Removed %s expired %s", deleted, label)


async def _event_retention_loop():
    while True:
        try:
            ran, _ = await _run_job("retention", _clean_up_expired_records)
            if ran:
                record_job("retention", "success")
        except Exception:
            record_job("retention", "failure")
            logger.exception("Ingested-event retention cleanup failed")
        await asyncio.sleep(60)


def _schedule_evidence_retention() -> None:
    """Run reports, then purge evidence once a day through the queue if enabled."""
    cleanup_expired_reports()
    run_due_report_schedules()
    if not REDIS_EVENT_QUEUE_ENABLED:
        purge_expired_evidence()
        record_job("maintenance", "success")
        return
    queue = get_event_queue(
        name="tasks", group="matekk-maintenance", consumer="retention-scheduler"
    )
    day = datetime.now(timezone.utc).date().isoformat()
    lock_key = f"{STREAM_PREFIX}:schedule:evidence-retention:{day}"
    if queue.client.set(lock_key, "1", nx=True, ex=48 * 60 * 60):
        try:
            queue.publish({"job_type": "purge_expired_evidence"})
        except Exception:
            queue.client.delete(lock_key)
            raise


async def _evidence_retention_scheduler():
    while True:
        try:
            await _run_job("evidence_retention", _schedule_evidence_retention)
        except Exception as exc:
            record_job("maintenance", "failure")
            logger.warning("Evidence retention scheduling failed (%s)", type(exc).__name__)
        await asyncio.sleep(60 if REDIS_EVENT_QUEUE_ENABLED else DAY_SECONDS)


def _process_outbox_message(topics: tuple[str, ...], worker_id: str) -> bool:
    return asyncio.run(process_one_queued_workflow(worker_id, topics))


async def _soar_outbox_loop(job: str, topics: tuple[str, ...]):
    """Process durable SOAR messages of the given topics, one at a time."""
    worker_id = f"{job}-{os.getpid()}"
    while not await asyncio.to_thread(database.soar_outbox_schema_available):
        logger.warning("%s is waiting for the SOAR tables; run 'alembic upgrade heads'", job)
        await asyncio.sleep(15)
    while True:
        delay = 0
        try:
            _, handled = await _run_job(job, _process_outbox_message, topics, worker_id)
            if not handled:
                delay = 1
        except Exception:
            logger.exception("%s iteration failed", job)
            delay = 15
        if delay:
            await asyncio.sleep(delay)


async def _soar_worker_loop():
    """Run queued and resumed workflows."""
    await _soar_outbox_loop("soar_worker", WORKFLOW_TOPICS)


async def _soar_response_worker_loop():
    """Run approved response actions, so a slow workflow cannot delay a block."""
    await _soar_outbox_loop("soar_response_worker", RESPONSE_TOPICS)


async def _soar_resume_worker_loop():
    """Continue workflows that were waiting for an approved response action."""
    while True:
        try:
            _, resumed = await _run_job(
                "soar_resume_worker", database.enqueue_ready_soar_resumes
            )
            if resumed:
                logger.info("Queued %s approved workflows to continue", resumed)
        except Exception:
            record_job("soar_resume", "failure")
            logger.exception("SOAR resume check failed")
        await asyncio.sleep(5)


async def _soar_expiry_loop():
    """Queue firewall rollback work for approved blocks after their TTL."""
    while True:
        try:
            ran, expired = await _run_job("response_expiry", expire_due_blocks)
            if ran:
                record_job("response_expiry", "success", expired)
        except Exception:
            record_job("response_expiry", "failure")
            logger.exception("SOAR block expiry check failed")
        await asyncio.sleep(30)


async def _case_sla_escalation_loop():
    while True:
        try:
            _, notifications = await _run_job("case_sla", database.run_case_sla_escalations)
            # Live browser pushes only work inside the API process. The rows are
            # saved either way, and the interface also reads them from there.
            for notification in notifications or ():
                await broadcast("feed", {
                    "tag": "SLA",
                    "level": notification["severity"],
                    "text": notification["message"],
                    "notification_id": notification["notificationKey"],
                    "recipient_sub": notification["recipientSub"],
                    "recipient_team": notification["recipientTeam"],
                    "ts": notification["createdAt"],
                })
        except Exception:
            logger.exception("Case, task, and detection-action SLA scan failed")
        await asyncio.sleep(SLA_ESCALATION_SCAN_SECONDS)


def _run_saved_search(saved: dict[str, Any], enabled_owners: dict[str, dict]) -> None:
    owner_sub = str(saved.get("owner_sub", ""))
    if owner_sub not in enabled_owners:
        schedule = saved.get("schedule", {})
        database.update_saved_search(
            owner_sub,
            saved["id"],
            {
                "schedule": {
                    "enabled": False,
                    "interval_minutes": schedule.get("interval_minutes", 15),
                    "threshold": schedule.get("threshold", 1),
                    "pause_reason": "owner_disabled",
                }
            },
            {
                "sub": "system:saved-search-scheduler",
                "preferred_username": "saved-search-scheduler",
            },
        )
        return
    try:
        query = saved["query"]
        request = SearchRequest.model_validate(
            query if isinstance(query, dict) else {"query": query}
        )
        # Without this, the search would count logs from agents the owner can't see.
        with database.owner_agent_scope(
            owner_sub, sees_all_agents=sees_all_agents(enabled_owners[owner_sub])
        ):
            result = execute_search(request, timeout_seconds=10)
        database.complete_scheduled_search(
            saved["id"], owner_sub, result_count=result["total"]
        )
    except Exception as exc:
        database.complete_scheduled_search(
            saved["id"],
            owner_sub,
            result_count=None,
            error=f"{type(exc).__name__}: {exc}",
        )
        logger.warning(
            "Scheduled search %s failed (%s)", saved.get("id"), type(exc).__name__
        )


def _run_due_saved_searches(enabled_owners: dict[str, dict]) -> None:
    for saved in database.claim_due_saved_searches():
        _run_saved_search(saved, enabled_owners)


async def _saved_search_scheduler_loop():
    directory_checked_at: float | None = None
    directory: dict[str, Any] | None = None
    warned_directory_missing = False
    while True:
        try:
            if directory_checked_at is None or monotonic() - directory_checked_at >= 60:
                directory = await asyncio.to_thread(get_keycloak_assignment_directory)
                directory_checked_at = monotonic()
            if directory is None:
                if not warned_directory_missing:
                    logger.warning(
                        "Scheduled searches are paused because the Keycloak user directory is not configured"
                    )
                    warned_directory_missing = True
            else:
                warned_directory_missing = False
                enabled_owners = {
                    str(user["sub"]): user
                    for user in directory.get("users", [])
                    if user.get("sub") and user.get("enabled") is True
                }
                await _run_job("saved_searches", _run_due_saved_searches, enabled_owners)
        except Exception:
            logger.exception("Saved-search scheduler iteration failed")
        await asyncio.sleep(30)


async def _source_health_monitor_loop():
    try:
        interval = int(os.getenv("DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS", "60"))
        if not 15 <= interval <= 3600:
            raise ValueError(
                "DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS must be in 15..3600"
            )
    except ValueError:
        logger.exception("Invalid source-health monitor interval; monitor not started")
        return
    while True:
        try:
            ran, transitions = await _run_job("source_health", run_source_health_check)
            for transition in transitions or ():
                logger.log(
                    logging.INFO
                    if transition["event_type"] == "recovered"
                    else logging.WARNING,
                    "Telemetry source health %s: source=%s status=%s previous_status=%s",
                    transition["event_type"],
                    transition["source_id"],
                    transition["status"],
                    transition["previous_status"],
                )
            if ran:
                record_job("source_health", "success")
        except Exception:
            record_job("source_health", "failure")
            logger.exception("Scheduled telemetry source-health check failed")
        await asyncio.sleep(interval)


JOB_LOOPS: tuple[Callable[[], Awaitable[None]], ...] = (
    _event_partition_maintenance_loop,
    _event_retention_loop,
    _evidence_retention_scheduler,
    _soar_worker_loop,
    _soar_response_worker_loop,
    _soar_resume_worker_loop,
    _soar_expiry_loop,
    _case_sla_escalation_loop,
    _saved_search_scheduler_loop,
    _source_health_monitor_loop,
)


async def _heartbeat_loop():
    """Touch a file so the container health check can see the process is alive."""
    while True:
        try:
            HEARTBEAT_PATH.touch()
        except OSError:
            logger.exception("Could not write the scheduler heartbeat")
        await asyncio.sleep(HEARTBEAT_SECONDS)


async def run_scheduler(stop: asyncio.Event) -> None:
    """Run every job until ``stop`` is set."""
    tasks = [asyncio.create_task(loop()) for loop in (*JOB_LOOPS, _heartbeat_loop)]
    logger.info("Scheduler started with %s jobs", len(JOB_LOOPS))
    await stop.wait()
    logger.info("Scheduler stopping")
    for task in tasks:
        task.cancel()
    for task in tasks:
        with suppress(asyncio.CancelledError):
            await task


async def _serve() -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signal_number in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signal_number, stop.set)
        except NotImplementedError:  # Windows
            signal.signal(
                signal_number, lambda *_args: loop.call_soon_threadsafe(stop.set)
            )
    await run_scheduler(stop)


def preview() -> dict[str, int | str]:
    """Count what the jobs would delete or run now, without changing anything."""
    now = datetime.now(timezone.utc)
    counts = {
        f"ordinary logs older than {NON_ALERT_EVENT_RETENTION_DAYS} days": (
            select(func.count()).select_from(IngestedEvent).where(
                *database._non_alert_event_criteria(now, NON_ALERT_EVENT_RETENTION_DAYS)
            )
        ),
        f"all logs older than {EVENT_RETENTION_DAYS} days": (
            select(func.count()).select_from(IngestedEvent).where(
                IngestedEvent.received_at < now - timedelta(days=EVENT_RETENTION_DAYS)
            )
        ),
        "expired reports": (
            select(func.count()).select_from(ReportRecord).where(
                ReportRecord.retention_until <= now
            )
        ),
        "expired evidence files": (
            select(func.count()).select_from(EvidenceFile).where(
                EvidenceFile.legal_hold.is_(False),
                EvidenceFile.deleted.is_(False),
                EvidenceFile.retention_expires_at <= now,
            )
        ),
        "expired threat-intelligence indicators": (
            select(func.count()).select_from(ThreatIntelIndicator).where(
                ThreatIntelIndicator.expires_at <= now
            )
        ),
        "SOAR workflows waiting to run": (
            select(func.count()).select_from(SoarOutbox).where(
                SoarOutbox.status.in_(("pending", "processing")),
                SoarOutbox.topic.in_(WORKFLOW_TOPICS),
            )
        ),
        "SOAR response actions waiting to run": (
            select(func.count()).select_from(SoarOutbox).where(
                SoarOutbox.status.in_(("pending", "processing")),
                SoarOutbox.topic.in_(RESPONSE_TOPICS),
            )
        ),
    }
    result: dict[str, int | str] = {}
    for label, statement in counts.items():
        try:
            with database.SessionLocal() as session:
                result[label] = session.scalar(statement) or 0
        except Exception as exc:
            result[label] = f"could not count ({type(exc).__name__})"
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberCore background scheduler")
    parser.add_argument(
        "--preview",
        action="store_true",
        help="count what would be deleted or run, then exit without changing anything",
    )
    if parser.parse_args().preview:
        print(json.dumps(preview(), indent=2))
        return
    logging.basicConfig(level=logging.INFO)
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
