"""Scheduler checks that need PostgreSQL: partitions, locks and row claims.

Set CYBERCORE_POSTGRES_TEST_URL to a disposable database, migrated to the latest
version, to run them. They delete partitions and rows from it.
"""
import multiprocessing
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from app import scheduler
from app.models.database_models import Agent, IngestedEvent
from app.repositories import database

URL = os.environ.get("CYBERCORE_POSTGRES_TEST_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="CYBERCORE_POSTGRES_TEST_URL is not set")


@pytest.fixture
def postgres(monkeypatch):
    engine = create_engine(URL)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    with factory() as session:
        session.execute(text("DELETE FROM ingested_events"))
        session.merge(Agent(agent_id="pg", hostname="pg"))
        session.commit()
    database.ensure_ingested_event_partitions()
    yield engine
    database.ensure_ingested_event_partitions()
    engine.dispose()


def _event(received_at):
    return {
        "agent_id": "pg", "hostname": "pg", "event_time": received_at, "source_type": "log",
        "event_id": None, "synthetic": False, "normalized_event": {"log": "x"},
        "raw_event": None, "ocsf_event": None, "received_at": received_at,
    }


def _drop_partitions(engine, first_offset, last_offset):
    today = datetime.now(timezone.utc).date()
    with engine.begin() as connection:
        for offset in range(first_offset, last_offset + 1):
            day = today + timedelta(days=offset)
            connection.execute(text(f"DROP TABLE IF EXISTS ingested_events_{day:%Y%m%d}"))


def test_ingestion_recovers_when_the_partition_window_has_run_out(postgres, caplog):
    # Three days without maintenance leave no partition for today onwards.
    _drop_partitions(postgres, 0, 3)
    now = datetime.now(timezone.utc)
    assert len(database.missing_ingested_event_partitions()) == 4
    with pytest.raises(DBAPIError, match="no partition"):
        database.save_ingested_events([_event(now)])

    assert scheduler._run_locked(
        "event_partition_maintenance", scheduler._maintain_event_partitions
    ) == (True, True)
    database.save_ingested_events([_event(now), _event(now + timedelta(days=3))])
    assert database.missing_ingested_event_partitions() == []


def test_a_gap_in_future_partitions_is_reported(postgres):
    _drop_partitions(postgres, 2, 2)
    expected = datetime.now(timezone.utc).date() + timedelta(days=2)
    assert database.missing_ingested_event_partitions() == [expected.isoformat()]
    assert database.missing_ingested_event_partitions(days_ahead=1) == []


def _hold_lock(url, ready, release):
    engine = create_engine(url)
    database.SessionLocal = sessionmaker(bind=engine)
    with database.background_job_lock(scheduler.JOB_LOCK_KEYS["retention"]) as acquired:
        ready.put(acquired)
        release.wait(30)


def test_only_one_process_runs_a_job_and_a_crash_frees_it(postgres):
    context = multiprocessing.get_context("spawn")
    ready, release = context.Queue(), context.Event()
    holder = context.Process(target=_hold_lock, args=(URL, ready, release))
    holder.start()
    try:
        assert ready.get(timeout=60) is True
        assert scheduler._run_locked("retention", lambda: "ran") == (False, None)
        assert scheduler._run_locked("case_sla", lambda: "ran") == (True, "ran")
        holder.kill()
        holder.join(10)
        for _ in range(50):
            outcome = scheduler._run_locked("retention", lambda: "ran")
            if outcome[0]:
                break
            release.wait(0.1)
        assert outcome == (True, "ran")
    finally:
        holder.kill()


def test_retention_keeps_seven_days_on_postgres(postgres):
    now = datetime.now(timezone.utc)
    ages = (1, 6, 8, 40)
    with postgres.begin() as connection:
        for age in ages:
            day = (now - timedelta(days=age)).date()
            connection.execute(text(
                f"CREATE TABLE IF NOT EXISTS ingested_events_{day:%Y%m%d} PARTITION OF "
                f"ingested_events FOR VALUES FROM ('{day} 00:00+00') "
                f"TO ('{day + timedelta(days=1)} 00:00+00')"
            ))
    database.save_ingested_events([_event(now - timedelta(days=age)) for age in ages])
    scheduler._run_locked("retention", scheduler._clean_up_expired_records)
    with database.SessionLocal() as session:
        kept = sorted(
            (now - received).days
            for received in session.scalars(select(IngestedEvent.received_at))
        )
    assert kept == [1, 6]


def test_resume_query_runs_on_postgres(postgres):
    assert database.enqueue_ready_soar_resumes() == 0
    assert scheduler.preview()["SOAR workflows waiting to run"] == 0
