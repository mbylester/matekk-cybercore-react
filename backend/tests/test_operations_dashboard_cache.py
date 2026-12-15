from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier, Lock
import time

import pytest

from app.api.routes import operations as operations_route
from app.repositories import operations_repository
from app.services import operations_dashboard


def test_operations_route_coalesces_concurrent_dashboard_requests(monkeypatch):
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache", {})
    barrier = Barrier(8)
    calls = 0
    calls_lock = Lock()

    def build_dashboard(*, window_days):
        nonlocal calls
        with calls_lock:
            calls += 1
        time.sleep(0.05)
        return {"window_days": window_days, "sources": []}

    monkeypatch.setattr(
        operations_route,
        "get_operations_dashboard",
        build_dashboard,
    )

    def request_dashboard(_):
        barrier.wait()
        return operations_route.operations_dashboard(window_days=30)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(request_dashboard, range(8)))

    assert calls == 1
    assert all(result["window_days"] == 30 for result in results)
    results[0]["sources"].append({"source_id": "mutated"})
    assert results[1]["sources"] == []


def test_dashboard_reuses_persisted_source_health_sample(monkeypatch):
    evaluated_at = datetime(2026, 12, 14, tzinfo=timezone.utc)
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", "windows-security")
    monkeypatch.setattr(operations_dashboard, "_source_health_cache", None)

    def get_statuses(source_ids):
        assert source_ids == ["windows-security"]
        return [
            {
                "source_id": "windows-security",
                "status": "delayed",
                "last_evaluated_at": evaluated_at,
                "details": {
                    "source_id": "windows-security",
                    "status": "delayed",
                    "last_seen_age_seconds": 10,
                    "stale_after_minutes": 15,
                    "sample_truncated": False,
                },
            }
        ]

    def fail_sample(*args, **kwargs):
        pytest.fail(
            "persisted health must avoid resampling ingested events: "
            f"{args!r} {kwargs!r}"
        )

    monkeypatch.setattr(
        operations_repository,
        "get_source_health_statuses",
        get_statuses,
    )
    monkeypatch.setattr(operations_dashboard, "_source_health_sample", fail_sample)

    snapshot = operations_dashboard._persisted_source_health_snapshot(
        evaluated_at + timedelta(seconds=5)
    )

    assert snapshot is not None
    assert snapshot["sources"][0]["status"] == "delayed"
    assert snapshot["sources"][0]["last_seen_age_seconds"] == 15
    assert snapshot["sampled_events"] is None
