from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier, Lock
import time

import pytest
from fastapi import HTTPException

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
        try:
            return operations_route.operations_dashboard(window_days=30)
        except HTTPException as error:
            return error

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(request_dashboard, range(8)))

    assert calls == 1
    successful = [result for result in results if isinstance(result, dict)]
    rejected = [result for result in results if isinstance(result, HTTPException)]
    assert successful
    assert all(result["window_days"] == 30 for result in successful)
    assert all(result.status_code == 503 for result in rejected)


def test_operations_route_returns_503_for_cold_cache_during_refresh(monkeypatch):
    lock = Lock()
    lock.acquire()
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache", {})
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache_lock", lock)
    monkeypatch.setattr(
        operations_route,
        "get_operations_dashboard",
        lambda **_: pytest.fail("the active refresh must not be duplicated"),
    )

    try:
        with pytest.raises(HTTPException) as error:
            operations_route.operations_dashboard(window_days=30)
    finally:
        lock.release()

    assert error.value.status_code == 503
    assert error.value.headers["Retry-After"] == "5"


def test_operations_route_returns_a_copy_for_cached_dashboard(monkeypatch):
    now = 100.0
    cached = {"window_days": 30, "sources": []}
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache", {
        30: (now, cached)
    })
    monkeypatch.setattr(operations_route, "monotonic", lambda: now)

    result = operations_route.operations_dashboard(window_days=30)
    result["sources"].append({"source_id": "mutated"})

    assert cached["sources"] == []


def test_operations_route_reuses_snapshot_across_refresh_interval(monkeypatch):
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache", {})
    now = [100.0]
    monkeypatch.setattr(operations_route, "monotonic", lambda: now[0])
    calls = 0

    def build_dashboard(*, window_days):
        nonlocal calls
        calls += 1
        return {"window_days": window_days, "generated_at": str(now[0])}

    monkeypatch.setattr(operations_route, "get_operations_dashboard", build_dashboard)

    first = operations_route.operations_dashboard(window_days=30)
    now[0] += 30
    second = operations_route.operations_dashboard(window_days=30)
    now[0] += operations_route._OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS + 1
    third = operations_route.operations_dashboard(window_days=30)

    assert calls == 2
    assert first == second
    assert third["generated_at"] == str(now[0])


def test_operations_route_serves_stale_snapshot_during_refresh(monkeypatch):
    now = 200.0
    cached = {"window_days": 30, "generated_at": "previous snapshot"}
    lock = Lock()
    lock.acquire()
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache", {
        30: (
            now - operations_route._OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS - 1,
            cached,
        )
    })
    monkeypatch.setattr(operations_route, "_operations_dashboard_cache_lock", lock)
    monkeypatch.setattr(operations_route, "monotonic", lambda: now)
    monkeypatch.setattr(
        operations_route,
        "get_operations_dashboard",
        lambda **_: pytest.fail("a refresh is already in progress"),
    )

    try:
        result = operations_route.operations_dashboard(window_days=30)
    finally:
        lock.release()

    assert result == cached
    assert result is not cached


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
