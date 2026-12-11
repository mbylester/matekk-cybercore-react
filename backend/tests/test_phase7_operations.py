from datetime import datetime, timedelta, timezone

from app.repositories import operations_repository
from app.services import operations_dashboard
from app.services.operations_dashboard import (
    _DEFAULT_EXPECTED_SOURCES,
    _SOURCE_DEFINITIONS,
    _source_health,
)
from app.services.operational_metrics import record_detection, runtime_snapshot


def test_source_health_sample_reuses_recent_query(monkeypatch):
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", "windows-security")
    monkeypatch.setattr(operations_dashboard, "_source_health_sample_cache", None)
    calls = []

    def get_events(*args, **kwargs):
        calls.append("sample")
        return [], 0

    def count_events(*args, **kwargs):
        calls.append("count")
        return 0

    monkeypatch.setattr(
        operations_repository, "get_source_health_events", get_events
    )
    monkeypatch.setattr(
        operations_repository, "count_source_health_events", count_events
    )
    since = datetime.now(timezone.utc) - timedelta(days=1)

    first = operations_dashboard._source_health_sample(since)
    second = operations_dashboard._source_health_sample(
        since + timedelta(seconds=5)
    )

    assert first == second == ([], 0, set())
    assert calls == ["sample", "count"]


def test_source_health_marks_truncated_absence_unverified_and_counts_missing_fields(
    monkeypatch,
):
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", "windows-security,linux-auth")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    sample = [
        {
            "received_at": now,
            "source_type": "log",
            "event": {
                "hostname": "host-1",
                "event_time": now.isoformat(),
                "channel": "Security",
            },
        }
    ]

    complete_sample = _source_health(
        sample,
        1,
        now=now,
        stale_after_minutes=15,
    )
    sources = {item["source_id"]: item for item in complete_sample["sources"]}
    assert sources["windows-security"]["status"] == "healthy"
    assert sources["windows-security"]["missing_field_counts_sampled"]["event_id"] == 1
    assert sources["linux-auth"]["status"] == "silent"

    truncated_sample = _source_health(
        sample,
        10_001,
        now=now,
        stale_after_minutes=15,
    )
    truncated_sources = {
        item["source_id"]: item for item in truncated_sample["sources"]
    }
    assert truncated_sample["sample_truncated"] is True
    assert truncated_sources["linux-auth"]["status"] == "unverified_sample_limit"


def test_source_health_marks_field_quality_degraded_only_after_minimum_sample(
    monkeypatch,
):
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", "windows-security")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    sample = [
        {
            "received_at": now,
            "source_type": "log",
            "event": {
                "hostname": "host-1",
                "event_time": now.isoformat(),
                "event_id": "4625" if index else None,
                "channel": "Security",
            },
        }
        for index in range(10)
    ]

    result = _source_health(
        sample,
        10,
        now=now,
        stale_after_minutes=15,
        min_field_completeness=0.95,
        min_field_sample_count=10,
    )

    source = result["sources"][0]
    assert source["status"] == "degraded"
    assert source["field_completeness_sampled"]["event_id"] == 0.9

    below_minimum = _source_health(
        sample[:9],
        9,
        now=now,
        stale_after_minutes=15,
        min_field_completeness=0.95,
        min_field_sample_count=10,
    )
    assert below_minimum["sources"][0]["status"] == "healthy"


def test_source_health_supports_optional_native_collectors(monkeypatch):
    source_ids = {
        "ndr-suricata": {"source_type": "suricata_alert"},
        "ndr-zeek": {"source_type": "zeek"},
        "aws-cloudtrail": {"source_type": "aws_cloudtrail"},
        "m365-audit": {"source_type": "m365_audit"},
        "yara": {"source_type": "yara"},
        "windows-silketw": {"channel": "windows-silketw"},
        "windows-defender": {
            "channel": "Microsoft-Windows-Windows Defender/Operational"
        },
    }
    assert set(source_ids).isdisjoint(_DEFAULT_EXPECTED_SOURCES)
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", ",".join(source_ids))
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    sample = [
        {
            "received_at": now,
            "event": {
                "hostname": "host-1",
                "event_time": now.isoformat(),
                "log": "synthetic native collector event",
                **fields,
            },
        }
        for fields in source_ids.values()
    ]

    result = _source_health(sample, len(sample), now=now, stale_after_minutes=15)

    assert {item["source_id"] for item in result["sources"]} == set(source_ids)
    assert all(item["status"] == "healthy" for item in result["sources"])
    assert all(item["events_sampled_24h"] == 1 for item in result["sources"])
    assert set(source_ids) <= set(_SOURCE_DEFINITIONS)


def test_runtime_metrics_exclude_synthetic_events():
    before = runtime_snapshot({})

    record_detection(0.005, synthetic=False)
    record_detection(0.050, synthetic=True)

    after = runtime_snapshot({})
    assert after["events_evaluated_60s"] == before["events_evaluated_60s"] + 1
    assert after["evaluation_latency_ms"]["p50"] is not None
    assert after["evaluation_latency_ms"]["p95"] is not None
