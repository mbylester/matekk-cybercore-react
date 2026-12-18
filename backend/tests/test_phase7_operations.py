from datetime import datetime, timedelta, timezone

from app.services.operations_dashboard import (
    _DEFAULT_EXPECTED_SOURCES,
    _SOURCE_DEFINITIONS,
    _expected_sources,
    _source_health,
)
from app.services import operational_metrics
from app.services.operational_metrics import record_detection, runtime_snapshot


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


def test_windows_collector_profile_excludes_linux_only_sources(monkeypatch):
    monkeypatch.setenv("COLLECTOR_PROFILE", "windows")
    monkeypatch.setenv(
        "DETECTION_EXPECTED_SOURCES",
        ",".join(_DEFAULT_EXPECTED_SOURCES),
    )

    assert _expected_sources() == [
        source_id
        for source_id in _DEFAULT_EXPECTED_SOURCES
        if source_id not in {"linux-auth", "linux-auditd"}
    ]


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


def test_source_health_delay_uses_recent_receipts_not_recovered_backlog(monkeypatch):
    monkeypatch.setenv("DETECTION_EXPECTED_SOURCES", "windows-security")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    delayed_backlog = [
        {
            "received_at": now - timedelta(minutes=30) + timedelta(seconds=index),
            "source_type": "log",
            "event": {
                "hostname": "host-1",
                "event_time": (
                    now - timedelta(minutes=32, seconds=120) + timedelta(seconds=index)
                ).isoformat(),
                "event_id": "4625",
                "channel": "Security",
            },
        }
        for index in range(3)
    ]
    recent = [
        {
            "received_at": now - timedelta(seconds=index),
            "source_type": "log",
            "event": {
                "hostname": "host-1",
                "event_time": (now - timedelta(seconds=index + 1)).isoformat(),
                "event_id": "4625",
                "channel": "Security",
            },
        }
        for index in range(3)
    ]

    recovered = _source_health(
        delayed_backlog + recent,
        6,
        now=now,
        stale_after_minutes=15,
        delay_warning_seconds=30,
    )["sources"][0]

    assert recovered["status"] == "healthy"
    assert recovered["events_sampled_24h"] == 6
    assert recovered["events_last_hour_sampled"] == 6
    assert recovered["ingestion_delay_sample_count"] == 3
    assert recovered["ingestion_delay_p95_ms"] == 1000

    currently_delayed = _source_health(
        [
            {
                **row,
                "event": {
                    **row["event"],
                    "event_time": (row["received_at"] - timedelta(seconds=31)).isoformat(),
                },
            }
            for row in recent
        ],
        3,
        now=now,
        stale_after_minutes=15,
        delay_warning_seconds=30,
    )["sources"][0]

    assert currently_delayed["status"] == "delayed"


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


def test_runtime_metrics_include_samples_from_shared_event_worker(
    monkeypatch,
    correlation_redis,
):
    monkeypatch.setattr(
        operational_metrics,
        "_shared_metrics_stream",
        lambda: (correlation_redis, "test:detection_metric_samples"),
    )

    record_detection(0.012, synthetic=False)
    snapshot = runtime_snapshot({})

    assert snapshot["scope"] == "shared_redis_operational_events"
    assert snapshot["events_evaluated_60s"] == 1
    assert snapshot["events_per_second"] == round(1 / 60, 3)
    assert snapshot["evaluation_latency_ms"]["p95"] == 12
