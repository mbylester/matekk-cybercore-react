from app.services.operational_metrics import record_detection, runtime_snapshot


def test_runtime_metrics_exclude_synthetic_events():
    before = runtime_snapshot({})

    record_detection(0.005, synthetic=False)
    record_detection(0.050, synthetic=True)

    after = runtime_snapshot({})
    assert after["events_evaluated_60s"] == before["events_evaluated_60s"] + 1
    assert after["evaluation_latency_ms"]["p50"] is not None
    assert after["evaluation_latency_ms"]["p95"] is not None
