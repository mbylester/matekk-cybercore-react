import pytest

from app import event_worker


def test_validate_processing_runtime_imports_event_pipeline(monkeypatch):
    imported = []
    monkeypatch.setattr(
        event_worker.importlib,
        "import_module",
        lambda module: imported.append(module),
    )

    event_worker._validate_processing_runtime()

    assert imported == [
        "app.ingestion.normalization",
        "app.services.detection_engine",
    ]


def test_worker_does_not_consume_events_when_runtime_is_incompatible(monkeypatch):
    def fail_validation():
        raise ImportError("missing parser")

    def reject_worker(**_kwargs):
        pytest.fail("worker consumed messages before validation")

    monkeypatch.setattr(event_worker, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(event_worker, "ping_redis", lambda: True)
    monkeypatch.setattr(
        event_worker,
        "_validate_processing_runtime",
        fail_validation,
    )
    monkeypatch.setattr(event_worker, "run_event_queue_worker", reject_worker)

    with pytest.raises(ImportError, match="missing parser"):
        event_worker.main()
