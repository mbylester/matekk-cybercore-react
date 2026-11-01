import json

import pytest
from fastapi.testclient import TestClient

from tools import detection_metrics, export_synthetic_alerts, replay_jsonl
from app.core import security
from app.main import app


def test_replay_rejects_non_loopback_and_redirect_targets():
    with pytest.raises(ValueError, match="loopback"):
        replay_jsonl._validate_loopback_url("http://203.0.113.8/api/events")
    with pytest.raises(ValueError, match="path"):
        replay_jsonl._validate_loopback_url("http://127.0.0.1/api/events/redirect")


def test_replay_submits_batches_with_lab_identity(monkeypatch):
    observed = []
    monkeypatch.setattr(replay_jsonl, "_validate_loopback_url", lambda value: value)

    def fake_post(endpoint, api_key, agent_id, hostname, events, timeout):
        observed.append((endpoint, api_key, agent_id, hostname, events, timeout))
        return {"received": len(events), "alerts": 0}

    monkeypatch.setattr(replay_jsonl, "_post_batch", fake_post)
    records = [{
        "agent_id": "lab-agent",
        "hostname": "lab-host",
        "label": "attack",
        "event": {
            "source": "log",
            "event_id": 1102,
            "event_time": 1_800_000_000,
            "synthetic": False,
        },
    }]

    result = replay_jsonl.replay_records(records, "http://127.0.0.1/api/events", "lab-key")

    assert result[0]["response"] == {"received": 1, "alerts": 0}
    assert observed[0][2:4] == ("lab-agent", "lab-host")


def test_replay_posts_synthetic_event_through_normal_ingestion_route(monkeypatch):
    import importlib

    routes = importlib.import_module("app.api.routes.router")
    client = TestClient(app)
    observed = []
    monkeypatch.setattr(security, "API_KEY", "lab-test-key")
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(routes.database, "touch_agent", lambda *_args: None)
    monkeypatch.setattr(routes.database, "save_ingested_events", lambda *_args: None)
    monkeypatch.setattr(
        routes,
        "analyze",
        lambda _batch, event: observed.append(event.synthetic) or 0,
    )

    class Response:
        def __init__(self, content):
            self.content = content

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return self.content

    class Opener:
        def open(self, request, timeout):
            response = client.post(
                request.full_url,
                content=request.data,
                headers=dict(request.header_items()),
            )
            assert response.status_code == 200
            return Response(response.content)

    monkeypatch.setattr(replay_jsonl.urllib.request, "build_opener", lambda *_args: Opener())
    records = [{
        "label": "attack",
        "event": {
            "source": "log",
            "event_id": 1102,
            "event_time": 1_800_000_000,
            "log": "Fixture event",
            "synthetic": False,
        },
    }]

    result = replay_jsonl.replay_records(
        records,
        "http://127.0.0.1:18000/api/events",
        "lab-test-key",
    )

    assert result[0]["response"] == {"received": 1, "alerts": 0}
    assert observed == [True]


def test_replay_manifest_preserves_labels_but_marks_all_events_synthetic(tmp_path):
    output = tmp_path / "out" / "manifest.jsonl"
    records = [{
        "hostname": "lab-host",
        "label": "attack",
        "test_case_id": "T1070.001-fixture",
        "expected_rule_ids": [4306],
        "technique_ids": ["T1070.001"],
        "event": {
            "source": "log",
            "event_id": 1102,
            "event_time": 1_800_000_000,
        },
    }]

    replay_jsonl._write_manifest(records, output)

    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["synthetic"] is True
    assert manifest["label"] == "attack"
    assert manifest["expected_rule_ids"] == [4306]


def test_metrics_reports_rule_technique_latency_noise_and_threshold_failures():
    events = [
        {
            "host": "lab-host",
            "event_id": "1102",
            "timestamp": 1_800_000_000,
            "label": "attack",
            "expected_rule_ids": [4306],
            "technique_ids": ["T1070.001"],
        },
        {
            "host": "lab-host",
            "event_id": "4624",
            "timestamp": 1_800_000_100,
            "label": "benign",
        },
    ]
    alerts = [{
        "hostname": "lab-host",
        "event_id": "1102",
        "ts": 1_800_000_003,
        "rule_id": 4306,
        "log": "MITRE=T1070.001",
    }, {
        "hostname": "lab-host",
        "event_id": "4624",
        "ts": 1_800_000_101,
        "rule_id": 4306,
        "log": "MITRE=T1070.001",
    }]

    report = detection_metrics.evaluate_records(
        events,
        alerts,
        minimum_attack_events=1,
        minimum_benign_events=1,
    )

    assert report["per_rule"]["4306"]["true_positives"] == 1
    assert report["per_rule"]["4306"]["false_positives"] == 1
    assert report["per_rule"]["4306"]["mean_time_to_detect_seconds"] == 3
    assert report["per_technique"]["T1070.001"]["attempted"] == 1
    assert report["per_technique"]["T1070.001"]["detected"] == 1
    assert report["alerts_per_host_day"]["lab-host|2027-01-15"] == 2
    failures = detection_metrics._threshold_failures(
        report,
        minimum_precision=0.75,
        minimum_recall=0.5,
    )
    assert failures


def test_metrics_excludes_synthetic_records_from_validation_by_default():
    events = [{
        "host": "lab-host",
        "event_id": "1102",
        "timestamp": 1_800_000_000,
        "label": "attack",
        "synthetic": True,
        "expected_rule_ids": [4306],
        "technique_ids": ["T1070.001"],
    }]
    alerts = [{
        "hostname": "lab-host",
        "event_id": "1102",
        "ts": 1_800_000_000,
        "synthetic": True,
        "rule_id": 4306,
        "log": "MITRE=T1070.001",
    }]

    report = detection_metrics.evaluate_records(events, alerts)

    assert report["per_rule"] == {}
    assert report["per_technique"] == {}
    assert report["validation_status"] == "not_enough_data"


def test_metrics_withholds_per_rule_rates_until_rule_sample_threshold_is_met():
    events = [
        {
            "host": "lab-host",
            "event_id": "1102",
            "timestamp": 1_800_000_000,
            "label": "attack",
            "expected_rule_ids": [4306],
        },
        *[
            {
                "host": "lab-host",
                "event_id": str(4624 + index),
                "timestamp": 1_800_000_100 + index,
                "label": "attack",
            }
            for index in range(9)
        ],
        *[
            {
                "host": "lab-host",
                "event_id": str(5000 + index),
                "timestamp": 1_800_001_000 + index,
                "label": "benign",
            }
            for index in range(10)
        ],
    ]

    report = detection_metrics.evaluate_records(
        events,
        [],
        minimum_attack_events=10,
        minimum_benign_events=10,
    )

    assert report["validation_status"] == "metrics_available"
    assert report["per_rule"]["4306"]["sample_thresholds_met"] is False
    assert report["per_rule"]["4306"]["recall"] is None


def test_rule_technique_map_loads_only_mapped_rule_ids(tmp_path):
    source = tmp_path / "coverage.json"
    source.write_text(json.dumps({
        "rules": [
            {"id": 4306, "technique": "T1070.001"},
            {"id": 9999, "technique": None},
        ],
    }), encoding="utf-8")

    mapping = detection_metrics.load_rule_technique_map(source)

    assert mapping == {"4306": {"T1070.001"}}


def test_synthetic_alert_export_requires_lab_mode(monkeypatch):
    monkeypatch.delenv("CYBERCORE_LAB_MODE", raising=False)
    monkeypatch.setattr("sys.argv", ["export_synthetic_alerts", "--agent-id", "lab-agent"])

    with pytest.raises(SystemExit, match="CYBERCORE_LAB_MODE=true"):
        export_synthetic_alerts.main()


def test_synthetic_alert_export_queries_only_synthetic_records(monkeypatch, capsys):
    monkeypatch.setenv("CYBERCORE_LAB_MODE", "true")
    monkeypatch.setattr("sys.argv", [
        "export_synthetic_alerts",
        "--agent-id",
        "lab-agent",
        "--limit",
        "4",
    ])
    observed = {}

    def fake_get_alerts(**kwargs):
        observed.update(kwargs)
        return [{"id": 1, "synthetic": True}]

    monkeypatch.setattr(
        "app.repositories.database.get_alerts",
        fake_get_alerts,
    )

    export_synthetic_alerts.main()

    assert observed == {
        "min_level": 0,
        "agent_id": "lab-agent",
        "limit": 4,
        "synthetic": True,
    }
    assert '"synthetic":true' in capsys.readouterr().out
