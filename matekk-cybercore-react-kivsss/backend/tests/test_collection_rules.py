from pathlib import Path

import pytest
from ruamel.yaml import YAML

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.rules.sigma_loader import load_sigma_rules


@pytest.fixture(scope="module")
def collection_events():
    fixture_path = Path(__file__).parent / "fixtures" / "collection_events.yml"
    return YAML(typ="safe").load(fixture_path.read_text(encoding="utf-8"))["events"]


@pytest.fixture(scope="module")
def collection_rules():
    return {rule["id"]: rule for rule in load_sigma_rules() if rule["id"] >= 5500}


@pytest.mark.parametrize("rule_id", list(range(5501, 5511)))
def test_collection_rule_matchers_accept_positive_and_reject_negative_events(
    rule_id, collection_events, collection_rules
):
    rule = collection_rules[rule_id]
    for polarity, expected in (("positive", True), ("negative", False)):
        record = collection_events[rule["metadata"]["test_events"][polarity]]
        batch = Batch(
            agent_id="collection-fixture",
            hostname="collection-lab",
            events=[normalize_event(record)],
        )
        event = batch.events[0]
        assert event.synthetic is True
        assert rule["matcher"](event) is expected


def test_parent_rollup_fires_after_child_rule(monkeypatch, collection_events):
    from app.services import detection_engine

    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})

    record = collection_events["collection.5505.positive"]
    event = Batch(
        agent_id="collection-fixture",
        hostname="collection-lab",
        events=[normalize_event(record)],
    ).events[0]
    batch = Batch(agent_id="collection-fixture", hostname="collection-lab", events=[event])

    detection_engine.analyze(batch, event)

    assert [alert[3] for alert in saved] == [5505, 5504]


@pytest.mark.parametrize("rule_id,threshold", [(5501, 60), (5502, 30), (5503, 80)])
def test_collection_correlation_rules_fire_at_configured_threshold(
    monkeypatch, collection_events, rule_id, threshold
):
    from app.services import detection_engine

    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})

    record = dict(collection_events[f"collection.{rule_id}.positive"])
    for index in range(threshold):
        event_record = {**record, "timestamp": 1_800_000_000 + index}
        event = Batch(
            agent_id="collection-correlation-fixture",
            hostname=f"collection-correlation-{rule_id}",
            events=[normalize_event(event_record)],
        ).events[0]
        batch = Batch(
            agent_id="collection-correlation-fixture",
            hostname=f"collection-correlation-{rule_id}",
            events=[event],
        )
        detection_engine.analyze(batch, event)

    assert [alert[3] for alert in saved] == [rule_id]


def test_staging_parent_rollup_fires_at_child_threshold(monkeypatch, collection_events):
    from app.services import detection_engine

    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})

    record = collection_events["collection.5510.positive"]
    for index in range(4):
        event_record = {**record, "timestamp": 1_800_000_000 + index}
        event = Batch(
            agent_id="staging-rollup-fixture",
            hostname="staging-rollup-lab",
            events=[normalize_event(event_record)],
        ).events[0]
        batch = Batch(
            agent_id="staging-rollup-fixture",
            hostname="staging-rollup-lab",
            events=[event],
        )
        detection_engine.analyze(batch, event)

    assert [alert[3] for alert in saved] == [5510, 5509]