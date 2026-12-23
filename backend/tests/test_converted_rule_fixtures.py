"""Replay the attack and benign samples of every converted rule through the engine."""
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.rules.rule import RULES
from app.services import detection_engine

ROOT = Path(__file__).resolve().parents[1]
START = 1_800_000_000
_yaml = YAML(typ="safe")


def _events(name):
    return _yaml.load(ROOT / "tests/fixtures" / name)["events"]


SCENARIOS = _events("converted_events.yml")
SINGLE_EVENTS = {**_events("phase3_events.yml"), **_events("collection_events.yml")}
CONVERTED = {
    rule["rule_id"]: rule
    for rule in (
        _yaml.load(path)
        for path in sorted((ROOT / "app/rules/sigma_converted").rglob("*.yml"))
    )
}
SAMPLES = [
    (rule_id, kind)
    for rule_id in sorted(CONVERTED)
    for kind in ("positive", "negative")
]


def _with_sources(rule):
    """Return a rule and the rules that feed it, which must be on for it to fire."""
    runtime = rule["runtime"]
    sources = {*runtime.get("stages", ()), *runtime.get("source_rule_ids", ())}
    if runtime["type"] == "count_group":
        sources |= {item["id"] for item in RULES if item.get("group") == runtime["group"]}
    return frozenset({rule["rule_id"], *sources})


def _records(scenario):
    for item in scenario["records"]:
        record = dict(item)
        after = record.pop("after", 0)
        reference = record.pop("use", None)
        if reference:
            record = {**SINGLE_EVENTS[reference], **record}
        yield {**record, "timestamp": START + after, "synthetic": True}


@pytest.fixture
def replay(monkeypatch, correlation_redis):
    def run(rule, kind, enabled):
        scenario = SCENARIOS[rule["test_events"][kind]]
        engine = detection_engine.correlation_engine
        engine.reset()
        if "heartbeats" in scenario:
            engine.record_telemetry("host-1", START)
            signals = [
                engine.check_heartbeat("host-1", START + offset)
                for offset in scenario["heartbeats"]
            ]
            return [signal.rule_id for signal in signals if signal]
        indicators = {item["value"]: item for item in scenario.get("indicators", ())}
        monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_: False)
        monkeypatch.setattr(
            detection_engine,
            "match_event_indicators",
            lambda event: [indicators[event.src_ip]] if event.src_ip in indicators else [],
        )
        monkeypatch.setattr(
            detection_engine.rule_repository, "get_states", lambda *_: {}
        )
        monkeypatch.setattr(
            detection_engine.rule_repository, "enabled_rule_ids", lambda *_: enabled
        )
        fired = []
        for index, record in enumerate(_records(scenario)):
            event = normalize_event(record, hostname="host-1", raw_event=record)
            batch = Batch(agent_id="agent-1", hostname="host-1", events=[event])
            detection_engine.analyze(
                batch,
                batch.events[0],
                alert_sink=lambda *args, **_: fired.append(args[3]),
                idempotency_key=str(index),
            )
        return fired

    return run


@pytest.mark.parametrize(("rule_id", "kind"), SAMPLES)
def test_converted_rule_fires_only_on_its_attack_sample(replay, rule_id, kind):
    rule = CONVERTED[rule_id]

    fired = replay(rule, kind, _with_sources(rule))

    assert (rule_id in fired) is (kind == "positive"), fired
