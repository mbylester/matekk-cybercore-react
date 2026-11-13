from types import SimpleNamespace

from app.services.correlation_engine import CorrelationEngine, load_correlation_rules


def _event(event_id: str, image: str = "C:\\Windows\\System32\\rundll32.exe"):
    return SimpleNamespace(
        event_id=event_id,
        fields={"Image": image},
        process_name=image,
        log=f"EventID={event_id}",
    )


def _sequence_rule():
    return {
        "id": 9201,
        "type": "sequence",
        "title": "Sequence",
        "description": "Correlate three rule matches.",
        "stages": [4101, 4102, 4305],
        "within_seconds": 600,
        "group_by": "hostname",
        "level": 13,
        "mitre": ["T1059.001"],
    }


def test_sequence_correlation_handles_late_events_once():
    engine = CorrelationEngine([_sequence_rule()], max_lateness_seconds=120)

    assert engine.observe_rule(4101, "host-a", 100, _event("one"), synthetic=False) == []
    assert engine.observe_rule(4305, "host-a", 300, _event("three"), synthetic=False) == []
    signals = engine.observe_rule(4102, "host-a", 200, _event("two"), synthetic=False)

    assert len(signals) == 1
    assert signals[0].rule_id == 9201
    assert "MatchedRuleIDs=4101,4102,4305" in signals[0].evidence
    assert "MatchedEvents=4101@100.0#one" in signals[0].evidence
    assert engine.observe_rule(4102, "host-a", 200, _event("two"), synthetic=False) == []


def test_sequence_ignores_events_past_lateness_bound():
    engine = CorrelationEngine([_sequence_rule()], max_lateness_seconds=120)
    engine.observe_rule(4101, "host-a", 100, _event("one"), synthetic=False)
    engine.observe_rule(4305, "host-a", 300, _event("three"), synthetic=False)

    assert engine.observe_rule(
        4102, "host-a", 179, _event("too-late"), synthetic=False
    ) == []


def test_correlation_state_is_separate_for_synthetic_events():
    engine = CorrelationEngine([_sequence_rule()])

    assert engine.observe_rule(4101, "host-a", 100, _event("one"), synthetic=True) == []
    assert engine.observe_rule(4102, "host-a", 110, _event("two"), synthetic=False) == []
    assert engine.observe_rule(4305, "host-a", 120, _event("three"), synthetic=False) == []
    assert engine.observe_rule(4305, "host-a", 120, _event("three"), synthetic=True) == []


def test_first_seen_and_state_caps_are_bounded():
    sequence = _sequence_rule()
    sequence["stages"] = [4302, 4303]
    first_seen = {
        "id": 9202,
        "type": "first_seen",
        "title": "First use",
        "description": "New image on a host.",
        "source_rule_ids": [4302],
        "field": "Image",
        "scope": "hostname",
        "level": 6,
        "mitre": ["T1218"],
    }
    engine = CorrelationEngine(
        [sequence, first_seen],
        max_host_states=1,
        max_events_per_host=2,
        max_first_seen_keys=1,
    )

    first = engine.observe_rule(4302, "host-a", 100, _event("one"), synthetic=False)
    assert len(first) == 1
    assert first[0].rule_id == 9202
    assert engine.observe_rule(4302, "host-a", 101, _event("two"), synthetic=False) == []
    engine.observe_rule(4302, "host-a", 102, _event("three"), synthetic=False)
    assert len(engine._observations[("host-a", False)]) == 2
    engine.observe_rule(4302, "host-b", 103, _event("four"), synthetic=False)
    assert list(engine._observations) == [("host-b", False)]
    assert len(engine._first_seen) == 1


def test_disabling_sequence_rule_discards_partial_state():
    engine = CorrelationEngine([_sequence_rule()])

    engine.observe_rule(
        4101, "host-a", 100, _event("one"), synthetic=False,
        active_rule_ids={9201},
    )
    engine.observe_rule(
        4102, "host-a", 110, _event("two"), synthetic=False,
        active_rule_ids=set(),
    )
    assert engine.observe_rule(
        4305, "host-a", 120, _event("three"), synthetic=False,
        active_rule_ids={9201},
    ) == []


def test_sequence_uses_tuned_window_override():
    rule = _sequence_rule()
    rule["within_seconds"] = 10
    engine = CorrelationEngine([rule])
    engine.observe_rule(4101, "host-a", 100, _event("one"), synthetic=False)
    engine.observe_rule(4102, "host-a", 111, _event("two"), synthetic=False)

    signals = engine.observe_rule(
        4305,
        "host-a",
        112,
        _event("three"),
        synthetic=False,
        window_overrides={9201: 20},
    )
    assert len(signals) == 1
    assert "WindowSeconds=20" in signals[0].evidence


def test_checked_in_correlation_rules_validate():
    rules = load_correlation_rules()
    assert {rule["id"] for rule in rules} == {
        9201,
        9202,
        9203,
        9204,
        9205,
        9206,
        9207,
        9208,
        9209,
        9210,
        9211,
        9212,
    }
    by_id = {rule["id"]: rule for rule in rules}
    for rid in (9203, 9204, 9205, 9206, 9207, 9208, 9209, 9210, 9211, 9212):
        assert by_id[rid]["within_seconds"] == 1200


def test_tier1_multi_tactic_sequence_9209_fires_within_window():
    engine = CorrelationEngine(load_correlation_rules())
    engine.observe_rule(5752, "WKSTN-09", 1000, _event("one"), synthetic=False)
    signals = engine.observe_rule(5754, "WKSTN-09", 1300, _event("two"), synthetic=False)
    assert [s.rule_id for s in signals] == [9209]
    assert "T1553.005" in signals[0].mitre
    assert "T1127" in signals[0].mitre
