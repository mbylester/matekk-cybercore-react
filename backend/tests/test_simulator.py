from collections import defaultdict, deque

from app.services import detection_engine, simulator


def test_simulated_events_identify_attacker_target_and_scenario():
    batch, scenario = simulator.build_simulated_batch(0, now=1_700_000_000)

    assert scenario == "SSH password guessing"
    assert batch.agent_id == "simulated-pc-06"
    assert batch.hostname == "PC-06"
    assert len(batch.events) == 5
    for event in batch.events:
        assert event.src_ip == "192.0.2.123"
        assert event.dst_ip == "172.16.20.3"
        assert "SIMULATION ONLY" in event.log
        assert "ATT&CK: T1110.001 - Password Guessing" in event.log
        assert "Target: PC-06 (172.16.20.3)" in event.log


def test_simulated_ssh_cycle_persists_events_and_triggers_detection(monkeypatch):
    saved_alerts = []
    saved_events = []
    touched_agents = []
    monkeypatch.setattr(
        simulator.database, "touch_agent", lambda *args: touched_agents.append(args)
    )
    monkeypatch.setattr(
        simulator.database, "save_ingested_events", saved_events.extend
    )
    monkeypatch.setattr(
        simulator.database, "save_alert", lambda *args: saved_alerts.append(args)
    )
    monkeypatch.setattr(
        detection_engine, "_hits", defaultdict(deque)
    )

    result = simulator.run_simulated_attack_cycle(0, now=1_700_000_000)

    assert result == {
        "scenario": "SSH password guessing",
        "events": 5,
        "alerts": 6,
        "target": "PC-06 (172.16.20.3)",
    }
    assert touched_agents == [("simulated-pc-06", "PC-06")]
    assert len(saved_events) == 5
    assert all(
        record["normalized_event"]["raw_event"]["simulation_only"]
        for record in saved_events
    )
    assert [alert[3] for alert in saved_alerts] == [1001, 1001, 1001, 1001, 1001, 1100]
    assert all(alert[6] == "192.0.2.123" for alert in saved_alerts)
    assert all("Target: PC-06 (172.16.20.3)" in alert[7] for alert in saved_alerts[:5])


def test_scenario_rotation_covers_multiple_rule_sources():
    ssh_batch, _ = simulator.build_simulated_batch(0, now=1_700_000_000)
    file_batch, file_scenario = simulator.build_simulated_batch(2, now=1_700_000_000)
    process_batch, process_scenario = simulator.build_simulated_batch(3, now=1_700_000_000)

    assert ssh_batch.events[0].source == "log"
    assert file_scenario == "Critical file changes"
    assert all(event.source == "fim" for event in file_batch.events)
    assert process_scenario == "Suspicious process behavior"
    assert all(event.source == "process" for event in process_batch.events)


def test_non_ssh_simulations_raise_rules_with_the_sample_source_ip(monkeypatch):
    saved_alerts = []
    monkeypatch.setattr(simulator.database, "touch_agent", lambda *_args: None)
    monkeypatch.setattr(simulator.database, "save_ingested_events", lambda _records: None)
    monkeypatch.setattr(
        simulator.database, "save_alert", lambda *args: saved_alerts.append(args)
    )
    monkeypatch.setattr(
        detection_engine, "_hits", defaultdict(deque)
    )

    for scenario_index in range(1, simulator.scenario_count()):
        saved_alerts.clear()
        result = simulator.run_simulated_attack_cycle(
            scenario_index, now=1_700_000_000 + scenario_index * 100
        )

        assert result["alerts"] > 0
        assert saved_alerts
        assert all(alert[6] == "192.0.2.123" for alert in saved_alerts)
