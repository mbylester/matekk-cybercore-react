<<<<<<< HEAD
from pathlib import Path
=======
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
>>>>>>> origin/bry
from types import SimpleNamespace

from app.services.correlation_engine import CorrelationEngine, load_correlation_rules


_CORRELATION_RULES_PATH = (
    Path(__file__).resolve().parents[1] / "app" / "rules" / "correlation_rules.yml"
)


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


def test_first_seen_and_sequence_history_are_stored_in_redis():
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
        max_events_per_host=2,
    )

    first = engine.observe_rule(4302, "host-a", 100, _event("one"), synthetic=False)
    assert len(first) == 1
    assert first[0].rule_id == 9202
    assert engine.observe_rule(4302, "host-a", 101, _event("two"), synthetic=False) == []
    engine.observe_rule(4302, "host-a", 102, _event("three"), synthetic=False)
    identity_a = ("host-a", False, (9201,))
    assert len(engine.state.entries("sequence", identity_a)) == 2
    engine.observe_rule(4302, "host-b", 103, _event("four"), synthetic=False)
    assert len(engine.state.entries("sequence", ("host-b", False, (9201,)))) == 1
    assert engine.state.state_usage()["first_seen_keys"] == 2


def test_two_correlation_workers_share_sequence_state_atomically(correlation_redis):
    worker_a = CorrelationEngine([_sequence_rule()], redis_client=correlation_redis)
    worker_b = CorrelationEngine([_sequence_rule()], redis_client=correlation_redis)
    worker_a.observe_rule(
        4101,
        "host-shared",
        100,
        _event("one"),
        synthetic=False,
        idempotency_token="message-1:0",
    )
    barrier = Barrier(2)

    def observe(engine, rule_id, timestamp, event_id, token):
        barrier.wait()
        return engine.observe_rule(
            rule_id,
            "host-shared",
            timestamp,
            _event(event_id),
            synthetic=False,
            idempotency_token=token,
        )

    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [
            workers.submit(
                observe, worker_a, 4102, 110, "two", "message-2:0"
            ),
            workers.submit(
                observe, worker_b, 4305, 120, "three", "message-3:0"
            ),
        ]
    signals = [signal for future in futures for signal in future.result()]

    assert [signal.rule_id for signal in signals] == [9201]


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
    rules = load_correlation_rules(_CORRELATION_RULES_PATH)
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
        9213,
        9214,
        9216,
        9217,
        9218,
        9219,
        9220,
        9221,
        9222,
        9223,
        9224,
        9225,
        9226,
        9227,
        9228,
        9229,
        9230,
        9231,
        9232,
        9233,
        9234,
        9235,
        9236,
        9237,
        9238,
        9239,
        9240,
        9241,
        9242,
        9243,
        9244,
    }
    by_id = {rule["id"]: rule for rule in rules}
    for rid in (9203, 9204, 9205, 9206, 9207, 9208, 9209, 9210, 9211, 9212, 9213, 9214, 9216, 9217, 9218, 9219, 9220, 9221, 9222, 9223, 9224, 9225, 9226, 9227, 9228, 9229, 9230, 9231, 9232, 9233, 9234, 9235, 9236, 9237):
        assert by_id[rid]["within_seconds"] == 1200


def test_tier1_multi_tactic_sequence_9209_fires_within_window():
    engine = CorrelationEngine(load_correlation_rules())
    engine.observe_rule(5752, "WKSTN-09", 1000, _event("one"), synthetic=False)
    signals = engine.observe_rule(5754, "WKSTN-09", 1300, _event("two"), synthetic=False)
    assert [s.rule_id for s in signals] == [9209]
    assert "T1553.005" in signals[0].mitre
    assert "T1127" in signals[0].mitre


def test_exfil_and_token_sequences_9213_9214_and_heartbeat_watchdog():
    engine = CorrelationEngine(load_correlation_rules())
    engine.observe_rule(5770, "WKSTN-10", 1000, _event("zip"), synthetic=False)
    signals_9213 = engine.observe_rule(5771, "WKSTN-10", 1100, _event("net"), synthetic=False)
    assert [s.rule_id for s in signals_9213] == [9213]
    assert signals_9213[0].mitre == ("T1560.002", "T1041")

    engine.observe_rule(5769, "WKSTN-11", 2000, _event("tok"), synthetic=False)
    signals_9214 = engine.observe_rule(5753, "WKSTN-11", 2150, _event("lol"), synthetic=False)
    assert [s.rule_id for s in signals_9214] == [9214]
    assert signals_9214[0].mitre == ("T1134.003", "T1202")

    engine.record_telemetry("WKSTN-12", 1000.0)
    assert engine.check_heartbeat("WKSTN-12", 1600.0) is None
    assert engine.check_heartbeat("WKSTN-12", 1650.0) is not None
    assert engine.check_heartbeat("WKSTN-12", 1700.0) is None
    engine.record_telemetry("WKSTN-12", 1710.0)
    assert engine.check_heartbeat("WKSTN-12", 2350.0) is None
    assert engine.check_heartbeat("WKSTN-12", 2400.0) is not None


def test_collection_read_then_stage_sequences_9224_9225_9226():
    engine = CorrelationEngine(load_correlation_rules(_CORRELATION_RULES_PATH))
    engine.observe_rule(5501, "WKSTN-13", 1000, _event("4663"), synthetic=False)
    signals_9224 = engine.observe_rule(5510, "WKSTN-13", 1080, _event("sysmon11"), synthetic=False)
    assert [s.rule_id for s in signals_9224] == [9224]
    assert signals_9224[0].mitre == ("T1005", "T1074.001")

    engine.observe_rule(5502, "WKSTN-14", 2000, _event("usb"), synthetic=False)
    signals_9225 = engine.observe_rule(5510, "WKSTN-14", 2100, _event("stage"), synthetic=False)
    assert [s.rule_id for s in signals_9225] == [9225]
    assert signals_9225[0].mitre == ("T1025", "T1074")

    engine.observe_rule(5503, "WKSTN-15", 3000, _event("5145"), synthetic=False)
    signals_9226 = engine.observe_rule(5510, "WKSTN-15", 3120, _event("stage"), synthetic=False)
    assert [s.rule_id for s in signals_9226] == [9226]
    assert signals_9226[0].mitre == ("T1039", "T1074.001")

    engine.observe_rule(5867, "WKSTN-16", 4000, _event("hook"), synthetic=False)
    signals_9227 = engine.observe_rule(5510, "WKSTN-16", 4120, _event("stage"), synthetic=False)
    assert [s.rule_id for s in signals_9227] == [9227]
    assert signals_9227[0].mitre == ("T1056.001", "T1074.001")

    engine.observe_rule(5870, "WKSTN-17", 5000, _event("credhook"), synthetic=False)
    signals_9228 = engine.observe_rule(5771, "WKSTN-17", 5120, _event("exfil"), synthetic=False)
    assert [s.rule_id for s in signals_9228] == [9228]
    assert signals_9228[0].mitre == ("T1056.004", "T1041")

    engine.observe_rule(5871, "WKSTN-18", 6000, _event("cookie"), synthetic=False)
    signals_9229 = engine.observe_rule(5771, "WKSTN-18", 6120, _event("exfil"), synthetic=False)
    assert [s.rule_id for s in signals_9229] == [9229]
    assert signals_9229[0].mitre == ("T1539", "T1041")

    engine.observe_rule(5923, "WKSTN-19", 7000, _event("yara"), synthetic=False)
    signals_9230 = engine.observe_rule(5771, "WKSTN-19", 7120, _event("exfil"), synthetic=False)
    assert [s.rule_id for s in signals_9230] == [9230]
    assert signals_9230[0].mitre == ("T1027.002", "T1041")

    engine.observe_rule(5941, "EDGE-01", 8000, _event("sweep"), synthetic=False)
    signals_9231 = engine.observe_rule(5877, "EDGE-01", 8120, _event("exploit"), synthetic=False)
    assert [s.rule_id for s in signals_9231] == [9231]
    assert signals_9231[0].mitre == ("T1590.005", "T1210")

    engine.observe_rule(5934, "MAIL-01", 9000, _event("ct_cert"), synthetic=False)
    signals_9232 = engine.observe_rule(5943, "MAIL-01", 9120, _event("phish"), synthetic=False)
    assert [s.rule_id for s in signals_9232] == [9232]
    assert signals_9232[0].mitre == ("T1596.003", "T1598.001")

    engine.observe_rule(5957, "UBUNTU-01", 10000, _event("priv_ctr"), synthetic=False)
    signals_9233 = engine.observe_rule(5962, "UBUNTU-01", 10120, _event("exec_ctr"), synthetic=False)
    assert [s.rule_id for s in signals_9233] == [9233]
    assert signals_9233[0].mitre == ("T1610", "T1609")

    engine.observe_rule(5972, "NDR-01", 11000, _event("knock"), synthetic=False)
    signals_9234 = engine.observe_rule(5975, "NDR-01", 11120, _event("tls_c2"), synthetic=False)
    assert [s.rule_id for s in signals_9234] == [9234]
    assert signals_9234[0].mitre == ("T1205.001", "T1573")

    engine.observe_rule(5994, "WKSTN-20", 12000, _event("stage_rem"), synthetic=False)
    signals_9235 = engine.observe_rule(5982, "WKSTN-20", 12120, _event("chunk_exfil"), synthetic=False)
    assert [s.rule_id for s in signals_9235] == [9235]
    assert signals_9235[0].mitre == ("T1074.002", "T1030")

    engine.observe_rule(6117, "WKSTN-21", 13000, _event("driveby"), synthetic=False)
    signals_9236 = engine.observe_rule(6100, "WKSTN-21", 13120, _event("hijack"), synthetic=False)
    assert [s.rule_id for s in signals_9236] == [9236]
    assert signals_9236[0].mitre == ("T1189", "T1185")

    engine.observe_rule(6030, "WAF-01", 14000, _event("tls_inj"), synthetic=False)
    signals_9237 = engine.observe_rule(6035, "WAF-01", 14120, _event("waf_tamper"), synthetic=False)
    assert [s.rule_id for s in signals_9237] == [9237]
    assert signals_9237[0].mitre == ("T1659", "T1565.003")

    engine.observe_rule(6043, "CLOUD-01", 15000, _event("cloud_key"), synthetic=False)
    signals_9238 = engine.observe_rule(6048, "CLOUD-01", 15120, _event("cloud_cmd"), synthetic=False)
    assert [s.rule_id for s in signals_9238] == [9238]
    assert signals_9238[0].mitre == ("T1098.001", "T1651")

    engine.observe_rule(6057, "CLOUD-02", 16000, _event("snap"), synthetic=False)
    signals_9239 = engine.observe_rule(6058, "CLOUD-02", 16120, _event("run_inst"), synthetic=False)
    assert [s.rule_id for s in signals_9239] == [9239]
    assert signals_9239[0].mitre == ("T1578.001", "T1578.002")

    engine.observe_rule(6070, "RTR-01", 17000, _event("cli"), synthetic=False)
    signals_9240 = engine.observe_rule(6074, "RTR-01", 17120, _event("cfg_dump"), synthetic=False)
    assert [s.rule_id for s in signals_9240] == [9240]
    assert signals_9240[0].mitre == ("T1059.008", "T1602.002")

    engine.observe_rule(6093, "BUILD-01", 18000, _event("dep"), synthetic=False)
    signals_9241 = engine.observe_rule(6089, "BUILD-01", 18120, _event("img"), synthetic=False)
    assert [s.rule_id for s in signals_9241] == [9241]
    assert signals_9241[0].mitre == ("T1195.001", "T1601")

    engine.observe_rule(6183, "MAC-01", 19000, _event("gk"), synthetic=False)
    signals_9242 = engine.observe_rule(6176, "MAC-01", 19120, _event("la"), synthetic=False)
    assert [s.rule_id for s in signals_9242] == [9242]
    assert signals_9242[0].mitre == ("T1553.001", "T1543.001")

    engine.observe_rule(6192, "CTI-01", 20000, _event("vps"), synthetic=False)
    signals_9243 = engine.observe_rule(6145, "CTI-01", 20120, _event("mal"), synthetic=False)
    assert [s.rule_id for s in signals_9243] == [9243]
    assert signals_9243[0].mitre == ("T1583.003", "T1588.001")

    engine.observe_rule(6172, "VOIP-01", 21000, _event("vish_info"), synthetic=False)
    signals_9244 = engine.observe_rule(6171, "VOIP-01", 21120, _event("vish_ia"), synthetic=False)
    assert [s.rule_id for s in signals_9244] == [9244]
    assert signals_9244[0].mitre == ("T1598.004", "T1566.004")
