from tools.detection_metrics import evaluate_records


def test_metrics_counts_true_false_positive_and_false_negative_by_host_day():
    events = [
        {"host": "host-a", "event_id": "4624", "timestamp": 1_800_000_000, "label": "attack"},
        {"host": "host-a", "event_id": "4625", "timestamp": 1_800_000_100, "label": "benign"},
        {"host": "host-b", "event_id": "1", "timestamp": 1_800_000_200, "label": "attack"},
    ]
    alerts = [
        {"hostname": "host-a", "event_id": "4624", "ts": 1_800_000_001},
        {"hostname": "host-a", "event_id": "4625", "ts": 1_800_000_101},
    ]

    result = evaluate_records(
        events, alerts, minimum_attack_events=1, minimum_benign_events=1
    )

    assert result["true_positives"] == 1
    assert result["false_positives"] == 1
    assert result["false_negatives"] == 1
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["false_positive_rate"] == 1
    assert result["validation_status"] == "metrics_available"
    assert list(result["false_positives_per_host_day"].values()) == [1, 0]


def test_metrics_excludes_synthetic_records_by_default():
    events = [
        {
            "host": "lab-host",
            "event_id": "4624",
            "timestamp": 1_800_000_000,
            "label": "attack",
            "synthetic": True,
        }
    ]
    alerts = [
        {
            "hostname": "lab-host",
            "event_id": "4624",
            "ts": 1_800_000_000,
            "synthetic": True,
        }
    ]

    result = evaluate_records(events, alerts)

    assert result["true_positives"] == 0
    assert result["labeled_attack_events"] == 0
    assert result["precision"] is None
    assert result["recall"] is None
    assert result["validation_status"] == "not_enough_data"
    assert "not enough data" in result["validation_message"]


def test_metrics_suppress_rates_until_both_labeled_classes_meet_minimum():
    events = [
        {"host": "lab-host", "event_id": "4625", "timestamp": 1_800_000_000, "label": "attack"},
        {"host": "lab-host", "event_id": "4625", "timestamp": 1_800_000_010, "label": "benign"},
    ]
    alerts = [{"hostname": "lab-host", "event_id": "4625", "ts": 1_800_000_000}]

    result = evaluate_records(events, alerts)

    assert result["true_positives"] == 1
    assert result["precision"] is None
    assert result["recall"] is None
    assert result["false_positive_rate"] is None
    assert result["validation_status"] == "not_enough_data"
    assert "attacks 1/10" in result["validation_message"]
