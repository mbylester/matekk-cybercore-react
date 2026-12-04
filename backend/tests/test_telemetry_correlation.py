from app.services.telemetry_correlation import (
    WINDOW_SECONDS,
    build_correlation_coverage,
    correlate_web_alert,
    correlation_query,
    matching_process_guids,
)


PROCESS_GUID = "{11111111-1111-1111-1111-111111111111}"


def _web_alert(source_ip="192.0.2.25"):
    return {
        "id": 501,
        "agent_id": "agent-web",
        "hostname": "LAB-WEB-01",
        "ts": "2026-12-04T10:00:00Z",
        "source_ip": source_ip,
        "matched_events": [
            {
                "source_type": "web_server",
                "source_ip": source_ip,
                "event_time": "2026-12-04T10:00:00Z",
            }
        ],
        "matched_fields": {"URL": "/search"},
    }


def _sysmon_event(event_id, timestamp, fields, record_id):
    return {
        "id": record_id,
        "event_time": timestamp,
        "source_type": "process" if event_id == "1" else "log",
        "normalized_event": {
            "event_id": event_id,
            "fields": {"EventID": event_id, **fields},
        },
    }


def test_correlates_web_request_to_sysmon_network_and_process_guid():
    alert = _web_alert()
    network = _sysmon_event(
        "3",
        "2026-12-04T10:00:06Z",
        {
            "SourceIp": "192.0.2.25",
            "DestinationIp": "192.0.2.80",
            "DestinationPort": "8080",
            "ProcessGuid": PROCESS_GUID,
            "ProcessId": "1234",
            "Image": "C:\\Tools\\python.exe",
        },
        9001,
    )
    process = _sysmon_event(
        "1",
        "2026-12-04T09:59:58Z",
        {
            "ProcessGuid": PROCESS_GUID.lower(),
            "ProcessId": "1234",
            "Image": "C:\\Tools\\python.exe",
            "CommandLine": "python.exe lab_client.py",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
        },
        8999,
    )

    query = correlation_query(alert)
    assert query["agent_id"] == "agent-web"
    assert query["hostname"] == "LAB-WEB-01"
    assert query["start_time"].timestamp() == query["timestamp"] - WINDOW_SECONDS
    assert matching_process_guids(alert, [network]) == [PROCESS_GUID.strip("{}").casefold()]

    result = correlate_web_alert(alert, [network], [process])

    assert result["status"] == "matched"
    assert result["matches"][0]["strength"] == "network_and_process"
    assert result["matches"][0]["delta_seconds"] == 6
    assert result["matches"][0]["network_event"]["destination_port"] == "8080"
    assert result["matches"][0]["process_event"]["command_line"] == "python.exe lab_client.py"
    assert "not proof" in result["message"]


def test_does_not_match_different_client_ip_or_out_of_window_sysmon_event():
    alert = _web_alert()
    different_ip = _sysmon_event(
        "3",
        "2026-12-04T10:00:01Z",
        {"SourceIp": "192.0.2.26", "ProcessGuid": PROCESS_GUID},
        9002,
    )
    too_old = _sysmon_event(
        "3",
        "2026-12-04T09:59:29Z",
        {"SourceIp": "192.0.2.25", "ProcessGuid": PROCESS_GUID},
        9003,
    )

    result = correlate_web_alert(alert, [different_ip, too_old])

    assert result["status"] == "no_match"
    assert result["matches"] == []


def test_reports_unavailable_or_insufficient_web_evidence_explicitly():
    unrelated = correlate_web_alert({"matched_events": []}, [])
    missing_ip = correlate_web_alert(_web_alert(source_ip=None), [])
    missing_endpoint = correlate_web_alert(
        {**_web_alert(), "agent_id": None, "hostname": None},
        [],
    )

    assert unrelated["status"] == "not_applicable"
    assert missing_ip["status"] == "insufficient_data"
    assert missing_endpoint["status"] == "insufficient_data"


def test_summarizes_endpoint_telemetry_and_only_counts_strict_web_matches():
    alert = _web_alert()
    unmatched_alert = {
        **_web_alert(source_ip="192.0.2.26"),
        "id": 502,
    }
    network = _sysmon_event(
        "3",
        "2026-12-04T10:00:06Z",
        {"SourceIp": "192.0.2.25", "ProcessGuid": PROCESS_GUID},
        9001,
    )
    process = _sysmon_event(
        "1",
        "2026-12-04T09:59:58Z",
        {"ProcessGuid": PROCESS_GUID, "Image": "C:\\Tools\\python.exe"},
        8999,
    )
    events = [
        {**network, "agent_id": "agent-web", "hostname": "LAB-WEB-01"},
        {**process, "agent_id": "agent-web", "hostname": "LAB-WEB-01"},
    ]

    result = build_correlation_coverage(
        [
            {"agent_id": "agent-web", "hostname": "LAB-WEB-01", "status": "active"},
            {"agent_id": "agent-idle", "hostname": "LAB-IDLE-01", "status": "disconnected"},
        ],
        events,
        [alert, unmatched_alert],
        generated_at="2026-12-04T10:01:00Z",
    )

    web_endpoint = next(row for row in result["endpoints"] if row["hostname"] == "LAB-WEB-01")
    idle_endpoint = next(row for row in result["endpoints"] if row["hostname"] == "LAB-IDLE-01")
    assert web_endpoint["sysmon_network_events"] == 1
    assert web_endpoint["sysmon_process_events"] == 1
    assert web_endpoint["web_alerts"] == 2
    assert web_endpoint["eligible_web_alerts"] == 2
    assert web_endpoint["correlated_web_alerts"] == 1
    assert web_endpoint["process_correlated_web_alerts"] == 1
    assert web_endpoint["correlation_rate_percent"] == 50.0
    assert idle_endpoint["sysmon_network_events"] == 0
    assert idle_endpoint["correlation_rate_percent"] is None
    assert result["sample"]["truncated"] is False
