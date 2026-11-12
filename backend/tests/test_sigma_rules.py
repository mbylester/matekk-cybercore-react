from pathlib import Path

import pytest

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch, FimEvent
from app.rules.sigma_loader import (
    SigmaRuleError,
    compile_sigma_rule,
    event_field_value,
    load_sigma_rules,
    normalized_field_name,
)
from app.services import detection_engine


@pytest.fixture(autouse=True)
def clear_correlation_state():
    detection_engine._hits.clear()
    detection_engine._windows_logon_failures.clear()
    detection_engine._sigma_hits.clear()
    detection_engine._sigma_distinct_hits.clear()
    detection_engine._hit_watermarks.clear()
    detection_engine._windows_logon_watermarks.clear()
    detection_engine._sigma_watermarks.clear()
    detection_engine._sigma_distinct_watermarks.clear()
    detection_engine.correlation_engine.reset()
    yield
    detection_engine._hits.clear()
    detection_engine._windows_logon_failures.clear()
    detection_engine._sigma_hits.clear()
    detection_engine._sigma_distinct_hits.clear()
    detection_engine._hit_watermarks.clear()
    detection_engine._windows_logon_watermarks.clear()
    detection_engine._sigma_watermarks.clear()
    detection_engine._sigma_distinct_watermarks.clear()
    detection_engine.correlation_engine.reset()


def _analyze(monkeypatch, record, hostname="workstation-01"):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    record.setdefault("synthetic", True)
    event = normalize_event(record)
    batch = Batch(agent_id="endpoint-01", hostname=hostname, events=[event])
    return detection_engine.analyze(batch, batch.events[0]), saved


def _process_event(image, command_line, *, parent_image=r"C:\Windows\explorer.exe"):
    return {
        "EventID": 4688,
        "Channel": "Security",
        "timestamp": 1_800_000_000,
        "EventData": {
            "NewProcessName": image,
            "CommandLine": command_line,
            "ParentProcessName": parent_image,
            "SubjectUserName": "LAB\\analyst",
        },
        "Message": "A new process has been created.",
    }


def test_curated_sigma_rules_load_and_replace_migrated_rule_ids():
    rules = load_sigma_rules()
    rules_by_id = {rule["id"]: rule for rule in rules}

    assert {4101, 4201, 4202, 4301, 4302, 4303, 4304, 4305, 4306} <= set(
        rules_by_id
    )
    assert len(rules) == len(rules_by_id)
    assert rules_by_id[4101]["metadata"]["mitre"]["id"] == "T1059"
    assert rules_by_id[4201]["metadata"]["mitre"]["id"] == "T1136.001"
    assert rules_by_id[4301]["metadata"]["required_fields"] == [
        "EventID",
        "Image",
        "CommandLine",
        "User",
    ]


def test_encoded_powershell_alerts_and_approved_admin_powershell_lookalike_does_not(
    monkeypatch,
):
    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -EncodedCommand QUJDRA==",
        ),
    )
    assert count == 1
    assert saved[0][3:6] == (4301, 10, "Encoded or hidden PowerShell process")
    assert "CommandLine=powershell.exe -EncodedCommand QUJDRA==" in saved[0][7]
    assert "MITRE=T1059.001" in saved[0][7]

    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoProfile -File C:\\Admin\\maintenance.ps1",
        ),
    )
    assert count == 0
    assert saved == []


def test_sam_access_rule_ignores_docker_and_benign_registry_queries():
    rule = next(rule for rule in load_sigma_rules() if rule["id"] == 5009)
    docker_event = Batch(
        agent_id="endpoint-01",
        hostname="workstation-01",
        events=[
            normalize_event(
                _process_event(
                    r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
                    "docker.exe compose exec --label access=SAM api",
                )
            )
        ],
    ).events[0]
    benign_registry_event = Batch(
        agent_id="endpoint-01",
        hostname="workstation-01",
        events=[
            normalize_event(
                _process_event(
                    r"C:\Windows\System32\reg.exe",
                    r"reg.exe query HKLM\Software",
                )
            )
        ],
    ).events[0]

    assert rule["matcher"](docker_event) is False
    assert rule["matcher"](benign_registry_event) is False


def test_lolbin_matching_requires_expected_image_and_arguments(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Windows\System32\certutil.exe",
            "certutil.exe -urlcache -split -f https://example.invalid/file",
        ),
    )
    assert count == 2
    assert saved[0][3] == 4302
    assert saved[1][3] == 9202
    assert "Image=C:\\Windows\\System32\\certutil.exe" in saved[0][7]

    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Windows\System32\certutil.exe",
            "certutil.exe -hashfile C:\\Program Files\\app\\installer.exe SHA256",
        ),
    )
    assert count == 0
    assert saved == []


def test_office_updater_and_unusual_word_in_non_office_command_are_benign(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Program Files\Microsoft Office\root\Office16\OfficeClickToRun.exe",
            "OfficeClickToRun.exe /update",
            parent_image=(
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
            ),
        ),
    )
    assert count == 0
    assert saved == []

    count, saved = _analyze(
        monkeypatch,
        _process_event(
            r"C:\Windows\System32\notepad.exe",
            "notepad.exe C:\\Lab\\powershell-notes.txt",
        ),
    )
    assert count == 0
    assert saved == []


def test_lsass_process_access_requires_target_and_selected_access_mask(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 10,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "timestamp": 1_800_000_000,
            "EventData": {
                "SourceImage": r"C:\Program Files\Lab\inspector.exe",
                "TargetImage": r"C:\Windows\System32\lsass.exe",
                "GrantedAccess": "0x1010",
                "CallTrace": "sampled trace",
                "User": "LAB\\analyst",
            },
            "Message": "Process accessed.",
        },
    )
    assert count == 1
    assert saved[0][3] == 4303
    assert "TargetImage=C:\\Windows\\System32\\lsass.exe" in saved[0][7]
    assert "GrantedAccess=0x1010" in saved[0][7]

    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 10,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventData": {
                "SourceImage": r"C:\Program Files\Security\scanner.exe",
                "TargetImage": r"C:\Windows\System32\notepad.exe",
                "GrantedAccess": "0x1010",
            },
            "Message": "Process accessed.",
        },
    )
    assert count == 0
    assert saved == []


@pytest.mark.parametrize(
    ("event_id", "channel", "event_data", "rule_id"),
    [
        ("7045", "System", {"ServiceName": "LabAgent"}, 4304),
        ("4698", "Security", {"TaskName": "\\Lab\\Maintenance"}, 4305),
        ("1102", "Security", {"SubjectUserName": "LAB\\admin"}, 4306),
    ],
)
def test_persistence_and_log_clear_events_alert_with_structured_evidence(
    monkeypatch, event_id, channel, event_data, rule_id
):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": event_id,
            "Channel": channel,
            "timestamp": 1_800_000_000,
            "EventData": event_data,
            "Message": "Sanitized Windows event.",
        },
    )
    assert count == 1
    assert saved[0][3] == rule_id
    assert f"EventID={event_id}" in saved[0][7]
    assert f"Channel={channel}" in saved[0][7]


@pytest.mark.parametrize(
    ("event_id", "channel", "event_data"),
    [
        (4738, "Security", {"TargetUserName": "lab-user"}),
        (7046, "System", {"ServiceName": "LabAgent"}),
        (4702, "Security", {"TaskName": "\\Lab\\Maintenance"}),
        (1101, "Security", {"SubjectUserName": "LAB\\admin"}),
    ],
)
def test_account_persistence_and_audit_rules_reject_other_event_ids(
    monkeypatch, event_id, channel, event_data
):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": event_id,
            "Channel": channel,
            "EventData": event_data,
            "Message": "Sanitized nearby Windows event.",
        },
    )

    assert count == 0
    assert saved == []


def test_benign_installer_service_event_is_reported_as_reviewable_change(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 7045,
            "Channel": "System",
            "EventData": {
                "ServiceName": "ApprovedUpdater",
                "ImagePath": r"C:\Program Files\Vendor\updater-service.exe",
                "AccountName": "LocalSystem",
            },
            "Message": "A service was installed by approved software.",
        },
    )

    # Rule 4304 flags a service installation, not maliciousness; benign installs
    # remain reviewable alerts until allowlisting/tuning is implemented.
    assert count == 1
    assert saved[0][3] == 4304


def test_sigma_count_correlation_uses_field_host_and_time_window(monkeypatch):
    definition = {
        "title": "Repeated failed logons",
        "rule_id": 9901,
        "description": "Test correlation rule.",
        "level": "medium",
        "logsource": {
            "product": "windows",
            "service": "security",
            "category": "authentication",
        },
        "detection": {
            "selection": {"EventID": "4625"},
            "condition": "selection",
        },
        "correlation": {"field": "IpAddress", "count": 2, "timeframe": "60s"},
        "mitre": {"id": "T1110.001", "name": "Password Guessing"},
        "required_fields": ["EventID", "IpAddress", "TargetUserName", "LogonType"],
        "severity_rationale": "Review repeated failures.",
        "benign_explanations": ["Mistyped passwords."],
        "tuning": ["Set threshold from baseline."],
    }
    test_rule = compile_sigma_rule(definition, Path("correlation-test.yml"))
    monkeypatch.setattr(detection_engine, "RULES", [test_rule])

    first, first_alerts = _analyze(
        monkeypatch,
        {
            "EventID": 4625,
            "Channel": "Security",
            "timestamp": 1_800_000_000,
            "EventData": {
                "IpAddress": "192.0.2.55",
                "TargetUserName": "lab-user",
                "LogonType": "3",
            },
            "Message": "Logon failure.",
        },
    )
    count, alerts = _analyze(
        monkeypatch,
        {
            "EventID": 4625,
            "Channel": "Security",
            "timestamp": 1_800_000_010,
            "synthetic": False,
            "EventData": {"IpAddress": "192.0.2.55"},
            "Message": "Operational event must not join synthetic state.",
        },
    )
    assert count == 0
    assert alerts == []

    count, alerts = _analyze(
        monkeypatch,
        {
            "EventID": 4625,
            "Channel": "Security",
            "timestamp": 1_800_000_020,
            "EventData": {"IpAddress": "192.0.2.55"},
            "Message": "Different host must not join correlation state.",
        },
        hostname="workstation-02",
    )
    assert count == 0
    assert alerts == []

    second, second_alerts = _analyze(
        monkeypatch,
        {
            "EventID": 4625,
            "Channel": "Security",
            "timestamp": 1_800_000_030,
            "EventData": {
                "IpAddress": "192.0.2.55",
                "TargetUserName": "lab-user",
                "LogonType": "3",
            },
            "Message": "Logon failure.",
        },
    )

    assert first == 0
    assert first_alerts == []
    assert second == 1
    assert second_alerts[0][3] == 9901
    assert "CorrelationField=IpAddress" in second_alerts[0][7]
    assert "CorrelationValue=192.0.2.55" in second_alerts[0][7]
    assert "Count=2" in second_alerts[0][7]


def test_recon_404_sigma_rule_correlates_synthetic_web_events(monkeypatch):
    for index in range(8):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "web_server",
                "platform": "generic",
                "source_ip": "198.51.100.24",
                "url": f"/missing-{index}",
                "status_code": 404,
                "timestamp": 1_800_000_000 + index,
                "Message": f"GET /missing-{index}",
            },
            hostname="public-web-01",
        )
        assert count == 0
        assert saved == []

    count, saved = _analyze(
        monkeypatch,
        {
            "source_type": "web_server",
            "platform": "generic",
            "source_ip": "198.51.100.24",
            "url": "/missing-8",
            "status_code": 404,
            "timestamp": 1_800_000_008,
            "Message": "GET /missing-8",
        },
        hostname="public-web-01",
    )
    assert count == 1
    assert saved[0][3] == 5202
    assert "CorrelationValue=198.51.100.24" in saved[0][7]
    assert "Count=9" in saved[0][7]


def test_rule_5203_dns_high_volume_positive(monkeypatch):
    alerts = []
    for index in range(13):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "dns",
                "platform": "generic",
                "timestamp": 1_800_100_000 + index,
                "EventData": {
                    "SourceIp": "198.51.100.24",
                    "DNSQuery": f"host-{index}.example.org",
                },
                "Message": f"DNS query host-{index}.example.org",
            },
            hostname="dns-test-01",
        )
        alerts.extend(saved)
        if index < 11:
            assert count == 0
            assert saved == []
        elif index == 11:
            assert count == 1
            assert saved[0][3] == 5203
            assert "CorrelationValue=198.51.100.24" in saved[0][7]
            assert "Count=12" in saved[0][7]
        else:
            assert count == 0
            assert saved == []
    assert len(alerts) == 1


def test_rule_5203_dns_high_volume_negative(monkeypatch):
    alerts = []
    for index in range(11):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "dns",
                "platform": "generic",
                "timestamp": 1_800_200_000 + index,
                "EventData": {
                    "SourceIp": "198.51.100.24",
                    "DNSQuery": f"host-{index}.example.org",
                },
                "Message": f"DNS query host-{index}.example.org",
            },
            hostname="dns-test-01",
        )
        alerts.extend(saved)
        assert count == 0
        assert saved == []
    assert alerts == []


@pytest.mark.parametrize(
    ("rule_id", "url", "threshold"),
    [
        (5206, "/server-info", 4),
        (5207, "/employees", 5),
        (5208, "/locations", 5),
    ],
)
def test_recon_partial_information_rules_correlate_web_events(
    monkeypatch, rule_id, url, threshold
):
    for index in range(threshold):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "web_server",
                "platform": "generic",
                "source_ip": "198.51.100.50",
                "url": url,
                "status_code": 200,
                "timestamp": 1_800_000_100 + index,
                "Message": f"GET {url}",
            },
            hostname="public-web-02",
        )

    assert count == 1
    assert saved[0][3] == rule_id
    assert f"Count={threshold}" in saved[0][7]


def test_recon_ip_block_rule_counts_distinct_destinations(monkeypatch):
    destinations = [f"203.0.113.{index}" for index in range(1, 9)]
    destinations += [destinations[0], "203.0.113.9"]
    for index, destination in enumerate(destinations):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "firewall",
                "platform": "generic",
                "source_ip": "198.51.100.24",
                "destination_ip": destination,
                "destination_port": 443,
                "direction": "RECEIVE",
                "timestamp": 1_800_000_200 + index,
                "Message": f"Firewall connection to {destination}:443",
            },
            hostname="edge-firewall-01",
        )

    assert count == 1
    assert saved[0][3] == 5209
    assert "DistinctField=DestinationIp" in saved[0][7]
    assert "DistinctCount=9" in saved[0][7]


def test_recon_ip_block_rule_ignores_outbound_connections(monkeypatch):
    for index in range(9):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "firewall",
                "platform": "generic",
                "source_ip": "192.0.2.91",
                "destination_ip": f"203.0.113.{index + 1}",
                "destination_port": 443,
                "direction": "SEND",
                "timestamp": 1_800_000_250 + index,
                "Message": "Outbound firewall connection.",
            },
            hostname="windows-host-01",
        )

    assert count == 0
    assert saved == []


def test_recon_port_sweep_rule_counts_distinct_destination_ports(monkeypatch):
    ports = [22, 23, 25, 53, 80]
    for index, port in enumerate(ports):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "firewall",
                "platform": "generic",
                "source_ip": "192.0.2.91",
                "destination_ip": "192.0.2.10",
                "destination_port": port,
                "direction": "RECEIVE",
                "timestamp": 1_800_000_300 + index,
                "Message": f"Firewall connection to 192.0.2.10:{port}",
            },
            hostname="windows-host-01",
        )

    assert count == 1
    assert saved[0][3] == 5210
    assert "DistinctField=DestinationPort" in saved[0][7]
    assert "DistinctCount=5" in saved[0][7]


def test_recon_port_sweep_rule_ignores_loopback_source(monkeypatch):
    for index, port in enumerate([22, 23, 25, 53, 80]):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "firewall",
                "platform": "generic",
                "source_ip": "127.0.0.1",
                "destination_ip": "127.0.0.1",
                "destination_port": port,
                "direction": "RECEIVE",
                "timestamp": 1_800_000_350 + index,
                "Message": "Loopback firewall connection.",
            },
            hostname="windows-host-01",
        )

    assert count == 0
    assert saved == []


def test_recon_port_sweep_rule_ignores_outbound_connections(monkeypatch):
    for index, port in enumerate([22, 23, 25, 53, 80]):
        count, saved = _analyze(
            monkeypatch,
            {
                "source_type": "firewall",
                "platform": "generic",
                "source_ip": "192.0.2.91",
                "destination_ip": "192.0.2.10",
                "destination_port": port,
                "direction": "SEND",
                "timestamp": 1_800_000_400 + index,
                "Message": f"Firewall outbound connection to 192.0.2.10:{port}",
            },
            hostname="windows-host-01",
        )

    assert count == 0
    assert saved == []


def test_sigma_subset_rejects_unsupported_condition_syntax():
    definition = {
        "title": "Unsupported condition",
        "rule_id": 9902,
        "description": "Test invalid construct.",
        "level": "low",
        "logsource": {
            "product": "windows",
            "service": "security",
            "category": "authentication",
        },
        "detection": {
            "selection": {"EventID": "4625"},
            "condition": "1 of selection*",
        },
        "mitre": {"id": "T1110.001", "name": "Password Guessing"},
        "required_fields": ["EventID"],
        "severity_rationale": "Test.",
        "benign_explanations": ["Test."],
        "tuning": ["Test."],
    }

    with pytest.raises(SigmaRuleError, match="unsupported condition syntax"):
        compile_sigma_rule(definition, Path("unsupported.yml"))


def test_missing_sigma_directory_fails_explicitly(tmp_path):
    with pytest.raises(SigmaRuleError, match="directory does not exist"):
        load_sigma_rules(tmp_path / "missing")


def test_field_mapping_pipeline_drives_runtime_normalization():
    event = FimEvent.model_validate(
        normalize_event({
            "source": "fim",
            "file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "change_type": "modified",
            "log": "modified hosts",
        })
    )

    assert normalized_field_name("TargetFilename") == "file_path"
    assert normalized_field_name("unmapped_sigma_field") is None
    assert event_field_value(event, "TargetFilename") == (
        "C:\\Windows\\System32\\drivers\\etc\\hosts"
    )


def test_rule_availability_covers_approved_windows_and_linux_profiles():
    from tools.validate_rules import read_profiles, validate

    profiles = read_profiles()
    assert "4625" in profiles["default"]["security"]
    assert "4104" in profiles["default"][
        "microsoft-windows-powershell/operational"
    ]
    assert "7045" in profiles["default"]["system"]
    assert "*" in profiles["default"]["firewall"]
    assert "*" in profiles["linux"]["linux-auth"]
    assert "*" in profiles["linux"]["linux-auditd"]

    report = validate()
    rules = {rule["rule_id"]: rule for rule in report["rules"]}
    assert "linux" in rules[1001]["runnable_profiles"]
    assert "linux" not in rules[4001]["runnable_profiles"]
    assert "linux" in rules[5142]["runnable_profiles"]
    assert "linux" in rules[5143]["runnable_profiles"]
    assert "linux" in rules[5144]["runnable_profiles"]
    assert all(
        "linux" in rules[rule_id]["runnable_profiles"]
        for rule_id in range(5145, 5165)
    )
    assert all(not rules[rule_id]["missing_fields"] for rule_id in (5142, 5143, 5144))
    assert not any(
        "5142_" in error or "5143_" in error or "5144_" in error
        for error in report["errors"]
    )
    assert rules[4001]["cannot_run_reason"] is not None


def test_covered_cross_platform_techniques_include_linux_telemetry():
    from app.services.mitre_coverage import get_mitre_coverage

    coverage = get_mitre_coverage()
    techniques = {item["id"]: item for item in coverage["techniques"]}
    linux_techniques = {
        "T1018",
        "T1046",
        "T1053.006",
        "T1059",
        "T1059.001",
        "T1059.007",
        "T1069.002",
        "T1078",
        "T1087",
        "T1098",
        "T1110.001",
        "T1110.002",
        "T1110.003",
        "T1110.004",
        "T1136.001",
        "T1204.002",
        "T1489",
        "T1490",
        "T1547.013",
        "T1558.003",
        "T1558.004",
        "T1003.007",
        "T1070.002",
        "T1555.005",
        "T1562.001",
        "T1569.002",
    }

    for technique_id in linux_techniques:
        assert any(
            item["configured"]
            and item["channel"] in {"linux-auth", "linux-auditd"}
            for item in techniques[technique_id]["telemetry"]
        ), technique_id


_PHASE3_RULE_IDS = sorted(
    rule["id"] for rule in load_sigma_rules() if rule["id"] >= 5000
)


@pytest.mark.parametrize("rule_id", _PHASE3_RULE_IDS)
def test_phase3_sigma_rules_match_positive_and_reject_negative_events(
    rule_id, phase3_rule_fixtures, phase3_sigma_rules
):
    fixture_catalog = phase3_rule_fixtures
    rules_by_id = phase3_sigma_rules
    rule = rules_by_id[rule_id]
    event_references = rule["metadata"]["test_events"]

    assert rule["metadata"]["status"] in {"experimental", "testing"}
    assert rule["metadata"]["known_evasions"]
    assert rule["metadata"]["confidence_rationale"]
    for polarity, expected in (("positive", True), ("negative", False)):
        record = fixture_catalog[event_references[polarity]]
        normalized = normalize_event(record)
        event = Batch(
            agent_id="phase3-fixture",
            hostname="phase3-lab",
            events=[normalized],
        ).events[0]
        assert event.synthetic is True
        assert rule["matcher"](event) is expected


def test_linux_account_audit_rules_reject_auth_journal_channel():
    event = Batch(
        agent_id="phase3-fixture",
        hostname="phase3-lab",
        events=[
            normalize_event(
                {
                    "source": "log",
                    "platform": "linux",
                    "channel": "linux-auth",
                    "log": 'type=ADD_USER msg=audit(1800000000.001:100): op=adding user acct="lab-user"',
                    "synthetic": True,
                    "timestamp": 1_800_000_000,
                }
            )
        ],
    ).events[0]
    rules = {rule["id"]: rule for rule in load_sigma_rules()}

    assert rules[5142]["matcher"](event) is False
    assert rules[5143]["matcher"](event) is False
    assert rules[5144]["matcher"](event) is False


def test_linux_process_audit_rules_reject_auth_journal_channel():
    event = Batch(
        agent_id="phase3-fixture",
        hostname="phase3-lab",
        events=[
            normalize_event(
                {
                    "source": "log",
                    "platform": "linux",
                    "channel": "linux-auth",
                    "log": 'sshd[1234]: Accepted publickey for lab-user from 192.0.2.10 port 22 ssh2',
                    "synthetic": True,
                    "timestamp": 1_800_000_000,
                }
            )
        ],
    ).events[0]
    rules = {rule["id"]: rule for rule in load_sigma_rules()}

    assert all(rules[rule_id]["matcher"](event) is False for rule_id in range(5145, 5157))
    assert rules[5158]["matcher"](event) is False
    assert rules[5159]["matcher"](event) is False
    assert rules[5160]["matcher"](event) is False
    assert rules[5161]["matcher"](event) is False
    assert rules[5162]["matcher"](event) is False
    assert rules[5163]["matcher"](event) is False
    assert rules[5164]["matcher"](event) is False


def test_linux_remote_system_discovery_ignores_routine_local_interface_queries():
    rule = next(rule for rule in load_sigma_rules() if rule["id"] == 5147)

    def matches(log):
        event = Batch(
            agent_id="phase3-fixture",
            hostname="phase3-lab",
            events=[
                normalize_event({
                    "source": "log",
                    "platform": "linux",
                    "channel": "linux-auditd",
                    "log": log,
                    "synthetic": True,
                    "timestamp": 1_800_000_000,
                })
            ],
        ).events[0]
        return rule["matcher"](event)

    assert matches('type=EXECVE msg=audit(1800000000.001:1): argc=3 a0="ip" a1="neigh" a2="show"')
    assert matches('type=EXECVE msg=audit(1800000000.001:2): argc=2 a0="nmap" a1="192.0.2.10"')
    assert not matches('type=EXECVE msg=audit(1800000000.001:3): argc=3 a0="ip" a1="addr" a2="show"')
    assert not matches('type=EXECVE msg=audit(1800000000.001:4): argc=3 a0="ip" a1="tuntap" a2="show"')


@pytest.fixture(scope="module")
def phase3_rule_fixtures():
    from ruamel.yaml import YAML

    fixture_dir = Path(__file__).parent / "fixtures"
    yaml = YAML(typ="safe")
    phase3 = yaml.load(fixture_dir / "phase3_events.yml")["events"]
    collection = yaml.load(fixture_dir / "collection_events.yml")["events"]
    return {**phase3, **collection}


@pytest.fixture(scope="module")
def phase3_sigma_rules():
    return {rule["id"]: rule for rule in load_sigma_rules()}
