import pytest

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.services import detection_engine


@pytest.fixture(autouse=True)
def clear_correlation_state():
    detection_engine._hits.clear()
    detection_engine._windows_logon_failures.clear()
    yield
    detection_engine._hits.clear()
    detection_engine._windows_logon_failures.clear()


def _analyze(monkeypatch, record):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    record.setdefault("synthetic", True)
    event = normalize_event(record)
    batch = Batch(agent_id="endpoint-01", hostname="workstation-01", events=[event])
    return detection_engine.analyze(batch, batch.events[0]), saved


def test_office_parent_spawning_script_host_alerts_with_context(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "timestamp": 1_800_000_000,
            "Message": (
                "Process Create:\n"
                "ProcessGuid: {11111111-1111-1111-1111-111111111111}\n"
                "ProcessId: 4321\n"
                "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
                "CommandLine: powershell.exe -NoProfile -File C:\\Users\\demo\\report.ps1\n"
                "User: DEMO\\analyst\n"
                "ParentProcessGuid: {22222222-2222-2222-2222-222222222222}\n"
                "ParentProcessId: 1234\n"
                "ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\n"
                "ParentCommandLine: WINWORD.EXE"
            ),
        },
    )

    assert count == 1
    assert saved[0][3:6] == (
        4101,
        6,
        "Office application launched a script-capable child",
    )
    assert "ParentImage=C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" in saved[0][7]
    assert "Image=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" in saved[0][7]
    assert "CommandLine=powershell.exe -NoProfile -File C:\\Users\\demo\\report.ps1" in saved[0][7]
    assert "User=DEMO\\analyst" in saved[0][7]
    assert "ParentProcessId=1234" in saved[0][7]
    assert saved[0][9] is True


def test_benign_process_lookalikes_do_not_alert(monkeypatch):
    benign_records = [
        {
            "EventID": 1,
            "Message": (
                "Process Create:\n"
                "Image: C:\\Windows\\System32\\notepad.exe\n"
                "ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
            ),
        },
        {
            "EventID": 1,
            "Message": (
                "Process Create:\n"
                "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
                "ParentImage: C:\\Windows\\explorer.exe"
            ),
        },
        {
            "EventID": 1,
            "Message": (
                "Process Create:\n"
                "Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\OfficeClickToRun.exe\n"
                "CommandLine: OfficeClickToRun.exe /update\n"
                "ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
            ),
        },
        {
            "EventID": 1,
            "Message": (
                "Process Create:\n"
                "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
                "CommandLine: powershell.exe -NoProfile -File C:\\Admin\\maintenance.ps1\n"
                "ParentImage: C:\\Windows\\explorer.exe"
            ),
        },
        {
            "EventID": 1,
            "Message": (
                "Process Create:\n"
                "Image: C:\\Windows\\System32\\wscript.exe\n"
                "ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE"
            ),
        },
        {
            "EventID": 5,
            "Message": (
                "Process Terminated:\n"
                "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
                "ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
            ),
        },
    ]

    for record in benign_records:
        count, saved = _analyze(monkeypatch, record)
        assert count == 0
        assert saved == []


def test_linux_ssh_rule_requires_explicit_linux_platform(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {"message": "Failed password for admin from 192.0.2.10"},
    )
    assert count == 0
    assert saved == []

    count, saved = _analyze(
        monkeypatch,
        {
            "platform": "windows",
            "message": "Failed password for admin from 192.0.2.10",
        },
    )
    assert count == 0
    assert saved == []

    count, saved = _analyze(
        monkeypatch,
        {
            "platform": "linux",
            "message": "Failed password for admin from 192.0.2.10",
        },
    )
    assert count == 1
    assert saved[0][3] == 1001


def test_ordinary_sysmon_file_creation_is_not_an_attack_alert(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 11,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "timestamp": 1_800_000_000,
            "Message": (
                "File created:\n"
                "TargetFilename: C:\\Users\\demo\\Documents\\notes.txt"
            ),
        },
    )

    assert count == 0
    assert saved == []


def _windows_logon(event_id, ts, synthetic=True, **event_data):
    return {
        "EventID": event_id,
        "Channel": "Security",
        "timestamp": ts,
        "synthetic": synthetic,
        "EventData": event_data,
        "Message": f"Windows Security event {event_id}",
    }


def test_repeated_windows_failures_followed_by_same_user_success_alerts(monkeypatch):
    total = 0
    for index in range(5):
        count, _ = _analyze(
            monkeypatch,
            _windows_logon(
                4625,
                1_800_000_000 + index * 10,
                LogonType="3",
                IpAddress="192.0.2.55",
                TargetUserName="lab-user",
            ),
        )
        total += count
    assert total == 0

    count, saved = _analyze(
        monkeypatch,
        _windows_logon(
            4624,
            1_800_000_060,
            LogonType="3",
            IpAddress="192.0.2.55",
            TargetUserName="LAB-USER",
        ),
    )

    assert count == 1
    assert saved[0][3:6] == (
        1201,
        10,
        "Repeated Windows logon failures followed by success",
    )
    assert saved[0][6] == "192.0.2.55"
    assert saved[0][8] == "4624"
    assert saved[0][9] is True
    assert "FailureCount=5" in saved[0][7]
    assert "LogonType=3" in saved[0][7]
    assert "TargetUserName=LAB-USER" in saved[0][7]


def test_few_mistyped_passwords_and_admin_logon_are_benign(monkeypatch):
    for index in range(3):
        count, saved = _analyze(
            monkeypatch,
            _windows_logon(
                4625,
                1_800_000_000 + index * 10,
                LogonType="10",
                IpAddress="192.0.2.70",
                TargetUserName="admin-user",
            ),
        )
        assert count == 0
        assert saved == []

    count, saved = _analyze(
        monkeypatch,
        _windows_logon(
            4624,
            1_800_000_040,
            LogonType="10",
            IpAddress="192.0.2.70",
            TargetUserName="admin-user",
        ),
    )
    assert count == 0
    assert saved == []


def test_synthetic_and_operational_logon_events_never_correlate(monkeypatch):
    for index in range(5):
        _analyze(
            monkeypatch,
            _windows_logon(
                4625,
                1_800_000_000 + index,
                synthetic=True,
                LogonType="3",
                IpAddress="192.0.2.80",
                TargetUserName="lab-user",
            ),
        )

    count, saved = _analyze(
        monkeypatch,
        _windows_logon(
            4624,
            1_800_000_010,
            synthetic=False,
            LogonType="3",
            IpAddress="192.0.2.80",
            TargetUserName="lab-user",
        ),
    )
    assert count == 0
    assert saved == []

    count, saved = _analyze(
        monkeypatch,
        _windows_logon(
            4624,
            1_800_000_011,
            synthetic=True,
            LogonType="3",
            IpAddress="192.0.2.80",
            TargetUserName="lab-user",
        ),
    )
    assert count == 1
    assert saved[0][9] is True


def test_synthetic_ssh_failures_do_not_contribute_to_operational_correlation(monkeypatch):
    for index in range(4):
        _analyze(
            monkeypatch,
            {
                "source": "log",
                "platform": "linux",
                "synthetic": True,
                "timestamp": 1_800_000_000 + index,
                "log": "Failed password for demo from 192.0.2.100",
            },
        )

    count, saved = _analyze(
        monkeypatch,
        {
            "source": "log",
            "platform": "linux",
            "synthetic": False,
            "timestamp": 1_800_000_010,
            "log": "Failed password for demo from 192.0.2.100",
        },
    )

    assert count == 1
    assert saved[0][3] == 1001


def test_ocsf_authentication_fields_and_naive_time_are_normalized_as_utc():
    event = normalize_event(
        {
            "class_uid": 3002,
            "event_id": "4625",
            "time": "2027-01-15T12:00:00",
            "user": {"name": "lab-user"},
            "src_endpoint": {"ip": "192.0.2.90"},
            "logon_type": 10,
            "synthetic": True,
            "message": "Authentication failure",
        }
    )

    assert event["event_id"] == "4625"
    assert event["logon_type"] == "10"
    assert event["ip_address"] == "192.0.2.90"
    assert event["target_user_name"] == "lab-user"
    assert event["synthetic"] is True
    assert event["ts"] == 1_800_014_400


def test_security_message_labels_are_mapped_to_structured_logon_fields():
    event = normalize_event(
        {
            "EventID": 4625,
            "Channel": "Security",
            "timestamp": "2027-01-15T12:00:00Z",
            "Message": (
                "Logon Type: 10\n"
                "Source Network Address: 192.0.2.91\n"
                "TargetUserName: lab-user"
            ),
        }
    )

    assert event["platform"] == "windows"
    assert event["event_id"] == "4625"
    assert event["logon_type"] == "10"
    assert event["ip_address"] == "192.0.2.91"
    assert event["target_user_name"] == "lab-user"
    assert event["ts"] == 1_800_014_400


def test_security_4688_office_child_is_normalized_and_detected(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4688,
            "Channel": "Security",
            "timestamp": 1_800_000_000,
            "EventData": {
                "NewProcessName": (
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                ),
                "NewProcessId": "0x1234",
                "ParentProcessName": (
                    r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
                ),
                "ProcessId": "0x5678",
                "SubjectUserName": "LAB\\analyst",
                "CommandLine": (
                    r"powershell.exe -NoProfile -File C:\Lab\report.ps1"
                ),
            },
        },
    )

    assert count == 1
    assert saved[0][3] == 4101
    assert "Event ID 4688" in saved[0][7]
    assert "User=LAB\\analyst" in saved[0][7]


def test_security_4688_benign_child_process_does_not_alert(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4688,
            "Channel": "Security",
            "EventData": {
                "NewProcessName": r"C:\Program Files\Microsoft Office\Updater.exe",
                "ParentProcessName": (
                    r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
                ),
                "CommandLine": "Updater.exe --check",
            },
        },
    )

    assert count == 0
    assert saved == []


def test_powershell_remote_download_and_dynamic_execution_alerts(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4104,
            "Channel": "Microsoft-Windows-PowerShell/Operational",
            "timestamp": 1_800_000_000,
            "EventData": {
                "ScriptBlockId": "abc-123",
                "ScriptBlockText": (
                    "$client.DownloadString($uri); Invoke-Expression $content"
                ),
                "User": "LAB\\analyst",
            },
            "Message": "Creating Scriptblock text (1 of 1)",
        },
    )

    assert count == 1
    assert saved[0][3:6] == (
        4102,
        8,
        "PowerShell script retrieves remote content and dynamically executes it",
    )
    assert saved[0][8] == "4104"
    assert "ScriptBlockId=abc-123" in saved[0][7]
    assert "ScriptBlockText=$client.DownloadString($uri); Invoke-Expression $content" in saved[0][7]


@pytest.mark.parametrize(
    "script",
    [
        "Invoke-WebRequest -Uri $uri -OutFile $path",
        "Invoke-Expression $trustedLocalScript",
        "Get-Process; Write-Output 'maintenance complete'",
    ],
)
def test_powershell_benign_lookalikes_do_not_alert(monkeypatch, script):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4104,
            "Channel": "Microsoft-Windows-PowerShell/Operational",
            "EventData": {"ScriptBlockText": script},
            "Message": script,
        },
    )

    assert count == 0
    assert saved == []


def test_windows_account_creation_alerts_with_subject_and_target(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4720,
            "Channel": "Security",
            "EventData": {
                "SubjectUserName": "LAB\\administrator",
                "TargetUserName": "new.lab.user",
            },
            "Message": "A user account was created.",
        },
    )

    assert count == 1
    assert saved[0][3:6] == (4201, 6, "Windows account created")
    assert "SubjectUserName=LAB\\administrator" in saved[0][7]
    assert "TargetUserName=new.lab.user" in saved[0][7]


def test_local_administrators_membership_addition_alerts(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4732,
            "Channel": "Security",
            "EventData": {
                "SubjectUserName": "LAB\\administrator",
                "TargetUserName": "Administrators",
                "TargetSid": "S-1-5-32-544",
                "MemberName": "LAB\\new.user",
            },
            "Message": "A member was added to a security-enabled local group.",
        },
    )

    assert count == 1
    assert saved[0][3:6] == (
        4202,
        10,
        "Member added to the local Administrators group",
    )
    assert "TargetGroupSID=S-1-5-32-544" in saved[0][7]
    assert "MemberName=LAB\\new.user" in saved[0][7]


def test_non_admin_group_membership_change_is_not_flagged(monkeypatch):
    count, saved = _analyze(
        monkeypatch,
        {
            "EventID": 4732,
            "Channel": "Security",
            "EventData": {
                "TargetUserName": "Users",
                "TargetSid": "S-1-5-32-545",
                "MemberName": "LAB\\new.user",
            },
            "Message": "A member was added to a security-enabled local group.",
        },
    )

    assert count == 0
    assert saved == []