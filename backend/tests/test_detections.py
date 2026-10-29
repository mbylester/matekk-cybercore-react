from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.services import detection_engine


def _analyze(monkeypatch, record):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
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
    assert "ParentImage=C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" in saved[0][-1]
    assert "Image=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" in saved[0][-1]
    assert "CommandLine=powershell.exe -NoProfile -File C:\\Users\\demo\\report.ps1" in saved[0][-1]
    assert "User=DEMO\\analyst" in saved[0][-1]
    assert "ParentProcessId=1234" in saved[0][-1]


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