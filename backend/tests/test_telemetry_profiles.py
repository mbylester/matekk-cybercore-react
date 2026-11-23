from pathlib import Path
import xml.etree.ElementTree as ET

from app.ingestion.normalization import normalize_event


def test_linux_ssh_auth_syslog_extracts_user_and_source_ip():
    event = normalize_event(
        {
            "source": "log",
            "source_type": "syslog",
            "platform": "linux",
            "channel": "linux-auth",
            "log": (
                "Mar 16 12:00:00 host sshd[123]: Failed password for "
                "invalid user analyst from 203.0.113.8 port 22 ssh2"
            ),
        }
    )

    assert event["user"] == "analyst"
    assert event["src_ip"] == "203.0.113.8"
    assert event["channel"] == "linux-auth"


def test_linux_ssh_auth_parser_ignores_unrelated_auth_messages():
    event = normalize_event(
        {
            "source": "log",
            "source_type": "syslog",
            "platform": "linux",
            "channel": "linux-auth",
            "log": "Mar 16 12:00:00 host sudo[456]: session opened for user root",
        }
    )

    assert event["user"] is None
    assert event["src_ip"] is None


def test_sysmon_raw_access_is_enabled_for_t1006_rule_paths():
    config_path = (
        Path(__file__).resolve().parents[2]
        / "Sysmon"
        / "sysmonconfig-export.xml"
    )
    root = ET.parse(config_path).getroot()
    raw_access = root.find(".//RawAccessRead")

    assert raw_access is not None
    assert raw_access.get("onmatch") == "include"
    image_filters = {
        (item.get("condition"), item.text)
        for item in raw_access.findall("Image")
    }
    assert {
        ("contains", "\\Users\\"),
        ("contains", "\\Temp\\"),
        ("contains", "\\ProgramData\\"),
        ("end with", "powershell.exe"),
        ("end with", "python.exe"),
    } <= image_filters
