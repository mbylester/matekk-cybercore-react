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
