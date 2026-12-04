import importlib.util
from pathlib import Path


FORWARDER_PATH = (
    Path(__file__).parents[1]
    / "lab"
    / "waf-forwarder"
    / "forwarder.py"
)
SPEC = importlib.util.spec_from_file_location("waf_event_forwarder", FORWARDER_PATH)
waf_event_forwarder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(waf_event_forwarder)


def test_sqli_audit_record_becomes_redacted_non_synthetic_event():
    record = {
        "transaction": {
            "client_ip": "127.0.0.1",
            "request": {
                "uri": "/realms/cybercore/login-actions/authenticate?username=secret"
            },
            "messages": [
                {
                    "message": "SQL Injection Attack Detected via libinjection",
                    "details": {
                        "ruleId": "942100",
                        "data": "Matched Data: secret-login-password",
                    },
                }
            ],
        }
    }

    event = waf_event_forwarder.event_from_audit_record(record)

    assert event["synthetic"] is False
    assert event["source_ip"] == "127.0.0.1"
    assert event["url"] == "/realms/cybercore/login-actions/authenticate"
    assert event["log"] == (
        "MODSEC_WAF_ALERT rules=942100 "
        "msg=SQL Injection detected by OWASP CRS"
    )
    assert "secret" not in event["log"]


def test_non_sqli_audit_record_does_not_create_alert_event():
    record = {
        "transaction": {
            "messages": [
                {
                    "message": "Inbound Anomaly Score Exceeded",
                    "details": {"ruleId": "949110"},
                }
            ]
        }
    }

    assert waf_event_forwarder.event_from_audit_record(record) is None
