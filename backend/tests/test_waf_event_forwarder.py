import importlib.util
from pathlib import Path

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.services import detection_engine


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


def test_sqli_loopback_audit_event_reaches_detection_pipeline(monkeypatch):
    record = {
        "transaction": {
            "client_ip": "127.0.0.1",
            "request": {"uri": "/realms/cybercore/login-actions/authenticate"},
            "messages": [
                {
                    "message": "SQL Injection Attack Detected via libinjection",
                    "details": {"ruleId": "942100"},
                }
            ],
        }
    }
    forwarded = waf_event_forwarder.event_from_audit_record(record)
    assert forwarded is not None
    normalized = normalize_event(
        forwarded,
        hostname=forwarded["hostname"],
        raw_event=forwarded,
    )
    batch = Batch(
        agent_id="keycloak-waf",
        hostname=forwarded["hostname"],
        events=[normalized],
    )
    saved = []

    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(
        detection_engine.rule_repository,
        "is_enabled",
        lambda rule_id: rule_id == 6200,
    )
    monkeypatch.setattr(detection_engine.rule_repository, "is_allowlisted", lambda *_args: False)

    count = detection_engine.analyze(
        batch,
        batch.events[0],
        alert_sink=lambda *args: saved.append(args),
    )

    assert count == 1
    assert saved[0][3] == 6200
