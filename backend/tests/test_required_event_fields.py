"""Custom senders are told when an event lacks the fields its rules read."""
import pytest

from app.ingestion.normalization import normalize_event
from app.ingestion.required_fields import REQUIRED_FIELDS, missing_fields
from app.models.detection import Batch
from app.models.database_models import IngestedEvent
from app.rules.sigma_loader import load_sigma_rules
from test_ingest_exactly_once import (  # noqa: F401
    HEADERS,
    _drain,
    client,
    direct,
    queued,
    store,
)

WEB = {
    "source_type": "web_server", "timestamp": 1_800_000_000,
    "client_ip": "203.0.113.7", "url": "/health", "status": 200, "method": "GET",
}


def _missing(record):
    batch = Batch(agent_id="a", hostname="h", events=[normalize_event(record)])
    return missing_fields(batch.events[0])


@pytest.mark.parametrize(
    ("record", "missing"),
    [
        (WEB, []),
        ({**WEB, "client_ip": None}, ["SourceIp"]),
        ({"source_type": "web_server", "message": "started"}, ["SourceIp", "URL", "HTTPStatus"]),
        # The DNS rule does not read a field called "query".
        ({"source_type": "dns", "message": "x", "src_ip": "10.0.0.5", "query": "example.com"}, ["DNSQuery"]),
        (
            {"source_type": "dns", "message": "query", "src_ip": "10.0.0.5",
             "fields": {"DNSQuery": "example.com"}},
            [],
        ),
        (
            {"source_type": "firewall", "src_ip": "203.0.113.7", "dst_ip": "10.0.0.5",
             "action": "drop", "direction": "RECEIVE"},
            [],
        ),
        (
            {"source_type": "firewall", "src_ip": "203.0.113.7", "action": "drop"},
            ["DestinationIp", "Direction"],
        ),
        # Marker events are matched on their text, not on addresses.
        ({"source_type": "firewall", "message": "NDR_FLOOD flood_type=direct_syn_udp"}, []),
        ({"source_type": "firewall", "message": "NDR_FLOOD flood_type=other"}, []),
        ({"source_type": "firewall", "message": "NDR_FLOOD host=10.0.0.5"}, ["flood_type"]),
        ({"source_type": "firewall", "message": "NDR_FLOOD other_flood_type=x"}, ["flood_type"]),
        # Either key satisfies a rule that uses this marker.
        ({"source_type": "firewall", "message": "NDR_C2_ENCODED encoding=x"}, []),
        ({"source_type": "firewall", "message": "NDR_C2_ENCODED"}, ["encoded_payload or encoding"]),
        # A rule accepts bare text here, so the key is not required.
        ({"source_type": "firewall", "message": "HONEYPOT_HIT banner_grab"}, []),
        # The collector's own sources have fixed formats and are not checked.
        ({"source_type": "firewall", "parser_name": "windows_firewall_w3c", "message": "#Version: 1.5"}, []),
        ({"EventID": 5157, "Channel": "Security", "Message": "blocked"}, []),
        ({"source_type": "syslog", "message": "hello"}, []),
    ],
)
def test_missing_fields_of_an_event(record, missing):
    assert _missing(record) == missing


def test_checked_fields_are_fields_the_rules_require():
    services = {"web_server": "webserver", "dns": "dns", "firewall": "firewall"}
    used = {service: set() for service in services.values()}
    for rule in load_sigma_rules():
        logsource = rule["metadata"]["logsource"]
        listed = logsource["service"]
        for service in [listed] if isinstance(listed, str) else listed:
            if service in used:
                used[service].update(rule["metadata"]["required_fields"])
    assert set(REQUIRED_FIELDS) == set(services)
    for source_type, fields in REQUIRED_FIELDS.items():
        assert set(fields) <= used[services[source_type]]


def _post(path, records):
    if path.endswith("fluent-bit"):
        return client.post(path, headers=HEADERS, json=records)
    events = [normalize_event(record) for record in records]
    return client.post(
        path,
        headers=HEADERS,
        json={"agent_id": "agent-1", "hostname": "host-1", "events": events},
    )


@pytest.mark.parametrize("path", ["/api/events", "/api/events/fluent-bit"])
def test_incomplete_events_are_saved_flagged_and_reported(direct, path):  # noqa: F811
    response = _post(path, [WEB, {"source_type": "web_server", "message": "no fields"}])

    assert response.status_code == 200
    body = response.json()
    assert body["received"] == 2
    assert body["incomplete"] == 1
    assert body["missing_fields"] == {"web_server": ["HTTPStatus", "SourceIp", "URL"]}
    with direct() as session:
        saved = [row.normalized_event.get("missing_fields") for row in session.query(IngestedEvent)]
    assert sorted(saved, key=bool) == [None, ["SourceIp", "URL", "HTTPStatus"]]


@pytest.mark.parametrize("path", ["/api/events", "/api/events/fluent-bit"])
def test_queued_events_keep_the_flag(queued, store, path):  # noqa: F811
    body = _post(path, [{"source_type": "dns", "message": "query", "src_ip": "10.0.0.5"}]).json()

    assert body["incomplete"] == 1
    _drain(queued)
    with store() as session:
        assert session.query(IngestedEvent).one().normalized_event["missing_fields"] == ["DNSQuery"]


@pytest.mark.parametrize("path", ["/api/events", "/api/events/fluent-bit"])
def test_complete_events_keep_the_old_response(direct, path):  # noqa: F811
    body = _post(path, [WEB]).json()

    assert "incomplete" not in body
    assert "missing_fields" not in body


def test_a_sender_cannot_set_the_flag(direct):  # noqa: F811
    body = _post("/api/events", [WEB]).json()
    events = [{**normalize_event(WEB), "missing_fields": ["Forged"]}]
    client.post(
        "/api/events",
        headers=HEADERS,
        json={"agent_id": "agent-1", "hostname": "host-1", "events": events},
    )
    assert "incomplete" not in body
    with direct() as session:
        assert all(
            "missing_fields" not in row.normalized_event for row in session.query(IngestedEvent)
        )
