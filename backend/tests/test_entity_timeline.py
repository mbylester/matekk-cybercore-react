from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes import ui_foundation
from app.core import oidc
from app.ingestion.normalization import normalize_event
from app.main import app
from app.models.database_models import Agent, Base, DetectionAlert, IngestedEvent
from app.repositories import database


client = TestClient(app)


@pytest.fixture
def entity_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    with database.SessionLocal() as session:
        session.add(Agent(
            agent_id="timeline-agent",
            hostname="WEB-01.example.test",
            last_seen=datetime.now(timezone.utc),
        ))
        session.commit()
    yield engine
    engine.dispose()


def _insert_event(
    event_time,
    *,
    hostname="WEB-01.example.test",
    source_type="process",
    event_id=None,
    normalized_event=None,
):
    with database.SessionLocal() as session:
        event = IngestedEvent(
            agent_id="timeline-agent",
            hostname=hostname,
            event_time=event_time,
            source_type=source_type,
            event_id=event_id,
            synthetic=False,
            normalized_event=normalized_event or {"message": "test event"},
        )
        session.add(event)
        session.commit()
        session.refresh(event)
        return event.id


def _insert_alert(
    *,
    hostname,
    event_id,
    event_time,
    source_type,
    matched_events,
):
    with database.SessionLocal() as session:
        alert = DetectionAlert(
            ts=event_time,
            agent_id="timeline-agent",
            hostname=hostname,
            event_id=event_id,
            rule_id=4201,
            level=12,
            status="new",
            description="Matched event",
            synthetic=False,
            matched_events=matched_events,
        )
        session.add(alert)
        session.commit()
        session.refresh(alert)
        return alert.id


def test_entity_timeline_matches_host_short_name_and_fqdn(entity_database):
    now = datetime.now(timezone.utc)
    _insert_event(now - timedelta(minutes=2), hostname="WEB-01")
    _insert_event(now - timedelta(minutes=1), hostname="web-01.example.test")
    _insert_event(now - timedelta(minutes=1), hostname="web-01.other.test")
    _insert_event(now - timedelta(minutes=1), hostname="web-02.example.test")

    response = client.get(
        "/api/entities/host/WEB-01.example.test/events",
        params={"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()},
    )
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 2
    assert {item["hostname"].casefold() for item in response.json()["items"]} == {
        "web-01",
        "web-01.example.test",
    }
    short_name_response = client.get(
        "/api/entities/host/WEB-01/events",
        params={"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()},
    )
    assert short_name_response.status_code == 200, short_name_response.text
    assert short_name_response.json()["total"] == 3


def test_entity_timeline_matches_windows_computer_hostname_fallback(entity_database):
    now = datetime.now(timezone.utc)
    normalized = normalize_event(
        {
            "EventID": 9001,
            "Computer": "WIN-01.example.test",
            "Provider": "Synthetic-Provider",
            "UserSid": "S-1-5-21-1001",
            "Message": "synthetic Windows event",
        }
    )
    _insert_event(
        now - timedelta(minutes=1),
        hostname=normalized["hostname"],
        normalized_event=normalized,
    )

    response = client.get(
        "/api/entities/host/WIN-01/events",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": now.isoformat(),
        },
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["hostname"] == "WIN-01.example.test"


@pytest.mark.parametrize(
    ("entity_value", "field", "stored"),
    [
        ("2001:0db8:0:0::1", "source_ip", "2001:db8::1"),
        ("2001:db8::2", "dest_ip", "2001:db8::2"),
    ],
)
def test_entity_timeline_matches_ipv6_source_and_destination(
    entity_database, entity_value, field, stored
):
    now = datetime.now(timezone.utc)
    _insert_event(
        now - timedelta(minutes=1),
        normalized_event={field: stored, "message": "IPv6 activity"},
    )
    response = client.get(
        f"/api/entities/ip/{quote(entity_value, safe='')}/events",
        params={"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()},
    )
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 1


@pytest.mark.parametrize("entity_value", [r"CORP\Alice", "alice@corp"])
def test_entity_timeline_normalizes_domain_and_upn_user_forms(
    entity_database, entity_value
):
    now = datetime.now(timezone.utc)
    _insert_event(
        now - timedelta(minutes=1),
        normalized_event={
            "user": "alice@corp",
            "fields": {"TargetUserName": r"CORP\Alice"},
        },
    )
    response = client.get(
        f"/api/entities/user/{quote(entity_value, safe='')}/events",
        params={"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()},
    )
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 1


def test_bare_username_exposes_matched_accounts_and_exact_account_filter(entity_database):
    now = datetime.now(timezone.utc)
    _insert_event(
        now - timedelta(minutes=1),
        normalized_event={"fields": {"TargetUserName": r"CORP\Alice"}},
    )
    _insert_event(
        now - timedelta(seconds=30),
        normalized_event={"fields": {"TargetUserName": r"LAB\Alice"}},
    )
    params = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": now.isoformat(),
    }

    broad = client.get(
        "/api/entities/user/alice/events",
        params={**params, "limit": 1},
    )
    assert broad.status_code == 200, broad.text
    assert set(broad.json()["matched_accounts"]) == {r"CORP\Alice", r"LAB\Alice"}
    assert broad.json()["matched_accounts_truncated"] is False
    assert broad.json()["total"] == 2

    narrowed = client.get(
        "/api/entities/user/alice/events",
        params={**params, "user_account": r"CORP\Alice"},
    )
    assert narrowed.status_code == 200, narrowed.text
    assert narrowed.json()["total"] == 1
    assert narrowed.json()["matched_accounts"] == [r"CORP\Alice"]


def test_entity_timeline_filters_types_and_paginates_identical_timestamps_stably(
    entity_database,
):
    now = datetime.now(timezone.utc)
    inserted_ids = [
        _insert_event(
            now - timedelta(minutes=2),
            source_type="process" if index % 2 == 0 else "sysmon",
            event_id=f"event-{index}",
        )
        for index in range(5)
    ]
    base = "/api/entities/host/WEB-01.example.test/events"
    params = {"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat(), "limit": 2}
    pages = []
    for offset in (0, 2, 4):
        response = client.get(base, params={**params, "offset": offset, "sort": "desc"})
        assert response.status_code == 200, response.text
        pages.extend(item["id"] for item in response.json()["items"])
    assert pages == list(reversed(inserted_ids))
    assert len(set(pages)) == 5

    filtered = client.get(
        base,
        params={**params, "source_type": "process", "offset": 0},
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 3
    assert set(filtered.json()["source_types"]) == {"process", "sysmon"}

    ascending = client.get(base, params={**params, "sort": "asc"})
    assert [item["id"] for item in ascending.json()["items"]] == inserted_ids[:2]


def test_entity_timeline_validates_type_ip_limit_and_time_window(entity_database):
    assert client.get("/api/entities/invalid/value/events").status_code == 422
    assert client.get("/api/entities/ip/not-an-ip/events").status_code == 422
    assert client.get("/api/entities/host/web-01/events?limit=51").status_code == 422
    assert client.get("/api/hosts/web-01/events?limit=51").status_code == 422
    now = datetime.now(timezone.utc)
    out_of_range = client.get(
        "/api/entities/host/web-01/events",
        params={
            "start": (now - timedelta(days=91)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert out_of_range.status_code == 422


def test_entity_timeline_returns_504_for_database_statement_timeout(
    entity_database, monkeypatch
):
    def timeout(*_args, **_kwargs):
        raise OperationalError(
            "SELECT ...",
            {},
            Exception("canceling statement due to statement timeout"),
        )

    monkeypatch.setattr(database, "search_entity_events", timeout)
    response = client.get("/api/entities/host/web-01/events")
    assert response.status_code == 504
    assert "timed out" in response.json()["error"]["message"]


def test_entity_raw_evidence_is_capped_and_access_is_audited(entity_database):
    event_id = _insert_event(
        datetime.now(timezone.utc) - timedelta(minutes=1),
        normalized_event={"message": "x" * 150_000},
    )
    response = client.get(
        f"/api/entities/host/WEB-01.example.test/events/{event_id}/raw"
    )
    assert response.status_code == 200, response.text
    assert response.json()["truncated"] is True
    assert len(response.json()["raw_evidence"].encode("utf-8")) <= 131_072
    audit = database.get_audit_history(
        entity_type="entity_event",
        entity_id="host:WEB-01.example.test",
    )
    assert any(
        item["action"] == "entity_raw_evidence_viewed"
        and item["details"].get("event_id") == event_id
        for item in audit
    )


def test_entity_raw_evidence_redacts_values_and_audits_redaction(entity_database):
    event_id = _insert_event(
        datetime.now(timezone.utc) - timedelta(minutes=1),
        normalized_event={
            "message": "command --password plain-secret",
            "token": "long-secret-token-value",
        },
    )
    response = client.get(
        f"/api/entities/host/WEB-01.example.test/events/{event_id}/raw"
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["redacted"] is True
    assert body["redacted_count"] == 2
    assert "plain-secret" not in body["raw_evidence"]
    assert "long-secret-token-value" not in body["raw_evidence"]
    audit = database.get_audit_history(
        entity_type="entity_event",
        entity_id="host:WEB-01.example.test",
    )
    assert any(
        item["action"] == "entity_raw_evidence_viewed"
        and item["details"].get("event_id") == event_id
        and item["details"].get("redacted") is True
        and item["details"].get("redacted_count") == 2
        for item in audit
    )


def test_timeline_alert_association_disambiguates_reused_ids_by_host_and_source(
    entity_database,
):
    now = datetime.now(timezone.utc)
    event_time = now - timedelta(minutes=1)
    source_ip = "192.0.2.44"
    first_id = _insert_event(
        event_time,
        hostname="WEB-01.example.test",
        source_type="process",
        event_id="reused-event-id",
        normalized_event={"source_ip": source_ip},
    )
    second_id = _insert_event(
        event_time,
        hostname="WEB-02.example.test",
        source_type="sysmon",
        event_id="reused-event-id",
        normalized_event={"source_ip": source_ip},
    )
    first_alert_id = _insert_alert(
        hostname="WEB-01.example.test",
        event_id="reused-event-id",
        event_time=event_time,
        source_type="process",
        matched_events=[{
            "event_id": "reused-event-id",
            "event_time": event_time.isoformat(),
            "hostname": "WEB-01.example.test",
            "source_type": "process",
        }],
    )
    second_alert_id = _insert_alert(
        hostname="WEB-02.example.test",
        event_id="reused-event-id",
        event_time=event_time,
        source_type="sysmon",
        matched_events=[{
            "event_id": "reused-event-id",
            "event_time": event_time.isoformat(),
            "hostname": "WEB-02.example.test",
            "source_type": "sysmon",
        }],
    )
    response = client.get(
        f"/api/entities/ip/{source_ip}/events",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    events = {item["id"]: item for item in response.json()["items"]}
    assert events[first_id]["alert_id"] == first_alert_id
    assert events[second_id]["alert_id"] == second_alert_id


def test_timeline_hides_alert_link_when_multiple_alerts_match_one_event(entity_database):
    now = datetime.now(timezone.utc)
    event_time = now - timedelta(minutes=1)
    event_id = _insert_event(
        event_time,
        event_id="ambiguous-event",
        normalized_event={"message": "ambiguous"},
    )
    matched_event = {
        "event_id": "ambiguous-event",
        "event_time": event_time.isoformat(),
        "hostname": "WEB-01.example.test",
        "source_type": "process",
    }
    _insert_alert(
        hostname="WEB-01.example.test",
        event_id="ambiguous-event",
        event_time=event_time,
        source_type="process",
        matched_events=[matched_event],
    )
    _insert_alert(
        hostname="WEB-01.example.test",
        event_id="ambiguous-event",
        event_time=event_time,
        source_type="process",
        matched_events=[matched_event],
    )
    response = client.get(
        "/api/entities/host/WEB-01.example.test/events",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    event = next(item for item in response.json()["items"] if item["id"] == event_id)
    assert event["alert_id"] is None
    assert event["case_id"] is None


def test_timeline_does_not_link_alert_without_matching_source_event_details(entity_database):
    now = datetime.now(timezone.utc)
    event_time = now - timedelta(minutes=1)
    event_id = _insert_event(
        event_time,
        event_id="unverified-event",
        normalized_event={"message": "unverified"},
    )
    _insert_alert(
        hostname="WEB-01.example.test",
        event_id="unverified-event",
        event_time=event_time,
        source_type="process",
        matched_events=[{
            "event_id": "unverified-event",
            "event_time": event_time.isoformat(),
            "hostname": "WEB-01.example.test",
            "source_type": "sysmon",
        }],
    )
    response = client.get(
        "/api/entities/host/WEB-01.example.test/events",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    event = next(item for item in response.json()["items"] if item["id"] == event_id)
    assert event["alert_id"] is None
    assert event["case_id"] is None


def test_timeline_marks_events_with_matching_alert_ids(entity_database):
    now = datetime.now(timezone.utc)
    event_time = now - timedelta(minutes=1)
    event_id = _insert_event(
        event_time,
        event_id="evt-alert",
        normalized_event={"message": "alerted event"},
    )
    alert_id = _insert_alert(
        hostname="WEB-01.example.test",
        event_id="evt-alert",
        event_time=event_time,
        source_type="process",
        matched_events=[{
            "event_id": "evt-alert",
            "event_time": event_time.isoformat(),
            "hostname": "WEB-01.example.test",
            "source_type": "process",
        }],
    )
    response = client.get(
        "/api/entities/host/WEB-01.example.test/events",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    item = next(result for result in response.json()["items"] if result["id"] == event_id)
    assert item["alert_id"] == alert_id


def test_host_events_alias_uses_the_same_entity_query(entity_database, monkeypatch):
    now = datetime.now(timezone.utc)
    expected_id = _insert_event(now - timedelta(minutes=1), source_type="process")
    monkeypatch.setattr(
        ui_foundation.database,
        "get_keycloak_assignment_directory",
        lambda: None,
    )
    params = {
        "start": (now - timedelta(days=90)).isoformat(),
        "end": now.isoformat(),
    }
    entity = client.get(
        "/api/entities/host/WEB-01.example.test/events",
        params=params,
    )
    legacy = client.get(
        "/api/hosts/WEB-01.example.test/events?limit=50",
    )
    assert entity.status_code == legacy.status_code == 200
    assert entity.json()["items"][0]["id"] == expected_id
    assert legacy.json()["events"][0]["id"] == expected_id


@pytest.mark.parametrize(
    ("status_code", "message"),
    [(401, "authentication required"), (403, "analyst role required")],
)
def test_entity_timeline_enforces_read_authorization(
    entity_database, monkeypatch, status_code, message
):
    def deny():
        raise HTTPException(status_code=status_code, detail=message)

    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, deny)
    response = client.get("/api/entities/host/web-01/events")
    assert response.status_code == status_code
