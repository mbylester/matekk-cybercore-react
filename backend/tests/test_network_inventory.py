from datetime import datetime, timezone

from app.api.routes import router as routes
from app.ingestion.normalization import normalize_event
from app.models.detection import Batch


def test_network_inventory_event_preserves_neighbor_snapshot():
    record = {
        "source": "log",
        "source_type": "network_inventory",
        "platform": "generic",
        "timestamp": "2026-11-07T00:00:00Z",
        "EventData": {
            "neighbors": [
                {
                    "ip": "192.0.2.10",
                    "mac": "00-11-22-33-44-55",
                    "hostname": "lab-printer",
                    "state": "Reachable",
                    "interface": "Ethernet",
                    "type_guess": "Printer",
                    "type_confidence": "low",
                }
            ]
        },
        "Message": "Passive Windows neighbor-table snapshot",
    }
    event = Batch(
        agent_id="inventory-test",
        hostname="lab-host",
        events=[normalize_event(record)],
    ).events[0]

    assert event.source_type == "network_inventory"
    assert event.fields["neighbors"][0]["ip"] == "192.0.2.10"


def test_network_inventory_endpoint_returns_latest_snapshot(monkeypatch):
    timestamp = datetime(2026, 11, 7, tzinfo=timezone.utc)
    record = {
        "event_time": timestamp,
        "hostname": "lab-host",
        "normalized_event": {
                "fields": {
                    "neighbors": [
                        {
                            "ip": "192.0.2.10",
                            "mac": "00-11-22-33-44-55",
                            "type_guess": "Printer",
                            "type_confidence": "low",
                        }
                    ]
                }
        },
    }

    def get_events(*, limit, source_type):
        assert limit == 1
        assert source_type == "network_inventory"
        return [record]

    monkeypatch.setattr(routes, "_lookup_mac_vendor", lambda _mac: "Example Vendor")
    monkeypatch.setattr(routes.database, "get_ingested_events", get_events)
    result = routes.get_network_inventory()

    assert result["available"] is True
    assert result["collector_hostname"] == "lab-host"
    assert result["snapshot_at"] == timestamp.isoformat()
    assert result["devices"][0]["ip"] == "192.0.2.10"
    assert result["devices"][0]["vendor"] == "Example Vendor"
    assert result["devices"][0]["type_guess"] == "Printer"


def test_network_inventory_endpoint_returns_empty_state(monkeypatch):
    monkeypatch.setattr(routes.database, "get_ingested_events", lambda **_kwargs: [])

    assert routes.get_network_inventory() == {
        "available": False,
        "snapshot_at": None,
        "collector_hostname": None,
        "devices": [],
    }
