from datetime import datetime, timezone
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.oidc import require_analyst
from app.main import app
from app.models.database_models import ApplicationState, Base, DetectionRuleState
from app.repositories import database
from app.services import mitre_heatmap

client = TestClient(app)


@pytest.fixture
def mitre_test_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    mitre_heatmap.clear_matrix_cache()
    yield engine
    mitre_heatmap.clear_matrix_cache()
    engine.dispose()


def _set_actor(monkeypatch, subject="mitre-analyst"):
    monkeypatch.setitem(
        app.dependency_overrides,
        require_analyst,
        lambda: {
            "sub": subject,
            "preferred_username": subject,
            "realm_access": {"roles": ["analyst"]},
        },
    )


def test_matrix_uses_pinned_snapshot_and_reports_real_source_categories(
    mitre_test_database,
):
    response = client.get("/api/detection/mitre/matrix")

    assert response.status_code == 200
    matrix = response.json()
    assert matrix["attack_release"] == "14.1"
    assert matrix["source_snapshot"]["revision"] == "a877bf5144c5188b102eb035a8959ff68feddd7b"
    assert len(matrix["tactics"]) == 14
    assert [tactic["id"] for tactic in matrix["tactics"]] == [
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    ]
    assert matrix["summary"]["total_techniques"] == 625
    assert matrix["summary"]["total_rules"] == 626
    assert matrix["source_rule_counts"] == {
        "sigma": 593,
        "correlation": 32,
        "threat-intel": 1,
    }
    assert sum(matrix["source_rule_counts"].values()) == matrix["summary"]["total_rules"]
    assert matrix["unknown_mappings"] == []
    assert matrix["summary"]["subtechnique_total"] == 424
    assert matrix["summary"]["subtechnique_percentage"] == 74.8
    assert all(
        rule["source"] in {"sigma", "correlation", "threat-intel"}
        for rule in matrix["unmapped_rules"]
    )
    heartbeat = client.get(
        "/api/detection/mitre/techniques/T1562.006",
        params={"source": "correlation"},
    ).json()
    assert [rule["rule_id"] for rule in heartbeat["rules"]] == [9215]


def test_source_filter_parent_rollup_and_detail_activity_limitation(
    mitre_test_database,
):
    response = client.get(
        "/api/detection/mitre/techniques/T1074",
        params={"source": ["sigma", "correlation"]},
    )

    assert response.status_code == 200
    detail = response.json()
    assert detail["technique"]["coverage_state"] == "covered"
    assert detail["mapping"]["direct_rule_ids"] == [5509, 5510, 9225]
    assert detail["mapping"]["rollup_rule_ids"] == [5994, 6051, 9224, 9226, 9227]
    assert all(rule["activity_available"] is False for rule in detail["rules"])
    assert all(rule["last_fired_at"] is None and rule["hit_count"] is None for rule in detail["rules"])

    correlation_only = client.get(
        "/api/detection/mitre/matrix",
        params=[("source", "correlation")],
    ).json()
    credential_access = next(
        tactic for tactic in correlation_only["tactics"]
        if tactic["id"] == "credential-access"
    )
    ssh_bruteforce = next(
        technique for technique in credential_access["techniques"]
        if technique["id"] == "T1110.001"
    )
    assert ssh_bruteforce["direct_rule_ids"] == [1100, 1201]
    assert correlation_only["filters"]["sources"] == ["correlation"]

    threat_intel_only = client.get(
        "/api/detection/mitre/matrix",
        params={"source": "threat-intel"},
    ).json()
    assert threat_intel_only["summary"]["total_techniques"] == 625
    assert threat_intel_only["summary"]["none"] == 625
    assert [rule["rule_id"] for rule in threat_intel_only["unmapped_rules"]] == [9301]


def test_disabled_and_scope_suppressed_rules_are_partial_without_scope_data(
    mitre_test_database,
):
    with database.SessionLocal() as session:
        session.add(
            DetectionRuleState(
                rule_id=5147,
                environment="dev",
                enabled=False,
                tuning={},
                reason="Test disabled mapping",
                updated_by_sub="test",
                updated_by_username="test",
                updated_at=datetime.now(timezone.utc),
            )
        )
        session.add(
            ApplicationState(
                state_key="dashboard",
                payload={
                    "detection_suppressions": [{
                        "id": 1,
                        "rule_id": 1001,
                        "hostname": "internal-host.example",
                        "user_name": "sensitive-user",
                        "active": True,
                        "expires_at": None,
                    }]
                },
            )
        )
        session.commit()

    disabled = client.get(
        "/api/detection/mitre/techniques/T1110.002",
        params={"source": "sigma"},
    ).json()
    assert disabled["technique"]["coverage_state"] == "partial"
    assert disabled["rules"][0]["enabled"] is False
    assert disabled["rules"][0]["rule_id"] == 5147
    layer = client.get(
        "/api/detection/mitre/navigator",
        params={"source": "sigma"},
    ).json()
    disabled_layer_entry = next(
        item for item in layer["techniques"]
        if item["techniqueID"] == "T1110.002"
    )
    assert disabled_layer_entry["score"] == 50
    assert "disabled rule IDs: 5147" in disabled_layer_entry["comment"]
    filtered_layer = client.get(
        "/api/detection/mitre/navigator",
        params={"source": "sigma", "state": "partial", "q": "5147"},
    ).json()
    assert [item["techniqueID"] for item in filtered_layer["techniques"]] == [
        "T1110",
        "T1110.002",
    ]

    suppressed = client.get(
        "/api/detection/mitre/techniques/T1110.001",
        params={"source": "sigma"},
    )
    assert suppressed.status_code == 200
    body = suppressed.json()
    assert body["technique"]["coverage_state"] == "partial"
    assert any(rule["active_suppression_count"] == 1 for rule in body["rules"])
    assert "internal-host.example" not in suppressed.text
    assert "sensitive-user" not in suppressed.text
    suppressed_layer_entry = next(
        item for item in layer["techniques"]
        if item["techniqueID"] == "T1110.001"
    )
    assert "scope-suppressed rule IDs: 1001" in suppressed_layer_entry["comment"]


def test_unknown_ids_are_reported_but_not_added_to_the_technique_universe():
    reference = {
        "source": "offline-test",
        "source_revision": "test-revision",
        "collection_modified": "2023-11-14T14:00:00Z",
        "domain": "enterprise-attack",
        "techniques": [{
            "id": "T1000",
            "name": "Example",
            "tactic": "execution",
            "tactics": ["execution"],
            "subtechnique": False,
            "parent": None,
            "platforms": ["Windows"],
        }],
    }
    result = mitre_heatmap.assemble_matrix(
        rules=[{
            "id": 77,
            "desc": "Unknown mapping fixture",
            "source": "log",
            "metadata": {"sigma_id": "fixture"},
            "tags": ["attack.t9999"],
        }],
        reference=reference,
        rule_states={},
        suppressions=[],
        environment="dev",
        sources=("sigma",),
        include_subtechniques=True,
    )

    assert result["summary"]["total_techniques"] == 1
    assert result["unknown_mappings"] == [{"technique_id": "T9999", "rule_ids": [77]}]
    assert result["unmapped_rules"][0]["unknown_technique_ids"] == ["T9999"]
    assert all(
        technique["id"] != "T9999"
        for tactic in result["tactics"]
        for technique in tactic["techniques"]
    )


def test_matrix_endpoint_preserves_unknown_ids_and_reference_rule_ids(
    monkeypatch,
    mitre_test_database,
):
    monkeypatch.setattr(mitre_heatmap, "_all_rules", lambda: [{
        "id": 77,
        "desc": "Unknown mapping fixture",
        "source": "log",
        "metadata": {"sigma_id": "fixture"},
        "tags": ["attack.t9999"],
    }])
    mitre_heatmap.clear_matrix_cache()

    response = client.get("/api/detection/mitre/matrix")

    assert response.status_code == 200
    matrix = response.json()
    assert matrix["unknown_mappings"] == [
        {"technique_id": "T9999", "rule_ids": [77]}
    ]
    assert matrix["unmapped_rules"] == [{
        "rule_id": 77,
        "title": "Unknown mapping fixture",
        "source": "sigma",
        "unknown_technique_ids": ["T9999"],
    }]


def test_detail_validation_unknown_technique_and_source_validation(
    mitre_test_database,
):
    assert client.get("/api/detection/mitre/techniques/bad-id").status_code == 422
    unknown = client.get("/api/detection/mitre/techniques/T9999")
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "technique_not_found"
    assert client.get(
        "/api/detection/mitre/matrix",
        params={"source": "unknown"},
    ).status_code == 422
    assert client.get(
        "/api/detection/mitre/matrix",
        params={"environment": "prod-ish"},
    ).status_code == 422


def test_analyst_authentication_is_required(monkeypatch, mitre_test_database):
    prior = app.dependency_overrides.pop(require_analyst, None)
    try:
        assert client.get("/api/detection/mitre/matrix").status_code == 401

        def forbidden():
            raise HTTPException(status_code=403, detail="Analyst role required")

        monkeypatch.setitem(app.dependency_overrides, require_analyst, forbidden)
        assert client.get("/api/detection/mitre/matrix").status_code == 403
    finally:
        app.dependency_overrides.pop(require_analyst, None)
        if prior is not None:
            app.dependency_overrides[require_analyst] = prior


def test_navigator_export_scores_match_matrix_and_contains_snapshot_notice(
    mitre_test_database,
):
    matrix = client.get(
        "/api/detection/mitre/matrix",
        params={"source": ["sigma", "correlation"], "environment": "dev"},
    ).json()
    layer_response = client.get(
        "/api/detection/mitre/navigator",
        params=[("source", "sigma"), ("source", "correlation"), ("environment", "dev")],
    )

    assert layer_response.status_code == 200
    layer = layer_response.json()
    assert layer["versions"] == {"attack": "14", "navigator": "5.1.0", "layer": "4.5"}
    assert len(layer["techniques"]) == matrix["summary"]["total_techniques"]
    scores = {item["techniqueID"]: item["score"] for item in layer["techniques"]}
    row_by_id = {
        technique["id"]: technique
        for tactic in matrix["tactics"]
        for technique in tactic["techniques"]
    }
    assert scores["T1074"] == {
        "covered": 100,
        "partial": 50,
        "none": 0,
    }[row_by_id["T1074"]["coverage_state"]]
    assert "a877bf5144c5188b102eb035a8959ff68feddd7b" in layer["description"]
    assert mitre_heatmap.EFFECTIVENESS_DISCLAIMER in layer["description"]
    assert "MITRE Corporation" in layer["description"]
    assert "Mapping only" in layer["techniques"][0]["comment"]
    filtered_layer = client.get(
        "/api/detection/mitre/navigator",
        params={"source": "sigma", "state": "covered", "q": "T1003.001"},
    ).json()
    assert [item["techniqueID"] for item in filtered_layer["techniques"]] == ["T1003.001"]


def test_statement_timeout_maps_to_structured_504(monkeypatch, mitre_test_database):
    class CancelledQuery(Exception):
        pgcode = "57014"

    def timeout(_environment):
        raise OperationalError("SELECT ...", {}, CancelledQuery())

    monkeypatch.setattr(database, "get_mitre_coverage_inputs", timeout)
    mitre_heatmap.clear_matrix_cache()
    response = client.get("/api/detection/mitre/matrix")

    assert response.status_code == 504
    body = response.json()
    assert body["error"]["code"] == "mitre_coverage_timeout"
    assert body["error"]["message"] == "The MITRE coverage state query timed out."
    assert body["error"]["detail"] == "The MITRE coverage state query timed out."
    assert body["detail"] == "The MITRE coverage state query timed out."


def test_matrix_cache_isolated_by_source_environment_and_analyst(
    monkeypatch,
    mitre_test_database,
):
    calls = []

    def get_inputs(environment):
        calls.append(environment)
        return {"rule_states": {}, "suppressions": []}

    monkeypatch.setattr(database, "get_mitre_coverage_inputs", get_inputs)
    mitre_heatmap.clear_matrix_cache()
    _set_actor(monkeypatch, "analyst-a")
    assert client.get("/api/detection/mitre/matrix?source=sigma").status_code == 200
    assert client.get("/api/detection/mitre/matrix?source=sigma").status_code == 200
    assert client.get("/api/detection/mitre/matrix?source=correlation").status_code == 200

    _set_actor(monkeypatch, "analyst-b")
    assert client.get("/api/detection/mitre/matrix?source=sigma").status_code == 200
    assert len(calls) == 3


def test_rate_limit_returns_429_and_resets_after_window(
    monkeypatch,
    mitre_test_database,
):
    now = [100.0]
    limiter = mitre_heatmap.SlidingWindowLimiter(
        limit=1,
        window_seconds=60,
        clock=lambda: now[0],
    )
    monkeypatch.setattr(mitre_heatmap, "mitre_rate_limiter", limiter)
    response = client.get("/api/detection/mitre/matrix")
    assert response.status_code == 200

    limited = client.get("/api/detection/mitre/matrix")
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "mitre_rate_limited"
    assert limited.headers["Retry-After"] == "60"

    now[0] += 61
    assert client.get("/api/detection/mitre/matrix").status_code == 200


@pytest.mark.parametrize("path", ["matrix", "techniques/T1110", "navigator"])
def test_coverage_defaults_to_the_environment_the_server_runs(
    monkeypatch,
    mitre_test_database,
    path,
):
    _set_actor(monkeypatch, f"default-environment-{path}")
    monkeypatch.setenv("DETECTION_ENVIRONMENT", "prod")
    requested = []

    def get_inputs(environment):
        requested.append(environment)
        return {"rule_states": {}, "suppressions": []}

    monkeypatch.setattr(database, "get_mitre_coverage_inputs", get_inputs)

    assert client.get(f"/api/detection/mitre/{path}").status_code == 200
    assert client.get(
        f"/api/detection/mitre/{path}",
        params={"environment": "dev"},
    ).status_code == 200
    assert requested == ["prod", "dev"]
