from fastapi.testclient import TestClient

from app.api.routes import reports
from app.api.routes.router import _require_suppression_reader
from app.main import app


client = TestClient(app)
EXPECTED_RULE_COUNT = 624
KEY_RULE_IDS = {9215, 9301}


def _assert_complete_inventory(rows, id_field="rule_id"):
    ids = {int(row[id_field]) for row in rows}
    assert len(rows) == EXPECTED_RULE_COUNT
    assert len(ids) == EXPECTED_RULE_COUNT
    assert KEY_RULE_IDS <= ids
    return ids


def test_rule_state_coverage_heatmap_and_reports_share_complete_inventory(
    monkeypatch,
):
    monkeypatch.setitem(
        app.dependency_overrides,
        _require_suppression_reader,
        lambda: {
            "sub": "inventory-test",
            "preferred_username": "inventory-test",
            "realm_access": {"roles": ["analyst"]},
        },
    )
    state_response = client.get("/api/detection/rules/state")
    assert state_response.status_code == 200
    state_ids = _assert_complete_inventory(state_response.json())

    rules_response = client.get("/api/detection/rules")
    assert rules_response.status_code == 200
    assert _assert_complete_inventory(rules_response.json()) == state_ids

    coverage_response = client.get("/api/detection/coverage")
    assert coverage_response.status_code == 200
    coverage = coverage_response.json()
    assert coverage["summary"]["total_rules"] == EXPECTED_RULE_COUNT
    assert _assert_complete_inventory(coverage["rule_inventory"], "id") == state_ids

    matrix_response = client.get("/api/detection/mitre/matrix")
    assert matrix_response.status_code == 200
    matrix = matrix_response.json()
    matrix_ids = {
        int(rule_id)
        for tactic in matrix["tactics"]
        for technique in tactic["techniques"]
        for rule_id in technique["mapped_rule_ids"]
    }
    matrix_ids.update(
        int(rule["rule_id"]) for rule in matrix["unmapped_rules"]
    )
    assert matrix["summary"]["total_rules"] == EXPECTED_RULE_COUNT
    assert matrix_ids == state_ids

    detection_rows, columns = reports._report_rows(
        "detection_rules", {"environment": "dev", "limit": 1000}
    )
    assert columns[0] == "rule_id"
    assert _assert_complete_inventory(detection_rows) == state_ids

    monkeypatch.setattr(reports.database, "get_alerts", lambda **_kwargs: [])
    monkeypatch.setattr(reports.database, "get_cases", lambda: [])
    monkeypatch.setattr(reports.database, "get_audit_history", lambda **_kwargs: [])
    for report_type in ("nist_csf", "soc2", "pci_dss"):
        compliance_rows, columns = reports._report_rows(
            report_type, {"environment": "dev", "limit": 1000}
        )
        assert "detectionRuleCount" in columns
        rule_counts = [
            row["detectionRuleCount"]
            for row in compliance_rows
            if row["detectionRuleCount"]
        ]
        assert rule_counts
        assert all(count == EXPECTED_RULE_COUNT for count in rule_counts)
