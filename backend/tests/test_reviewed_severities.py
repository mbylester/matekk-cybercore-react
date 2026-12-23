"""Severities the project owner approved for rules that also match ordinary activity."""
import pytest

from app.rules.sigma_loader import load_sigma_rules

LOW, MEDIUM, HIGH = 3, 6, 10
REVIEWED = {
    # Were critical.
    5697: MEDIUM, 5839: MEDIUM, 5896: MEDIUM, 5634: MEDIUM, 5788: MEDIUM,
    5855: HIGH, 5743: HIGH, 5887: HIGH,
    # Were high.
    6003: LOW, 6002: MEDIUM, 6010: MEDIUM, 6012: MEDIUM, 5132: MEDIUM,
    5133: MEDIUM, 5128: MEDIUM, 5138: MEDIUM, 5169: MEDIUM, 5204: MEDIUM,
    5859: MEDIUM, 5909: MEDIUM, 5780: MEDIUM, 5898: MEDIUM, 5729: MEDIUM,
}


@pytest.mark.parametrize("rule_id", sorted(REVIEWED))
def test_reviewed_rule_has_its_approved_severity(rule_id):
    rule = next(item for item in load_sigma_rules() if item["id"] == rule_id)
    assert rule["level"] == REVIEWED[rule_id]
