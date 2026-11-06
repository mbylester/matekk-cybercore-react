"""Export ATT&CK coverage from the live rule catalog and collector profile."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.mitre_coverage import get_mitre_coverage

ATTACK_VERSION = "16"


def build_coverage_artifacts() -> tuple[dict[str, Any], dict[str, Any]]:
    coverage = get_mitre_coverage()
    techniques = coverage["techniques"]
    rules = []
    for technique in techniques:
        for rule in technique["rules"]:
            rules.append(
                {
                    "id": rule["id"],
                    "name": rule["description"],
                    "mitre": technique["id"],
                    "source": " ".join(
                        value
                        for value in (rule["platform"], rule["source"])
                        if value
                    ),
                    "fields": rule["required_fields"],
                }
            )
    rules.sort(key=lambda rule: (rule["id"], rule["mitre"]))

    matrix = {
        "generated_at": datetime.now(timezone.utc).date().isoformat(),
        "attack_version": ATTACK_VERSION,
        "domain": "enterprise-attack",
        "description": (
            "Rule mappings from the live rule catalog. Coverage state also "
            "requires referenced tests and configured collector telemetry."
        ),
        "rules": rules,
        "summary": {
            "total_rules": len({rule["id"] for rule in rules}),
            "unique_techniques": len({rule["mitre"] for rule in rules}),
            **coverage["summary"],
        },
    }

    navigator_techniques = []
    for technique in techniques:
        if technique["attack_validated"]:
            score, color = 100, "#2ecc71"
        elif technique["covered"]:
            score, color = 40, "#f1c40f"
        elif technique["has_rule"] or technique["has_telemetry"]:
            score, color = 20, "#f1c40f"
        else:
            score, color = 0, "#e74c3c"
        rule_ids = ", ".join(str(rule_id) for rule_id in technique["rule_ids"])
        comment_parts = [
            f"Rules: {rule_ids or 'none'}",
            f"tests: {'present' if technique['has_tests'] else 'missing'}",
            f"configured telemetry: {'present' if technique['has_telemetry'] else 'missing'}",
            (
                "independently validated"
                if technique["attack_validated"]
                else "not independently validated"
            ),
        ]
        navigator_techniques.append(
            {
                "techniqueID": technique["id"],
                "score": score,
                "color": color,
                "comment": "; ".join(comment_parts),
                "enabled": True,
            }
        )

    layer = {
        "name": "MATEKK CyberCore ATT&CK Coverage",
        "versions": {"attack": ATTACK_VERSION, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Scores reflect loaded rules, named tests, and configured telemetry; "
            "yellow is incomplete or unvalidated, green requires independent "
            "evaluation evidence."
        ),
        "filters": {"platforms": ["Windows", "Linux"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": navigator_techniques,
        "gradient": {
            "colors": ["#e74c3c", "#f1c40f", "#2ecc71"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "No rule or telemetry coverage", "color": "#e74c3c"},
            {
                "label": "Rule/telemetry coverage; incomplete or unvalidated",
                "color": "#f1c40f",
            },
            {"label": "Independently validated", "color": "#2ecc71"},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return matrix, layer


def main() -> None:
    matrix, layer = build_coverage_artifacts()
    for filename, artifact in (
        ("attack_coverage.json", matrix),
        ("attack_navigator_layer.json", layer),
    ):
        (BACKEND_ROOT / filename).write_text(
            json.dumps(artifact, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"generated {matrix['summary']['total_rules']} rules across "
        f"{matrix['summary']['unique_techniques']} techniques"
    )


if __name__ == "__main__":
    main()
