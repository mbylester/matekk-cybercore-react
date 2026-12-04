"""Export ATT&CK coverage from the live rule catalog and collector profile."""
import json
import sys
import csv
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.mitre_coverage import ATTACK_RELEASE, ATTACK_VERSION, get_mitre_coverage
GAP_CSV_COLUMNS = (
    "technique_id",
    "name",
    "tactic",
    "has_rule",
    "has_test",
    "has_telemetry",
    "status",
    "data_source_needed",
    "platform",
)


def build_gap_csv(coverage: dict[str, Any]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(GAP_CSV_COLUMNS)
    for technique in coverage["techniques"]:
        if technique["status"] == "fully_covered":
            continue
        out_of_scope_reason = technique.get("out_of_scope_reason")
        telemetry = technique.get("telemetry", [])
        if out_of_scope_reason:
            data_source_needed = out_of_scope_reason
        elif telemetry:
            data_source_needed = "; ".join(
                f"{source['channel']} EventID {','.join(source['event_ids'])}: "
                f"{'configured and rule-compatible' if source['configured'] and source['rule_compatible'] else 'configured but rule-incompatible' if source['configured'] else 'not configured in selected profile'}"
                for source in telemetry
            )
        else:
            data_source_needed = (
                "Unassessed: no technique-specific telemetry alternative is mapped."
            )
        platforms = []
        for platform in technique.get("platforms", []):
            normalized = platform.casefold()
            if normalized == "pre":
                value = "Out of telemetry scope"
            elif any(term in normalized for term in ("cloud", "office 365", "google workspace", "iaas", "saas", "azure ad")):
                value = "Cloud"
            elif any(term in normalized for term in ("network", "router", "firewall")):
                value = "Network"
            else:
                value = platform
            if value not in platforms:
                platforms.append(value)
        writer.writerow(
            (
                technique["id"],
                technique["name"],
                technique["tactic"],
                str(technique["has_rule"]).lower(),
                str(technique["has_tests"]).lower(),
                str(technique["has_telemetry"]).lower(),
                technique["status"].replace("_", " "),
                data_source_needed,
                "; ".join(platforms) or "Unknown",
            )
        )
    return output.getvalue()


def build_navigator_layer(coverage: dict[str, Any]) -> dict[str, Any]:
    navigator_techniques = []
    for technique in coverage["techniques"]:
        not_applicable = technique["status"] == "not_applicable"
        if not_applicable:
            score, color = 0, "#808080"
        elif technique["attack_validated"]:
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
                f"not applicable: {technique['out_of_scope_reason']}"
                if not_applicable
                else (
                    "independently validated"
                    if technique["attack_validated"]
                    else "not independently validated"
                )
            ),
        ]
        navigator_techniques.append(
            {
                "techniqueID": technique["id"],
                "score": score,
                "color": color,
                "comment": "; ".join(comment_parts),
                "enabled": not not_applicable,
            }
        )

    return {
        "name": "MATEKK CyberCore ATT&CK Coverage",
        "versions": {"attack": ATTACK_VERSION, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Scores reflect loaded rules, named tests, and configured telemetry; "
            "green requires independent evaluation evidence. Gray disabled "
            "techniques are out of telemetry scope."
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
            {"label": "Not applicable / out of telemetry scope", "color": "#808080"},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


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
        "attack_version": ATTACK_RELEASE,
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

    layer = build_navigator_layer(coverage)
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
    gap_csv_path = BACKEND_ROOT.parent / "docs" / "attack-coverage-after.csv"
    with gap_csv_path.open("w", encoding="utf-8-sig", newline="") as gap_csv_file:
        gap_csv_file.write(build_gap_csv(get_mitre_coverage()))
    print(
        f"generated {matrix['summary']['total_rules']} rules across "
        f"{matrix['summary']['unique_techniques']} techniques"
    )


if __name__ == "__main__":
    main()
