"""Phase 4: convert approved non-Sigma sources into Sigma-backed runtime rules.

The first run parses the Phase 3 source definitions and writes a frozen baseline.
Later runs regenerate from that baseline so the legacy Python/YAML sources can be
de-duplicated without losing the original detection specifications.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from tools.migrate.phase1_tactic_layout import RECONCILIATION_PATH, _md  # noqa: E402
from tools.migrate.phase2_schema_normalization import (  # noqa: E402
    CANONICAL_KEYS,
    _dump,
    _load_attack_names,
)
from tools.migrate.phase3_source_inventory import (  # noqa: E402
    HARDCODED_CORRELATION_PATH,
    HARDCODED_THREAT_INTEL_PATH,
    INVENTORY_PATH,
    PYTHON_RULES_PATH,
    SOURCE_FILES,
    YAML_CORRELATIONS_PATH,
    PHASE5_BASELINE_PATH,
    PHASE5_FIXTURE_BASELINE_PATH,
    PHASE6_BASELINE_PATH,
    PHASE6_FIXTURE_BASELINE_PATH,
    _assigned_names,
    _call_name,
    _call_values,
    _json_text,
    _literal,
    _phase5_state,
    _phase6_state,
    _repo_rel,
    _source_hashes,
    _verify_sigma_baseline,
    _write_if_changed,
)
from tools.migrate.snapshot_fixture_matches import build_snapshot  # noqa: E402

BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase4_conversion.json"
REPORT_PATH = REPO_ROOT / "reports" / "source_conversion.md"
CONVERTED_ROOT = BACKEND_ROOT / "app" / "rules" / "sigma_converted"
FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "fixture_match_baseline.json"
THREAT_INTEL_REL = (
    "backend/app/rules/sigma_converted/threat_intel/"
    "9301_local_threat_intelligence_indicator_match.yml"
)

LEVEL_NAMES = {
    1: "informational",
    3: "low",
    6: "medium",
    10: "high",
    13: "critical",
}
_LEVEL_BY_NAME = {value: key for key, value in LEVEL_NAMES.items()}
_SOURCE_KIND_LABELS = {
    "python_builtin": "Python built-in",
    "python_correlation": "Python correlation",
    "yaml_correlation": "YAML correlation",
    "hardcoded_correlation": "Hardcoded correlation",
}
_RUNTIME_LABELS = {
    "matcher": "single-event matcher",
    "count_group": "count/group correlation",
    "event_transition": "failure-to-success correlation",
    "sequence": "ordered sequence",
    "first_seen": "first-seen correlation",
    "heartbeat": "heartbeat watchdog",
}
_ALLOWED_SOURCE_CHANGES = {
    _repo_rel(PYTHON_RULES_PATH),
    _repo_rel(YAML_CORRELATIONS_PATH),
    _repo_rel(HARDCODED_CORRELATION_PATH),
    _repo_rel(HARDCODED_THREAT_INTEL_PATH),
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(payload: Any) -> str:
    return _sha256_text(_json_text(payload))


def _source_text(path: Path) -> str:
    """Return the Phase 3 source text even after Phase 4 de-duplicates the file."""
    relative = _repo_rel(path)
    try:
        return subprocess.check_output(
            ["git", "show", f"HEAD:{relative}"],
            cwd=REPO_ROOT,
            text=True,
            encoding="utf-8",
        )
    except (OSError, subprocess.CalledProcessError):
        return path.read_text(encoding="utf-8")


def _phase3_source_hashes() -> dict[str, str]:
    data = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    hashes = data.get("source_files")
    if not isinstance(hashes, dict) or not hashes:
        raise RuntimeError(f"{_repo_rel(INVENTORY_PATH)}: missing source_files baseline")
    return dict(hashes)


def _level_name(level: int) -> str:
    if level in LEVEL_NAMES:
        return LEVEL_NAMES[level]
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _confidence(level: int) -> str:
    if level >= 10:
        return "high"
    if level >= 6:
        return "medium"
    return "low"


def _slug(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", title.casefold()).strip("_")
    return slug or "rule"


def _write_plain_if_changed(path: Path, text: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return True


def _parse_python_sources() -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
    tree = ast.parse(_source_text(PYTHON_RULES_PATH))
    builtins: dict[int, dict[str, Any]] = {}
    correlations: dict[int, dict[str, Any]] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and _call_name(node.value) == "extend"
            and isinstance(node.value.func, ast.Attribute)
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.value.id == "RULES"
            and node.value.args
            and isinstance(node.value.args[0], ast.List)
        ):
            for element in node.value.args[0].elts:
                values = _call_values(element)
                rule_id = values.get("id")
                if type(rule_id) is int:
                    builtins[rule_id] = values
        if isinstance(node, ast.Assign) and "CORRELATION" in _assigned_names(node):
            if not isinstance(node.value, ast.Dict):
                raise RuntimeError(f"{_repo_rel(PYTHON_RULES_PATH)}: CORRELATION must be a literal mapping")
            for key, value in zip(node.value.keys, node.value.values):
                values = _call_values(value)
                rule_id = _literal(key)
                if type(rule_id) is not int:
                    rule_id = values.get("id")
                if type(rule_id) is int:
                    correlations[rule_id] = values
    if len(builtins) != 20 or set(correlations) != {1100, 1201}:
        raise RuntimeError("Phase 4 could not recover the original Python rule sources")
    return builtins, correlations


def _parse_yaml_correlations() -> dict[int, dict[str, Any]]:
    yaml = YAML(typ="safe")
    data = yaml.load(_source_text(YAML_CORRELATIONS_PATH))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise RuntimeError(f"{_repo_rel(YAML_CORRELATIONS_PATH)}: expected version 1")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise RuntimeError(f"{_repo_rel(YAML_CORRELATIONS_PATH)}: rules must be a list")
    result: dict[int, dict[str, Any]] = {}
    for rule in rules:
        if not isinstance(rule, dict) or type(rule.get("id")) is not int:
            raise RuntimeError(f"{_repo_rel(YAML_CORRELATIONS_PATH)}: invalid correlation rule")
        result[rule["id"]] = rule
    return result


def _parse_heartbeat() -> dict[str, Any]:
    tree = ast.parse(_source_text(HARDCODED_CORRELATION_PATH))
    function = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "check_heartbeat"
        ),
        None,
    )
    if function is None:
        raise RuntimeError(f"{_repo_rel(HARDCODED_CORRELATION_PATH)}: check_heartbeat not found")
    defaults: dict[str, Any] = {}
    positional = function.args.args[-len(function.args.defaults):] if function.args.defaults else []
    for argument, value in zip(positional, function.args.defaults):
        defaults[argument.arg] = _literal(value)
    for argument, value in zip(function.args.kwonlyargs, function.args.kw_defaults):
        if value is not None:
            defaults[argument.arg] = _literal(value)
    if set(defaults) != {"silence_threshold", "heartbeat_max_age"}:
        raise RuntimeError(f"{_repo_rel(HARDCODED_CORRELATION_PATH)}: unexpected heartbeat defaults")
    signal = next(
        (
            node
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and _call_name(node) == "CorrelationSignal"
        ),
        None,
    )
    if signal is None:
        raise RuntimeError(f"{_repo_rel(HARDCODED_CORRELATION_PATH)}: CorrelationSignal not found")
    values = _call_values(signal)
    evidence = values.get("evidence")
    expression = evidence.get("__expression__") if isinstance(evidence, dict) else ""
    required_fragments = (
        "Watchdog=",
        "Host={hostname}",
        "SilenceSeconds={int(silence_seconds)}",
        "HeartbeatAge={int(now_ts - prev_hb)}",
    )
    if not all(fragment in str(expression) for fragment in required_fragments):
        raise RuntimeError(f"{_repo_rel(HARDCODED_CORRELATION_PATH)}: unexpected heartbeat evidence expression")
    return {
        "id": values.get("rule_id"),
        "title": values.get("title"),
        "level": values.get("level"),
        "mitre": list(values.get("mitre") or []),
        "silence_threshold": defaults.get("silence_threshold"),
        "heartbeat_max_age": defaults.get("heartbeat_max_age"),
    }


def _eligible_inventory() -> dict[int, dict[str, Any]]:
    data = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    counts = data.get("counts", {})
    if counts.get("in") != (
        counts.get("migrated", 0) + counts.get("merged", 0) + counts.get("quarantined", 0)
    ):
        raise RuntimeError("Phase 3 reconciliation invariant failed")
    eligible = [item for item in data.get("sources", []) if item.get("state") == "migrated"]
    if len(eligible) != 51:
        raise RuntimeError(f"expected 51 migrated sources, found {len(eligible)}")
    result: dict[int, dict[str, Any]] = {}
    for item in eligible:
        rule_id = item.get("rule_id")
        if type(rule_id) is not int or rule_id in result:
            raise RuntimeError(f"duplicate or invalid eligible rule_id {rule_id!r}")
        result[rule_id] = item
    return result


def _stage_fields(stage_ids: list[int], rules_by_id: dict[int, dict[str, Any]]) -> list[str]:
    fields: set[str] = set()
    for stage_id in stage_ids:
        rule = rules_by_id.get(stage_id)
        if rule is None:
            raise RuntimeError(f"correlation references unknown rule {stage_id}")
        fields.update(rule["metadata"].get("required_fields", []))
    return sorted(fields)


def _logsource_for(rule_id: int, source_kind: str, source: Any, platform: Any) -> dict[str, Any]:
    if rule_id == 1100:
        return {"product": "linux", "service": "auth", "category": "authentication"}
    if rule_id == 1201:
        return {"product": "windows", "service": "security", "category": "authentication"}
    if source_kind == "python_builtin":
        if platform == "linux" and source == "process":
            return {"product": "linux", "service": "process", "category": "process_creation"}
        if platform == "windows" and source == "process":
            return {
                "product": "windows",
                "service": ["security", "sysmon"],
                "category": "process_creation",
            }
        if platform == "linux" and source == "log":
            return {"product": "linux", "service": "syslog", "category": "audit"}
    if source_kind in {"yaml_correlation", "hardcoded_correlation"}:
        return {"product": "windows", "service": "security", "category": "process_creation"}
    raise RuntimeError(f"rule {rule_id}: unsupported source/platform mapping {source!r}/{platform!r}")


def _detection_for(runtime: dict[str, Any], regex: str | None) -> dict[str, Any]:
    kind = runtime["type"]
    if kind == "matcher":
        return {"selection": {"log|re": regex}, "condition": "selection"}
    if kind == "event_transition":
        return {
            "selection_failure": {"EventID": str(runtime["failure_event_id"])},
            "selection_success": {"EventID": str(runtime["success_event_id"])},
            "condition": "selection_failure or selection_success",
        }
    return {"selection": {"log|re": "."}, "condition": "selection"}


def _build_specs() -> list[dict[str, Any]]:
    inventory = _eligible_inventory()
    builtins, python_correlations = _parse_python_sources()
    yaml_correlations = _parse_yaml_correlations()
    heartbeat = _parse_heartbeat()
    attack_names = _load_attack_names()

    from app.rules.sigma_loader import load_sigma_rules

    rules_by_id = {rule["id"]: rule for rule in load_sigma_rules()}

    specs: list[dict[str, Any]] = []
    for rule_id in sorted(inventory):
        item = inventory[rule_id]
        source_kind = item["source_kind"]
        techniques = [str(value) for value in item["techniques"]]
        if not techniques:
            raise RuntimeError(f"rule {rule_id}: missing ATT&CK technique")
        primary = techniques[0]
        tactic = item.get("primary_tactic")
        if tactic not in {
            "reconnaissance",
            "resource_development",
            "initial_access",
            "execution",
            "persistence",
            "privilege_escalation",
            "defense_evasion",
            "credential_access",
            "discovery",
            "lateral_movement",
            "collection",
            "command_and_control",
            "exfiltration",
            "impact",
        }:
            raise RuntimeError(f"rule {rule_id}: unusable tactic {tactic!r}")
        level = item.get("level")
        if type(level) is not int or not 0 <= level <= 15:
            raise RuntimeError(f"rule {rule_id}: unusable level {level!r}")

        description = item.get("description")
        if (
            not isinstance(description, str)
            or not description.strip()
            or "__expression__" in description
            or description.lstrip().startswith(("f'", 'f"'))
        ):
            description = item["title"]
        mitre_name = (
            attack_names.get(primary)
            or (
                builtins.get(rule_id, {}).get("mitre") or {}
            ).get("name")
            or (
                python_correlations.get(rule_id, {}).get("mitre") or {}
            ).get("name")
        )
        if not mitre_name:
            raise RuntimeError(f"rule {rule_id}: unresolved ATT&CK name for {primary}")

        runtime: dict[str, Any] = {
            "type": "matcher",
            "converted_from": source_kind,
            "source_id": item["source_id"],
            "mitre": techniques,
        }
        regex: str | None = None
        required_fields: list[str] = []

        if source_kind == "python_builtin":
            source_definition = builtins.get(rule_id)
            if source_definition is None:
                raise RuntimeError(f"rule {rule_id}: missing Python built-in definition")
            regex = str(source_definition["rx"])
            required_fields = list(source_definition.get("required_fields") or [])
        elif source_kind == "python_correlation":
            source_definition = python_correlations.get(rule_id)
            if source_definition is None:
                raise RuntimeError(f"rule {rule_id}: missing Python correlation definition")
            required_fields = list(source_definition.get("required_fields") or [])
            runtime["group"] = (
                "ssh_fail" if rule_id == 1100 else "windows_logon"
            )
            runtime["count"] = int(source_definition["count"])
            runtime["window"] = int(source_definition["window"])
            runtime["source"] = str(item.get("source") or source_definition["source"])
            runtime["platform"] = str(item.get("platform") or source_definition["platform"])
            if rule_id == 1201:
                runtime["type"] = "event_transition"
                runtime["failure_event_id"] = "4625"
                runtime["success_event_id"] = "4624"
                runtime["group_fields"] = [
                    "IpAddress",
                    "TargetUserName",
                    "LogonType",
                ]
            else:
                runtime["type"] = "count_group"
        elif source_kind == "yaml_correlation":
            source_definition = yaml_correlations.get(rule_id)
            if source_definition is None:
                raise RuntimeError(f"rule {rule_id}: missing YAML correlation definition")
            kind = str(source_definition["type"])
            if kind not in {"sequence", "first_seen"}:
                raise RuntimeError(f"rule {rule_id}: unsupported correlation type {kind!r}")
            runtime["type"] = kind
            stage_ids = list(
                source_definition.get("stages")
                or source_definition.get("source_rule_ids")
                or []
            )
            required_fields = _stage_fields(stage_ids, rules_by_id)
            if kind == "sequence":
                runtime["stages"] = stage_ids
                runtime["within_seconds"] = int(source_definition["within_seconds"])
                runtime["group_by"] = str(source_definition["group_by"])
            else:
                runtime["source_rule_ids"] = stage_ids
                runtime["field"] = str(source_definition["field"])
                runtime["scope"] = str(source_definition["scope"])
                if runtime["field"] not in required_fields:
                    required_fields.append(runtime["field"])
                required_fields = sorted(set(required_fields))
        elif source_kind == "hardcoded_correlation":
            if rule_id != heartbeat["id"]:
                raise RuntimeError(f"rule {rule_id}: unexpected hardcoded correlation")
            runtime["type"] = "heartbeat"
            runtime["silence_threshold"] = float(heartbeat["silence_threshold"])
            runtime["heartbeat_max_age"] = float(heartbeat["heartbeat_max_age"])
            runtime["evidence_template"] = (
                f"Watchdog={rule_id}; Host={{hostname}}; "
                "SilenceSeconds={silence_seconds}; HeartbeatAge={heartbeat_age}"
            )
            runtime["mitre"] = list(heartbeat["mitre"]) or techniques
            required_fields = ["hostname"]
        else:
            raise RuntimeError(f"rule {rule_id}: unsupported source kind {source_kind!r}")

        source = item.get("source")
        platform = item.get("platform")
        if source_kind == "python_correlation":
            source = runtime["source"]
            platform = runtime["platform"]
        logsource = _logsource_for(rule_id, source_kind, source, platform)
        tags = [f"attack.{value.casefold()}" for value in techniques]
        tactic_tag = f"attack.{tactic}"
        if tactic_tag not in tags:
            tags.append(tactic_tag)

        yaml_data: dict[str, Any] = {
            "title": item["title"],
            "id": f"00000000-0000-4000-8000-{rule_id:012d}",
            "rule_id": rule_id,
            "description": description,
            "status": "testing",
            "author": "MATEKK CyberCore",
            "rule_version": "1",
            "confidence": _confidence(level),
            "references": ["MATEKK CyberCore curated detection catalog"],
            "falsepositives": [
                "Administrative automation can produce the same observable behavior."
            ],
            "tags": tags,
            "level": _level_name(level),
            "severity_override": level,
            "logsource": logsource,
            "detection": _detection_for(runtime, regex),
            "mitre": {"id": primary, "name": mitre_name},
            "required_fields": required_fields,
            "severity_rationale": [
                f"Numeric severity {level} is preserved from {item['source_id']}."
            ],
            "benign_explanations": [
                "Approved administrative or maintenance activity can resemble this behavior."
            ],
            "tuning": [
                "Baseline approved automation and tune allowlists per source identity."
            ],
            "known_evasions": [
                "Attackers can avoid the observable behavior or use an alternate telemetry source."
            ],
            "confidence_rationale": [
                "Confidence reflects the preserved source behavior and normalized event context."
            ],
            "runtime": runtime,
        }

        path = (
            CONVERTED_ROOT
            / tactic
            / f"{rule_id}_{_slug(item['title'])}.yml"
        )
        logic_fingerprint = _sha256_json(
            {
                "detection": yaml_data["detection"],
                "level": level,
                "mitre": techniques,
                "required_fields": required_fields,
                "runtime": runtime,
            }
        )
        specs.append(
            {
                "rule_id": rule_id,
                "source_id": item["source_id"],
                "source_kind": source_kind,
                "tactic": tactic,
                "runtime_type": runtime["type"],
                "path": _repo_rel(path),
                "source_record_sha256": item["record_sha256"],
                "logic_sha256": logic_fingerprint,
                "yaml": yaml_data,
            }
        )
    return specs


def _canonical_yaml(data: dict[str, Any]) -> CommentedMap:
    ordered = CommentedMap()
    for key in [*CANONICAL_KEYS, "runtime"]:
        if key in data:
            ordered[key] = data[key]
    for key in data:
        if key not in ordered:
            ordered[key] = data[key]
    return ordered


def _expected_runtime() -> dict[str, Any]:
    return {
        "curated_rules": 473,
        "converted_matchers": 19,
        "correlation_configs": 2,
        "sequence_or_first_seen_rules": 29,
        "heartbeat_rules": 1,
        "compiled_runtime_rules": 492,
        "total_rule_identities": 524,
    }


def _build_baseline(specs: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {
        "in": len(specs),
        "migrated": len(specs),
        "merged": 0,
        "quarantined": 0,
        "sigma_files_generated": len(specs),
        "by_source_kind": {},
        "by_runtime_type": {},
    }
    for spec in specs:
        for key, field in (
            ("by_source_kind", "source_kind"),
            ("by_runtime_type", "runtime_type"),
        ):
            value = str(spec[field])
            counts[key][value] = counts[key].get(value, 0) + 1
    sigma_counts, fixture_hash, loaded = _verify_sigma_baseline()
    return {
        "version": 1,
        "generated_by": "backend/tools/migrate/phase4_convert_sources.py",
        "scope": "approved conversion of all 51 Phase 3 migrated sources",
        "counts": counts,
        "expected_runtime": _expected_runtime(),
        "specs": specs,
        "files": {},
        "source_hashes_before": _phase3_source_hashes(),
        "source_hashes_after": None,
        "sigma_baseline": {
            **sigma_counts,
            "fixture_match_sha256": fixture_hash,
            "loaded": loaded,
        },
        "fixture_match_sha256": fixture_hash,
    }


def _write_generated_files(specs: list[dict[str, Any]]) -> int:
    changed = 0
    for spec in specs:
        path = REPO_ROOT / spec["path"]
        text = _dump(_canonical_yaml(spec["yaml"]))
        changed += int(_write_plain_if_changed(path, text))
    return changed


def _file_hashes(specs: list[dict[str, Any]]) -> dict[str, str]:
    return {
        spec["path"]: hashlib.sha256(
            (REPO_ROOT / spec["path"]).read_bytes()
        ).hexdigest()
        for spec in specs
    }


def _cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return _md(str(value).replace("\n", " "))


def _write_report(payload: dict[str, Any]) -> str:
    counts = payload["counts"]
    runtime = payload["expected_runtime"]
    specs = sorted(payload["specs"], key=lambda item: item["rule_id"])
    lines = [
        "# Phase 4 source conversion",
        "",
        "This report records the approved conversion of every Phase 3 `migrated` source "
        "into a Sigma-backed runtime rule. Detection conditions, rule IDs, and numeric "
        "severity are preserved. Alert evidence is authored by the Sigma loader and may "
        "include additional normalized fields.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Sources converted | {counts['in']} |",
        f"| Sigma YAML files generated | {counts['sigma_files_generated']} |",
        f"| Converted single-event matchers | {runtime['converted_matchers']} |",
        f"| Converted Python correlation configs | {runtime['correlation_configs']} |",
        f"| Converted sequence/first-seen rules | {runtime['sequence_or_first_seen_rules']} |",
        f"| Converted heartbeat rules | {runtime['heartbeat_rules']} |",
        f"| Curated Sigma rules unchanged | {runtime['curated_rules']} |",
        f"| Total runtime rule identities | {runtime['total_rule_identities']} |",
        f"| Fixture match snapshot sha256 | `{payload['fixture_match_sha256']}` |",
        "",
        "## Reconciliation",
        "",
        "- in = migrated + merged + quarantined",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "",
        "## Conversions",
        "",
        "| Rule | Source | Runtime type | Tactic | Level | Techniques | Sigma path | Logic sha256 |",
        "| ---: | --- | --- | --- | ---: | --- | --- | --- |",
    ]
    for spec in specs:
        yaml_data = spec["yaml"]
        techniques = yaml_data["mitre"]["id"]
        runtime_mitre = yaml_data["runtime"].get("mitre") or []
        if len(runtime_mitre) > 1:
            techniques = ", ".join(runtime_mitre)
        lines.append(
            "| {rule_id} | {source_kind} | {runtime_type} | {tactic} | {level} | {techniques} | `{path}` | `{sha}` |".format(
                rule_id=spec["rule_id"],
                source_kind=_cell(_SOURCE_KIND_LABELS[spec["source_kind"]]),
                runtime_type=_cell(_RUNTIME_LABELS[spec["runtime_type"]]),
                tactic=_cell(spec["tactic"]),
                level=yaml_data["severity_override"],
                techniques=_cell(techniques),
                path=spec["path"],
                sha=spec["logic_sha256"],
            )
        )
    lines.extend(
        [
            "",
            "## Runtime de-duplication",
            "",
            "- The 19 Python regex built-ins are loaded from generated Sigma YAML.",
            "- Python correlations 1100 and 1201 are loaded as generated Sigma-backed configs.",
            "- The 29 sequence/first-seen correlations are loaded from generated Sigma YAML; "
            "`backend/app/rules/correlation_rules.yml` remains as an archival source only.",
            "- Heartbeat 9215 is loaded from generated Sigma YAML and drives `check_heartbeat()`.",
            "- Python 5009 and the five mirrored YARA rules remain merged and are not regenerated.",
            "- Hardcoded threat-intel rule 9301 remains quarantined and is not converted.",
            "",
            "## Verification",
            "",
            "- Curated Sigma catalog: unchanged at 473 rules.",
            "- Generated converted rules: 51 files in `backend/app/rules/sigma_converted/`.",
            "- Fixture matches: unchanged from the Phase 1 baseline.",
            "- Phase 2 and Phase 3 checks remain valid with their post-conversion modes.",
            "- Full pytest and validator results must match the Phase 3 baseline.",
            "",
            "## Open decisions",
            "",
            "- 9301 quarantine disposition remains open.",
            "- 5009 and YARA mirrors 5922-5926 remain merged pending export de-duplication review.",
            "- Phase 2 metadata gaps for 20 curated rules remain open.",
            "- `backend/app/rules/correlation_rules.yml` is retained for audit and may be removed "
            "in a later approved cleanup.",
            "- Stale exported coverage artifacts and untracked lab changes are out of scope.",
            "",
        ]
    )
    return "\n".join(lines)


def _reconciliation_section(payload: dict[str, Any]) -> list[str]:
    counts = payload["counts"]
    sigma = payload["sigma_baseline"]
    return [
        "<!-- phase4:start -->",
        "",
        "## Phase 4 non-Sigma source conversion",
        "",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "- Mode: approved conversion; Sigma-backed runtime rules replace legacy sources",
        "- Curated Sigma baseline unchanged: "
        f"in={sigma['in']}, migrated={sigma['migrated']}, "
        f"merged={sigma['merged']}, quarantined={sigma['quarantined']}",
        f"- Fixture match snapshot unchanged: `{sigma['fixture_match_sha256']}`",
        "- Details: `reports/source_conversion.md`",
        "- Baseline: `backend/tools/migrate/phase4_conversion.json`",
        "<!-- phase4:end -->",
    ]


def _reconciliation_text(payload: dict[str, Any]) -> str:
    text = RECONCILIATION_PATH.read_text(encoding="utf-8")
    start = "<!-- phase4:start -->\n"
    end = "<!-- phase4:end -->\n"
    section = "\n".join(_reconciliation_section(payload))
    if start in text and end in text:
        prefix, remainder = text.split(start, 1)
        _old, suffix = remainder.split(end, 1)
        return prefix + section + "\n" + suffix.lstrip("\n")
    return text.rstrip("\n") + "\n\n" + section + "\n"


def _verify_reconciliation(text: str) -> None:
    values: dict[str, int] = {}
    for key in ("in", "migrated", "merged", "quarantined"):
        match = re.search(rf"^- {key} = (\d+)$", text, re.M)
        if not match:
            raise RuntimeError(f"reconciliation.md: missing top-level {key} count")
        values[key] = int(match.group(1))
    if values["in"] != values["migrated"] + values["merged"] + values["quarantined"]:
        raise RuntimeError(f"reconciliation.md invariant failed: {values}")

    for marker in ("phase2", "phase3", "phase4"):
        start = f"<!-- {marker}:start -->"
        end = f"<!-- {marker}:end -->"
        if start not in text or end not in text:
            raise RuntimeError(f"reconciliation.md: missing {marker} section")
        if marker == "phase2":
            continue
        section = text.split(start, 1)[1].split(end, 1)[0]
        section_values: dict[str, int] = {}
        for key in ("in", "migrated", "merged", "quarantined"):
            match = re.search(rf"^- {key} = (\d+)$", section, re.M)
            if not match:
                raise RuntimeError(f"Phase {marker} section: missing {key} count")
            section_values[key] = int(match.group(1))
        if section_values["in"] != (
            section_values["migrated"]
            + section_values["merged"]
            + section_values["quarantined"]
        ):
            raise RuntimeError(f"Phase {marker} reconciliation invariant failed: {section_values}")


def _strip_phase_section(text: str, marker: str) -> str:
    start = f"<!-- {marker}:start -->\n"
    end = f"<!-- {marker}:end -->\n"
    if start not in text or end not in text:
        return text
    prefix, remainder = text.split(start, 1)
    _old, suffix = remainder.split(end, 1)
    return prefix + suffix.lstrip("\n")


def _verify_runtime(payload: dict[str, Any], phase5: dict[str, Any] | None = None) -> None:
    from app.rules.sigma_loader import (
        load_all_sigma_rules,
        load_converted_rules,
        load_sigma_rules,
    )

    expected = (phase5 or payload)["expected_runtime"]
    curated = load_sigma_rules()
    converted = load_converted_rules()
    all_rules = load_all_sigma_rules()
    actual = {
        "curated_rules": len(curated),
        "converted_matchers": len(converted["matchers"]),
        "correlation_configs": len(converted["correlations"]),
        "sequence_or_first_seen_rules": len(converted["correlation_rules"]),
        "heartbeat_rules": 1 if converted["heartbeat"] else 0,
        "compiled_runtime_rules": len(all_rules),
    }
    if phase5:
        from app.services.detection_engine import _RULES_BY_ID  # noqa: PLC0415

        actual.update(
            {
                "threat_intel_rules": 1 if converted["threat_intel"] else 0,
                "converted_rule_identities": len(curated)
                + len(converted["rule_ids"]),
                "runtime_rule_identities": len(_RULES_BY_ID),
            }
        )
    else:
        actual["total_rule_identities"] = len(curated) + len(converted["rule_ids"])
    if actual != expected:
        raise RuntimeError(f"runtime rule counts changed: expected {expected}, found {actual}")
    if converted["heartbeat"]["id"] != 9215:
        raise RuntimeError("converted heartbeat rule must preserve rule_id 9215")
    if phase5 and converted["threat_intel"]["id"] != 9301:
        raise RuntimeError("converted threat-intel rule must preserve rule_id 9301")


def _verify_artifacts(
    payload: dict[str, Any],
    phase5: dict[str, Any] | None = None,
    phase6: dict[str, Any] | None = None,
) -> None:
    specs = payload["specs"]
    actual_files = {
        path.relative_to(REPO_ROOT).as_posix()
        for path in CONVERTED_ROOT.rglob("*.y*ml")
    }
    expected_files = {spec["path"] for spec in specs}
    if phase5:
        expected_files.add(THREAT_INTEL_REL)
    if actual_files != expected_files:
        raise RuntimeError(
            f"converted rule files changed: missing={sorted(expected_files - actual_files)} "
            f"extra={sorted(actual_files - expected_files)}"
        )
    hashes = _file_hashes(specs)
    if hashes != payload["files"]:
        raise RuntimeError("generated Sigma YAML content changed since the Phase 4 baseline")
    if phase5:
        threat_intel_path = REPO_ROOT / THREAT_INTEL_REL
        if not threat_intel_path.is_file():
            raise RuntimeError(f"missing promoted threat-intel rule: {THREAT_INTEL_REL}")
        actual_hash = hashlib.sha256(threat_intel_path.read_bytes()).hexdigest()
        expected_hash = phase5.get("converted_files", {}).get(THREAT_INTEL_REL)
        if actual_hash != expected_hash:
            raise RuntimeError("promoted threat-intel rule changed since Phase 5")

    report = _write_report(payload)
    if REPORT_PATH.read_text(encoding="utf-8") != report:
        raise RuntimeError(f"stale Phase 4 report: {_repo_rel(REPORT_PATH)}")
    reconciliation = RECONCILIATION_PATH.read_text(encoding="utf-8")
    if phase5:
        if "<!-- phase5:start -->" not in reconciliation:
            raise RuntimeError("reconciliation.md: missing phase5 section")
        actual_reconciliation = _strip_phase_section(reconciliation, "phase5")
        expected_reconciliation = _strip_phase_section(
            _reconciliation_text(payload), "phase5"
        )
        actual_reconciliation = _strip_phase_section(actual_reconciliation, "phase6")
        expected_reconciliation = _strip_phase_section(
            expected_reconciliation, "phase6"
        )
        if actual_reconciliation.rstrip("\n") != expected_reconciliation.rstrip("\n"):
            raise RuntimeError("stale Phase 4 reconciliation section")
    elif reconciliation != _reconciliation_text(payload):
        raise RuntimeError("stale Phase 4 reconciliation section")
    _verify_reconciliation(reconciliation)

    if phase5 or phase6:
        state = phase6 or phase5
        fixture_path = (
            PHASE6_FIXTURE_BASELINE_PATH if phase6 else PHASE5_FIXTURE_BASELINE_PATH
        )
        if not fixture_path.exists():
            raise RuntimeError(f"missing fixture baseline: {fixture_path}")
        fixture_text = fixture_path.read_text(encoding="utf-8")
        if _sha256_text(fixture_text) != state.get("fixture_baseline", {}).get(
            "sha256"
        ):
            raise RuntimeError("fixture baseline changed")
        snapshot = build_snapshot()
        if json.loads(fixture_text) != snapshot:
            raise RuntimeError("fixture match baseline is stale")
        if _sha256_json(snapshot) != state.get("sigma_baseline", {}).get(
            "fixture_match_sha256"
        ):
            raise RuntimeError("fixture match snapshot changed")
    else:
        fixture_text = FIXTURE_BASELINE_PATH.read_text(encoding="utf-8")
        if _sha256_text(fixture_text) != payload["fixture_match_sha256"]:
            raise RuntimeError("fixture match baseline changed")
        if _sha256_json(build_snapshot()) != payload["fixture_match_sha256"]:
            raise RuntimeError("fixture match snapshot changed")

    sigma_counts, fixture_hash, loaded = _verify_sigma_baseline(
        post_promotion=bool(phase5), post_phase6=bool(phase6)
    )
    expected_sigma = dict(
        (phase6 or phase5)["sigma_baseline"]
        if (phase6 or phase5)
        else payload["sigma_baseline"]
    )
    if expected_sigma.pop("fixture_match_sha256", None) != fixture_hash:
        raise RuntimeError("fixture baseline changed since the Phase 4 snapshot")
    if expected_sigma != {**sigma_counts, "loaded": loaded}:
        raise RuntimeError("curated Sigma baseline changed")
    _verify_runtime(payload, phase5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify Phase 4 artifacts and runtime counts without writing files.",
    )
    parser.add_argument(
        "--post-promotion",
        action="store_true",
        help=(
            "In check mode, verify the frozen Phase 4 conversion against the "
            "post-promotion Phase 5 state."
        ),
    )
    parser.add_argument(
        "--post-phase6",
        action="store_true",
        help=(
            "With --post-promotion, verify fixtures against the Phase 6 baseline "
            "while preserving the frozen Phase 4 conversion."
        ),
    )
    parser.add_argument(
        "--accept-source-changes",
        action="store_true",
        help=(
            "Record the post-conversion digests of legacy runtime sources after the "
            "de-duplication edits have been applied."
        ),
    )
    args = parser.parse_args()
    if (args.post_promotion or args.post_phase6) and not args.check:
        raise RuntimeError("promotion/Phase 6 modes are only valid with --check")
    if args.post_phase6:
        args.post_promotion = True
    phase5 = _phase5_state() if args.post_promotion else None
    if args.post_promotion and phase5 is None:
        raise RuntimeError(f"missing Phase 5 baseline: {PHASE5_BASELINE_PATH}")
    phase6 = _phase6_state() if args.post_phase6 else None
    if args.post_phase6 and phase6 is None:
        raise RuntimeError(f"missing Phase 6 baseline: {PHASE6_BASELINE_PATH}")

    current_hashes = _source_hashes()
    if phase5:
        if current_hashes != phase5.get("source_hashes"):
            raise RuntimeError("runtime source files changed since the Phase 5 baseline")
        if not BASELINE_PATH.exists():
            raise RuntimeError(f"missing Phase 4 baseline: {BASELINE_PATH}")
        payload = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        specs = payload["specs"]
    elif BASELINE_PATH.exists():
        payload = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        expected_hashes = payload.get("source_hashes_after") or payload.get("source_hashes_before")
        if current_hashes != expected_hashes:
            if not args.accept_source_changes:
                raise RuntimeError("legacy source digests changed without explicit approval")
            before = payload["source_hashes_before"]
            changed = {
                path for path, digest in before.items()
                if current_hashes.get(path) != digest
            }
            if not changed <= _ALLOWED_SOURCE_CHANGES:
                raise RuntimeError(
                    "unexpected source file changes: "
                    + ", ".join(sorted(changed - _ALLOWED_SOURCE_CHANGES))
                )
            payload["source_hashes_after"] = current_hashes
        specs = payload["specs"]
    else:
        specs = _build_specs()
        payload = _build_baseline(specs)
        if current_hashes != payload["source_hashes_before"]:
            if not args.accept_source_changes:
                raise RuntimeError("legacy source digests changed without explicit approval")
            changed = {
                path for path, digest in payload["source_hashes_before"].items()
                if current_hashes.get(path) != digest
            }
            if not changed <= _ALLOWED_SOURCE_CHANGES:
                raise RuntimeError(
                    "unexpected source file changes: "
                    + ", ".join(sorted(changed - _ALLOWED_SOURCE_CHANGES))
                )
            payload["source_hashes_after"] = current_hashes

    if args.check:
        _verify_artifacts(payload, phase5, phase6)
        prefix = "phase4-check"
        files_changed = 0
        artifacts_changed = 0
    else:
        files_changed = _write_generated_files(specs)
        payload["files"] = _file_hashes(specs)
        baseline_text = _json_text(payload)
        artifacts_changed = int(_write_if_changed(BASELINE_PATH, baseline_text))
        artifacts_changed += int(_write_if_changed(REPORT_PATH, _write_report(payload)))
        artifacts_changed += int(
            _write_if_changed(RECONCILIATION_PATH, _reconciliation_text(payload))
        )
        _verify_artifacts(payload)
        prefix = "phase4"

    counts = payload["counts"]
    identities = (
        phase5["expected_runtime"]["runtime_rule_identities"]
        if phase5
        else payload["expected_runtime"]["total_rule_identities"]
    )
    print(
        f"{prefix}: in={counts['in']} migrated={counts['migrated']} "
        f"merged={counts['merged']} quarantined={counts['quarantined']} "
        f"files_written={files_changed} artifacts_written={artifacts_changed} "
        f"sigma_files={counts['sigma_files_generated']} "
        f"runtime_identities={identities}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
