"""Phase 3: catalog non-Sigma rule sources and reconcile their dispositions.

This phase is inventory only. It never edits source files, runtime rule files,
or the curated Sigma tree. Python sources are read with ``ast``; YAML sources
are read with ``ruamel.yaml``. The generated JSON is also the baseline: reruns
fail if a source digest or parsed rule changes without explicit approval.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from tools.migrate.phase1_tactic_layout import (  # noqa: E402
    BASELINE_PATH,
    RECONCILIATION_PATH,
    RULES_ROOT,
    TACTICS,
    TACTIC_SET,
    _current_rules,
    _load_attack_mapping,
    _md,
)
from tools.migrate.phase2_schema_normalization import _protected_fingerprint  # noqa: E402
from tools.migrate.snapshot_fixture_matches import build_snapshot  # noqa: E402

INVENTORY_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase3_source_inventory.json"
INVENTORY_REPORT_PATH = REPO_ROOT / "reports" / "source_inventory.md"
FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "fixture_match_baseline.json"
PHASE5_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase5_promotion.json"
PHASE5_FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase5_fixture_match_baseline.json"
PHASE6_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase6_closure.json"
PHASE6_FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase6_fixture_match_baseline.json"

PYTHON_RULES_PATH = BACKEND_ROOT / "app" / "rules" / "rule.py"
YAML_CORRELATIONS_PATH = BACKEND_ROOT / "app" / "rules" / "correlation_rules.yml"
HARDCODED_CORRELATION_PATH = (
    BACKEND_ROOT / "app" / "services" / "correlation_engine.py"
)
HARDCODED_THREAT_INTEL_PATH = (
    BACKEND_ROOT / "app" / "services" / "detection_engine.py"
)
YARA_PATH = REPO_ROOT / "collector" / "yara" / "cybercore_evasion.yar"

SOURCE_FILES = (
    PYTHON_RULES_PATH,
    YAML_CORRELATIONS_PATH,
    HARDCODED_CORRELATION_PATH,
    HARDCODED_THREAT_INTEL_PATH,
    YARA_PATH,
)

SOURCE_KIND_LABELS = {
    "python_builtin": "Python built-in",
    "python_correlation": "Python correlation",
    "yaml_correlation": "YAML correlation",
    "hardcoded_correlation": "Hardcoded correlation",
    "hardcoded_threat_intel": "Hardcoded threat intel",
    "yara": "YARA",
}

_YAML = YAML(typ="rt")
_YAML.preserve_quotes = True

_YARA_RULE = re.compile(
    r"^rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(?P<body>.*?)^\}", re.M | re.S
)
_YARA_META = re.compile(r"^\s*meta:\s*$(?P<body>.*?)^\s*strings:", re.M | re.S)


def _repo_rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(payload: Any) -> str:
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return _sha256_text(text)


def _json_text(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _literal(node: ast.AST) -> Any:
    try:
        return _plain(ast.literal_eval(node))
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return {"__expression__": ast.unparse(node)}


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _call_values(node: ast.Call) -> dict[str, Any]:
    return {
        keyword.arg: _literal(keyword.value)
        for keyword in node.keywords
        if keyword.arg
    }


def _assigned_names(node: ast.Assign) -> set[str]:
    return {
        target.id
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _techniques(data: dict[str, Any]) -> list[str]:
    raw = data.get("mitre") or []
    values: list[Any]
    if isinstance(raw, dict):
        values = [raw.get("id")]
    elif isinstance(raw, (list, tuple)):
        values = list(raw)
    else:
        values = [raw]
    result: list[str] = []
    for value in values:
        if value in (None, ""):
            continue
        technique = str(value).upper()
        if technique not in result:
            result.append(technique)
    return result


def _base_entry(
    *,
    source_kind: str,
    source_path: Path,
    line: int,
    rule_id: int | None,
    title: str,
    description: str,
    data: dict[str, Any],
    source_id: str,
) -> dict[str, Any]:
    record = dict(data)
    record["source_kind"] = source_kind
    record["rule_id"] = rule_id
    record["title"] = title
    record["description"] = description
    return {
        "source_id": source_id,
        "source_kind": source_kind,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "location": f"{_repo_rel(source_path)}:{line}",
        "level": data.get("level"),
        "platform": data.get("platform"),
        "source": data.get("source"),
        "type": data.get("type"),
        "techniques": _techniques(data),
        "tactics": [],
        "primary_tactic": None,
        "state": None,
        "reason": None,
        "sigma_rule_id": None,
        "sigma_path": None,
        "record_sha256": _sha256_json(_plain(record)),
    }


def _parse_python_builtins() -> list[dict[str, Any]]:
    tree = ast.parse(PYTHON_RULES_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _call_name(node) != "extend" or not isinstance(node.func, ast.Attribute):
            continue
        if not isinstance(node.func.value, ast.Name):
            continue
        if node.func.value.id != "RULES" or not node.args:
            continue
        container = node.args[0]
        if not isinstance(container, ast.List):
            continue
        for element in container.elts:
            if not isinstance(element, ast.Call) or _call_name(element) != "dict":
                continue
            data = _call_values(element)
            rule_id = int(data["id"])
            title = str(data.get("desc") or f"Built-in rule {rule_id}")
            entries.append(
                _base_entry(
                    source_kind="python_builtin",
                    source_path=PYTHON_RULES_PATH,
                    line=element.lineno,
                    rule_id=rule_id,
                    title=title,
                    description=title,
                    data=data,
                    source_id=f"python-builtin-{rule_id}",
                )
            )
    return entries


def _parse_python_correlations() -> list[dict[str, Any]]:
    tree = ast.parse(PYTHON_RULES_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or "CORRELATION" not in _assigned_names(node):
            continue
        if not isinstance(node.value, ast.Dict):
            continue
        for key, value in zip(node.value.keys, node.value.values):
            if not isinstance(value, ast.Call) or _call_name(value) != "dict":
                continue
            data = _call_values(value)
            data["correlation_key"] = _literal(key)
            rule_id = int(data["id"])
            title = str(data.get("desc") or f"Python correlation {rule_id}")
            entries.append(
                _base_entry(
                    source_kind="python_correlation",
                    source_path=PYTHON_RULES_PATH,
                    line=value.lineno,
                    rule_id=rule_id,
                    title=title,
                    description=title,
                    data=data,
                    source_id=f"python-correlation-{rule_id}",
                )
            )
    return entries


def _parse_hardcoded_correlation() -> list[dict[str, Any]]:
    tree = ast.parse(HARDCODED_CORRELATION_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _call_name(node) != "CorrelationSignal":
            continue
        data = _call_values(node)
        rule_id = data.get("rule_id")
        if not isinstance(rule_id, int):
            continue
        title = str(data.get("title") or f"Hardcoded correlation {rule_id}")
        entries.append(
            _base_entry(
                source_kind="hardcoded_correlation",
                source_path=HARDCODED_CORRELATION_PATH,
                line=node.lineno,
                rule_id=rule_id,
                title=title,
                description=str(data.get("evidence", "")),
                data=data,
                source_id=f"hardcoded-correlation-{rule_id}",
            )
        )
    return entries


def _parse_hardcoded_threat_intel() -> list[dict[str, Any]]:
    tree = ast.parse(HARDCODED_THREAT_INTEL_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if "THREAT_INTEL_RULE" not in _assigned_names(node):
            continue
        data = _plain(ast.literal_eval(node.value))
        rule_id = int(data["id"])
        title = str(data.get("desc") or f"Hardcoded rule {rule_id}")
        entries.append(
            _base_entry(
                source_kind="hardcoded_threat_intel",
                source_path=HARDCODED_THREAT_INTEL_PATH,
                line=node.lineno,
                rule_id=rule_id,
                title=title,
                description=str((data.get("metadata") or {}).get("description", "")),
                data=data,
                source_id=f"hardcoded-threat-intel-{rule_id}",
            )
        )
    return entries


def _parse_yaml_correlations() -> list[dict[str, Any]]:
    with YAML_CORRELATIONS_PATH.open(encoding="utf-8") as handle:
        document = _YAML.load(handle)
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise RuntimeError(f"{_repo_rel(YAML_CORRELATIONS_PATH)}: expected rules list")

    entries: list[dict[str, Any]] = []
    for item in document["rules"]:
        if not isinstance(item, dict):
            raise RuntimeError(
                f"{_repo_rel(YAML_CORRELATIONS_PATH)}: rule entries must be mappings"
            )
        data = _plain(item)
        rule_id = int(data["id"])
        title = str(data.get("title") or f"YAML correlation {rule_id}")
        line = int(item.lc.line) + 1 if hasattr(item, "lc") and item.lc.line else 1
        entries.append(
            _base_entry(
                source_kind="yaml_correlation",
                source_path=YAML_CORRELATIONS_PATH,
                line=line,
                rule_id=rule_id,
                title=title,
                description=str(data.get("description", "")),
                data=data,
                source_id=f"yaml-correlation-{rule_id}",
            )
        )
    return entries


def _parse_yara() -> list[dict[str, Any]]:
    text = YARA_PATH.read_text(encoding="utf-8")
    entries: list[dict[str, Any]] = []
    for match in _YARA_RULE.finditer(text):
        name = match.group(1)
        body = match.group("body")
        meta_match = _YARA_META.search(body)
        meta_body = meta_match.group("body") if meta_match else ""
        description = re.search(r'description\s*=\s*"([^"]*)"', meta_body)
        technique = re.search(r'mitre\s*=\s*"([^"]*)"', meta_body)
        data: dict[str, Any] = {
            "name": name,
            "description": description.group(1) if description else "",
            "mitre": [technique.group(1)] if technique else [],
            "condition": re.search(r"condition:\s*(.*?)\}", body, re.S).group(1).strip()
            if re.search(r"condition:\s*(.*?)\}", body, re.S)
            else "",
        }
        line = text.count("\n", 0, match.start()) + 1
        entries.append(
            _base_entry(
                source_kind="yara",
                source_path=YARA_PATH,
                line=line,
                rule_id=None,
                title=name,
                description=str(data["description"]),
                data=data,
                source_id=f"yara-{name}",
            )
        )
    return entries


def _load_sigma_index() -> tuple[
    dict[int, tuple[Path, dict[str, Any]]],
    dict[str, list[tuple[int, Path, dict[str, Any]]]],
]:
    by_id: dict[int, tuple[Path, dict[str, Any]]] = {}
    by_technique: dict[str, list[tuple[int, Path, dict[str, Any]]]] = defaultdict(list)
    for path in sorted(RULES_ROOT.rglob("*.y*ml")):
        with path.open(encoding="utf-8") as handle:
            data = _YAML.load(handle)
        rule_id = int(data["rule_id"])
        by_id[rule_id] = (path, data)
        for technique in _techniques(data):
            by_technique[technique].append((rule_id, path, data))
    return by_id, by_technique


def _assign_states(
    entries: list[dict[str, Any]],
    sigma_by_id: dict[int, tuple[Path, dict[str, Any]]],
    sigma_by_technique: dict[str, list[tuple[int, Path, dict[str, Any]]]],
    primary: dict[str, str],
    alternatives: dict[str, list[str]],
) -> None:
    known_techniques = set(primary) | set(alternatives)
    source_ids = [entry["source_id"] for entry in entries]
    if len(source_ids) != len(set(source_ids)):
        raise RuntimeError("duplicate source_id in non-Sigma inventory")
    numeric_ids = [
        entry["rule_id"] for entry in entries if entry["rule_id"] is not None
    ]
    if len(numeric_ids) != len(set(numeric_ids)):
        raise RuntimeError("duplicate numeric rule_id in non-Sigma inventory")

    for entry in entries:
        techniques = list(entry["techniques"])
        sigma_rule_id: int | None = None
        sigma_path: Path | None = None

        if entry["source_kind"] == "yara":
            candidates: list[tuple[int, Path, dict[str, Any]]] = []
            for technique in techniques:
                for candidate in sigma_by_technique.get(technique, []):
                    title = str(candidate[2].get("title", "")).casefold()
                    if "yara" in title:
                        candidates.append(candidate)
            unique = {candidate[0]: candidate for candidate in candidates}
            if len(unique) == 1:
                sigma_rule_id, sigma_path, _sigma_data = next(iter(unique.values()))
                entry["state"] = "merged"
                entry["reason"] = (
                    f"YARA rule is already mirrored as Sigma {sigma_rule_id} with "
                    f"matching ATT&CK technique {', '.join(techniques)}"
                )
            else:
                entry["state"] = "quarantined"
                detail = ", ".join(str(value) for value in sorted(unique)) or "none"
                entry["reason"] = (
                    f"expected exactly one YARA Sigma mirror, found {detail} for "
                    f"techniques {', '.join(techniques) or 'none'}"
                )
        elif entry["rule_id"] in sigma_by_id:
            sigma_path, sigma_data = sigma_by_id[entry["rule_id"]]
            sigma_rule_id = entry["rule_id"]
            sigma_techniques = _techniques(sigma_data)
            if set(techniques) == set(sigma_techniques):
                entry["state"] = "merged"
                entry["reason"] = (
                    f"rule_id {sigma_rule_id} is already represented in Sigma "
                    f"{_repo_rel(sigma_path)} with matching technique(s) "
                    f"{', '.join(sigma_techniques)}"
                )
            else:
                entry["state"] = "quarantined"
                entry["reason"] = (
                    f"rule_id {sigma_rule_id} collides with Sigma "
                    f"{_repo_rel(sigma_path)}; source technique(s) "
                    f"{', '.join(techniques) or 'none'} != Sigma technique(s) "
                    f"{', '.join(sigma_techniques) or 'none'}"
                )
        else:
            unknown = [item for item in techniques if item not in known_techniques]
            if not techniques:
                entry["state"] = "quarantined"
                entry["reason"] = (
                    "no ATT&CK technique; threat-intel indicator matching infers "
                    "no ATT&CK behavior"
                )
            elif unknown:
                entry["state"] = "quarantined"
                entry["reason"] = (
                    f"unknown ATT&CK technique(s) {', '.join(unknown)}; no tactic "
                    "can be derived"
                )
            else:
                entry["state"] = "migrated"
                entry["reason"] = (
                    "unique rule ID with usable ATT&CK mapping; eligible for a "
                    "later approved conversion into the Sigma tree"
                )

        entry["sigma_rule_id"] = sigma_rule_id
        entry["sigma_path"] = _repo_rel(sigma_path) if sigma_path else None

        tactics: list[str] = []
        alt_tactics: list[str] = []
        for technique in techniques:
            tactic = primary.get(technique)
            if tactic and tactic not in tactics:
                tactics.append(tactic)
            for value in alternatives.get(technique, []):
                if value in TACTIC_SET and value not in alt_tactics:
                    alt_tactics.append(value)
        entry["tactics"] = tactics
        entry["primary_tactic"] = tactics[0] if tactics else None
        entry["alternate_tactics"] = alt_tactics

        if entry["state"] not in {"migrated", "merged", "quarantined"}:
            raise RuntimeError(
                f"{entry['source_id']}: unresolved state {entry['state']!r}"
            )


def _counts(entries: list[dict[str, Any]]) -> dict[str, Any]:
    states = Counter(entry["state"] for entry in entries)
    counts: dict[str, Any] = {
        "in": len(entries),
        "migrated": states["migrated"],
        "merged": states["merged"],
        "quarantined": states["quarantined"],
        "by_source_kind": {},
    }
    if counts["in"] != (
        counts["migrated"] + counts["merged"] + counts["quarantined"]
    ):
        raise RuntimeError(f"Phase 3 reconciliation count mismatch: {counts}")
    for kind in SOURCE_KIND_LABELS:
        subset = [entry for entry in entries if entry["source_kind"] == kind]
        by_state = Counter(entry["state"] for entry in subset)
        counts["by_source_kind"][kind] = {
            "in": len(subset),
            "migrated": by_state["migrated"],
            "merged": by_state["merged"],
            "quarantined": by_state["quarantined"],
        }
    return counts


def _sigma_rules_rel(path: str) -> str:
    prefix = "backend/app/rules/sigma/"
    return path[len(prefix) :] if path.startswith(prefix) else path


def _phase5_state() -> dict[str, Any] | None:
    if not PHASE5_BASELINE_PATH.exists():
        return None
    return json.loads(PHASE5_BASELINE_PATH.read_text(encoding="utf-8"))


def _phase6_state() -> dict[str, Any] | None:
    if not PHASE6_BASELINE_PATH.exists():
        return None
    return json.loads(PHASE6_BASELINE_PATH.read_text(encoding="utf-8"))


def _verify_sigma_baseline(
    post_promotion: bool = False, post_phase6: bool = False
) -> tuple[dict[str, int], str, int]:
    if not BASELINE_PATH.exists():
        raise RuntimeError(f"missing Phase 1 baseline: {BASELINE_PATH}")
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    baseline_by_id = {
        int(entry["rule_id"]): entry for entry in baseline.get("rules", [])
    }
    phase5 = _phase5_state() if post_promotion else None
    if post_promotion and phase5 is None:
        raise RuntimeError(f"missing Phase 5 baseline: {PHASE5_BASELINE_PATH}")
    phase6 = _phase6_state() if post_phase6 else None
    if post_phase6 and phase6 is None:
        raise RuntimeError(f"missing Phase 6 baseline: {PHASE6_BASELINE_PATH}")
    current = _current_rules()
    if set(current) != set(baseline_by_id):
        raise RuntimeError("curated Sigma rule ID set changed since Phase 1")
    state_counts = Counter(
        entry["state"] for entry in baseline_by_id.values()
    )
    sigma_counts = {
        "in": len(baseline_by_id),
        "migrated": state_counts["migrated"],
        "merged": state_counts["merged"],
        "quarantined": state_counts["quarantined"],
    }
    if sigma_counts["in"] != (
        sigma_counts["migrated"]
        + sigma_counts["merged"]
        + sigma_counts["quarantined"]
    ):
        raise RuntimeError(f"Sigma reconciliation count mismatch: {sigma_counts}")
    promoted_rules = phase5.get("promoted", {}) if phase5 else {}
    for rule_id, (_path, data) in current.items():
        expected = baseline_by_id[rule_id]
        expected_rel = expected["target_path"]
        promoted = promoted_rules.get(str(rule_id))
        if promoted:
            expected_rel = _sigma_rules_rel(promoted["path"])
            if _protected_fingerprint(data) != promoted["protected_fingerprint"]:
                raise RuntimeError(f"promoted rule {rule_id} logic or severity changed")
            if data.get("test_events") != promoted["test_events"]:
                raise RuntimeError(f"promoted rule {rule_id} test events changed")
        actual_path = _path.relative_to(RULES_ROOT).as_posix()
        if actual_path != expected_rel:
            raise RuntimeError(
                f"Sigma rule {rule_id}: path {actual_path} != {expected_rel}"
            )

    state = phase6 or phase5
    fixture_path = (
        PHASE6_FIXTURE_BASELINE_PATH
        if phase6
        else PHASE5_FIXTURE_BASELINE_PATH
        if phase5
        else FIXTURE_BASELINE_PATH
    )
    if not fixture_path.exists():
        raise RuntimeError(f"missing fixture baseline: {fixture_path}")
    fixture_text = fixture_path.read_text(encoding="utf-8")
    if state:
        expected_fixture_hash = state.get("fixture_baseline", {}).get("sha256")
        if _sha256_text(fixture_text) != expected_fixture_hash:
            raise RuntimeError(f"fixture baseline changed: {_repo_rel(fixture_path)}")
    expected_snapshot = json.loads(fixture_text)
    snapshot = build_snapshot()
    if snapshot != expected_snapshot:
        raise RuntimeError("fixture match snapshot changed during Phase 3")
    fixture_hash = _sha256_json(snapshot)
    if state:
        expected_sigma = state.get("sigma_baseline", {})
        if {key: expected_sigma.get(key) for key in sigma_counts} != sigma_counts:
            raise RuntimeError("Sigma baseline counts changed")
        if expected_sigma.get("fixture_match_sha256") != fixture_hash:
            raise RuntimeError("fixture match snapshot changed")

    from app.rules.sigma_loader import load_sigma_rules  # noqa: PLC0415

    load_sigma_rules.cache_clear()
    loaded = len(load_sigma_rules())
    if loaded != len(current):
        raise RuntimeError(f"loader returned {loaded} rules, expected {len(current)}")
    if state and state.get("sigma_baseline", {}).get("loaded") != loaded:
        raise RuntimeError("fixture baseline curated rule load count changed")
    return sigma_counts, fixture_hash, loaded


def _source_hashes() -> dict[str, str]:
    return {
        _repo_rel(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in SOURCE_FILES
    }


def _build_payload(entries: list[dict[str, Any]]) -> dict[str, Any]:
    sigma_counts, fixture_hash, loaded = _verify_sigma_baseline()
    hashes = _source_hashes()
    payload = {
        "version": 1,
        "generated_by": "backend/tools/migrate/phase3_source_inventory.py",
        "scope": "inventory and reconciliation only; no source or runtime files changed",
        "counts": _counts(entries),
        "sources": entries,
        "source_files": hashes,
        "sigma_baseline": {
            **sigma_counts,
            "fixture_match_sha256": fixture_hash,
            "loaded": loaded,
        },
    }
    return payload


def _cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return _md(str(value).replace("\n", " "))


def _write_report(payload: dict[str, Any]) -> str:
    counts = payload["counts"]
    entries = payload["sources"]
    sigma = payload["sigma_baseline"]
    lines = [
        "# Phase 3 non-Sigma source inventory",
        "",
        "This phase is inventory and reconciliation only. No source file, runtime",
        "rule file, or curated Sigma rule was edited or converted. The state below",
        "is a planned disposition; a later phase must be approved before conversion.",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Candidate rules in | {counts['in']} |",
        f"| Migrated (eligible for later conversion) | {counts['migrated']} |",
        f"| Merged (already represented in Sigma) | {counts['merged']} |",
        f"| Quarantined | {counts['quarantined']} |",
        f"| Source files fingerprinted | {len(payload['source_files'])} |",
        f"| Curated Sigma rules (unchanged) | {sigma['in']} |",
        f"| Curated Sigma rules loaded | {sigma['loaded']} |",
        "",
        "## State definitions",
        "",
        "- `migrated`: unique rule ID with a usable ATT&CK mapping; eligible for a",
        "  later approved conversion. No conversion occurred in this phase.",
        "- `merged`: already represented by a curated Sigma rule, either through",
        "  the same numeric rule ID and technique or a one-to-one YARA mirror.",
        "- `quarantined`: no usable ATT&CK behavior mapping or an unresolved",
        "  collision; retained in place pending an explicit decision.",
        "",
        "## Counts by source",
        "",
        "| Source | In | Migrated | Merged | Quarantined |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for kind, label in SOURCE_KIND_LABELS.items():
        item = counts["by_source_kind"][kind]
        lines.append(
            f"| {label} | {item['in']} | {item['migrated']} | "
            f"{item['merged']} | {item['quarantined']} |"
        )
    lines += [
        "",
        "## Full inventory",
        "",
        "| Source ID | Rule ID | Source | Location | Title | Techniques | Tactics | State | Sigma mirror | Reason |",
        "| --- | ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for entry in sorted(
        entries,
        key=lambda item: (
            item["rule_id"] is None,
            item["rule_id"] or 0,
            item["source_id"],
        ),
    ):
        lines.append(
            f"| `{_cell(entry['source_id'])}` | {_cell(entry['rule_id'])} | "
            f"{SOURCE_KIND_LABELS[entry['source_kind']]} | "
            f"`{_cell(entry['location'])}` | {_cell(entry['title'])} | "
            f"{_cell(', '.join(entry['techniques']))} | "
            f"{_cell(', '.join(entry['tactics']))} | {entry['state']} | "
            f"{_cell(entry['sigma_rule_id'] or entry['sigma_path'])} | "
            f"{_cell(entry['reason'])} |"
        )

    merged = [entry for entry in entries if entry["state"] == "merged"]
    lines += [
        "",
        "## Merged sources",
        "",
        "These source rules already have a Sigma counterpart. Their source files",
        "remain untouched; they are recorded as merged to avoid duplicate rule IDs",
        "or duplicate detections in a future conversion.",
        "",
        "| Source ID | Rule ID | Sigma rule | Technique | Reason |",
        "| --- | ---: | ---: | --- | --- |",
    ]
    for entry in sorted(merged, key=lambda item: item["source_id"]):
        lines.append(
            f"| `{_cell(entry['source_id'])}` | {_cell(entry['rule_id'])} | "
            f"{_cell(entry['sigma_rule_id'])} | "
            f"{_cell(', '.join(entry['techniques']))} | {_cell(entry['reason'])} |"
        )
    if not merged:
        lines.append("| - | - | - | - | - |")

    quarantined = [entry for entry in entries if entry["state"] == "quarantined"]
    lines += [
        "",
        "## Quarantined sources",
        "",
        "| Source ID | Rule ID | Source | Reason |",
        "| --- | ---: | --- | --- |",
    ]
    for entry in sorted(quarantined, key=lambda item: item["source_id"]):
        lines.append(
            f"| `{_cell(entry['source_id'])}` | {_cell(entry['rule_id'])} | "
            f"`{_cell(entry['location'])}` | {_cell(entry['reason'])} |"
        )
    if not quarantined:
        lines.append("| - | - | - | - |")

    lines += [
        "",
        "## Verification",
        "",
        "- Source SHA-256 digests are recorded in",
        "  `backend/tools/migrate/phase3_source_inventory.json`; reruns fail on drift.",
        f"- Curated Sigma baseline: in={sigma['in']}, migrated={sigma['migrated']},",
        f"  merged={sigma['merged']}, quarantined={sigma['quarantined']}.",
        f"- Curated Sigma rules loaded after inventory: {sigma['loaded']}.",
        f"- Fixture match snapshot unchanged: `{sigma['fixture_match_sha256']}`.",
        "- Reconciliation invariant:",
        f"  in={counts['in']} = migrated={counts['migrated']} + "
        f"merged={counts['merged']} + quarantined={counts['quarantined']}.",
        "",
        "## Open decisions",
        "",
        f"- {counts['migrated']} migrated candidates need an explicit conversion",
        "  decision before any source or runtime rule changes are made.",
        "- Python rule 5009 and five YARA rules are already mirrored in Sigma;",
        "  confirm export de-duplication behavior before generating Sigma/Wazuh files.",
        "- Hardcoded threat-intel rule 9301 is quarantined because indicator matches",
        "  do not imply ATT&CK behavior; confirm this long-term disposition.",
        "- Earlier Phase 2 metadata decisions remain open: 20 rules without",
        "  `test_events`/`confidence_rationale`/`known_evasions`, the two multi-tactic",
        "  5211/5212 tags, quarantined Sigma rules 2001/3002, and parent-technique tags.",
        "",
    ]
    return "\n".join(lines)


def _reconciliation_section(payload: dict[str, Any]) -> list[str]:
    counts = payload["counts"]
    sigma = payload["sigma_baseline"]
    return [
        "<!-- phase3:start -->",
        "",
        "## Phase 3 non-Sigma source inventory",
        "",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "- Mode: inventory and reconciliation only; no source or runtime files changed",
        "- Curated Sigma baseline unchanged: "
        f"in={sigma['in']}, migrated={sigma['migrated']}, "
        f"merged={sigma['merged']}, quarantined={sigma['quarantined']}",
        f"- Fixture match snapshot unchanged: `{sigma['fixture_match_sha256']}`",
        "- Details: `reports/source_inventory.md`",
        "- Baseline: `backend/tools/migrate/phase3_source_inventory.json`",
        "<!-- phase3:end -->",
    ]


def _reconciliation_text(payload: dict[str, Any]) -> str:
    text = RECONCILIATION_PATH.read_text(encoding="utf-8")
    start = "<!-- phase3:start -->\n"
    end = "<!-- phase3:end -->\n"
    if start in text and end in text:
        prefix, remainder = text.split(start, 1)
        _old, suffix = remainder.split(end, 1)
    else:
        prefix, suffix = text, ""
    return (
        prefix.rstrip("\n")
        + "\n\n"
        + "\n".join(_reconciliation_section(payload))
        + "\n"
        + suffix.lstrip("\n")
    )


def _verify_reconciliation(text: str) -> None:
    values: dict[str, int] = {}
    for key in ("in", "migrated", "merged", "quarantined"):
        match = re.search(rf"^- {key} = (\d+)$", text, re.M)
        if not match:
            raise RuntimeError(f"reconciliation.md: missing top-level {key} count")
        values[key] = int(match.group(1))
    if values["in"] != (
        values["migrated"] + values["merged"] + values["quarantined"]
    ):
        raise RuntimeError(f"reconciliation.md invariant failed: {values}")
    start = "<!-- phase3:start -->"
    end = "<!-- phase3:end -->"
    if start in text and end in text:
        section = text.split(start, 1)[1].split(end, 1)[0]
        phase_values: dict[str, int] = {}
        for key in ("in", "migrated", "merged", "quarantined"):
            match = re.search(rf"^- {key} = (\d+)$", section, re.M)
            if not match:
                raise RuntimeError(f"Phase 3 section: missing {key} count")
            phase_values[key] = int(match.group(1))
        if phase_values["in"] != (
            phase_values["migrated"]
            + phase_values["merged"]
            + phase_values["quarantined"]
        ):
            raise RuntimeError(f"Phase 3 reconciliation invariant failed: {phase_values}")


def _write_if_changed(path: Path, text: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify inventory artifacts are current without writing files.",
    )
    parser.add_argument(
        "--post-conversion",
        action="store_true",
        help=(
            "In check mode, verify the archived Phase 3 inventory after Phase 4 "
            "de-duplicated the original runtime sources."
        ),
    )
    parser.add_argument(
        "--post-phase6",
        action="store_true",
        help=(
            "With --post-conversion, verify fixtures against the Phase 6 baseline "
            "while preserving the archived Phase 3/Phase 5 checks."
        ),
    )
    args = parser.parse_args()

    if args.post_conversion:
        if not args.check:
            raise RuntimeError("--post-conversion is only valid with --check")
        if args.post_phase6:
            if not PHASE6_BASELINE_PATH.exists():
                raise RuntimeError(f"missing Phase 6 baseline: {PHASE6_BASELINE_PATH}")
        if not INVENTORY_PATH.exists():
            raise RuntimeError(f"missing Phase 3 inventory baseline: {INVENTORY_PATH}")
        previous = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
        counts = previous.get("counts", {})
        if counts.get("in") != (
            counts.get("migrated", 0)
            + counts.get("merged", 0)
            + counts.get("quarantined", 0)
        ):
            raise RuntimeError("Phase 3 reconciliation invariant failed")
        phase5 = _phase5_state()
        if phase5 is None:
            raise RuntimeError(f"missing Phase 5 baseline: {PHASE5_BASELINE_PATH}")
        sigma_counts, fixture_hash, loaded = _verify_sigma_baseline(
            post_promotion=True, post_phase6=args.post_phase6
        )
        archived_sigma = dict(previous.get("sigma_baseline", {}))
        if {key: archived_sigma.get(key) for key in sigma_counts} != sigma_counts:
            raise RuntimeError("archived Phase 3 Sigma counts changed")
        if archived_sigma.get("loaded") != loaded:
            raise RuntimeError("archived Phase 3 curated load count changed")
        state = _phase6_state() if args.post_phase6 else phase5
        if state is None:
            raise RuntimeError("missing fixture baseline state")
        expected_sigma = dict(state.get("sigma_baseline", {}))
        if expected_sigma.pop("fixture_match_sha256", None) != fixture_hash:
            raise RuntimeError("fixture baseline changed")
        if expected_sigma != {**sigma_counts, "loaded": loaded}:
            raise RuntimeError("curated Sigma baseline changed after promotion")
        for path, text in (
            (INVENTORY_PATH, _json_text(previous)),
            (INVENTORY_REPORT_PATH, _write_report(previous)),
        ):
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                raise RuntimeError(f"Phase 3 artifact is stale: {_repo_rel(path)}")
        reconciliation = RECONCILIATION_PATH.read_text(encoding="utf-8")
        _verify_reconciliation(reconciliation)
        start = "<!-- phase3:start -->\n"
        end = "<!-- phase3:end -->"
        if start not in reconciliation or end not in reconciliation:
            raise RuntimeError("reconciliation.md: missing phase3 section")
        current_section = reconciliation.split(start, 1)[1].split(end, 1)[0].strip()
        expected_section = "\n".join(
            line
            for line in _reconciliation_section(previous)
            if not line.startswith("<!-- phase3:")
        ).strip()
        if current_section != expected_section:
            raise RuntimeError("Phase 3 reconciliation section changed after conversion")
        print(
            f"phase3-check: in={counts['in']} migrated={counts['migrated']} "
            f"merged={counts['merged']} quarantined={counts['quarantined']} "
            f"sigma_loaded={loaded} sources_archived=True"
        )
        return 0

    hashes_before = _source_hashes()
    entries: list[dict[str, Any]] = []
    entries.extend(_parse_python_builtins())
    entries.extend(_parse_python_correlations())
    entries.extend(_parse_hardcoded_correlation())
    entries.extend(_parse_hardcoded_threat_intel())
    entries.extend(_parse_yaml_correlations())
    entries.extend(_parse_yara())

    primary, alternatives = _load_attack_mapping()
    sigma_by_id, sigma_by_technique = _load_sigma_index()
    _assign_states(entries, sigma_by_id, sigma_by_technique, primary, alternatives)

    payload = _build_payload(entries)
    counts = payload["counts"]
    report = _write_report(payload)
    reconciliation = _reconciliation_text(payload)
    _verify_reconciliation(reconciliation)

    if args.check:
        if not INVENTORY_PATH.exists():
            raise RuntimeError(f"missing Phase 3 inventory baseline: {INVENTORY_PATH}")
        previous = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
        if previous.get("source_files") != payload["source_files"]:
            raise RuntimeError("source file digests changed since Phase 3 baseline")
        if previous.get("sources") != payload["sources"]:
            raise RuntimeError("parsed non-Sigma sources changed since Phase 3 baseline")
        if previous.get("counts") != counts:
            raise RuntimeError("Phase 3 counts changed since baseline")
        for path, text in (
            (INVENTORY_PATH, _json_text(payload)),
            (INVENTORY_REPORT_PATH, report),
            (RECONCILIATION_PATH, reconciliation),
        ):
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                raise RuntimeError(f"Phase 3 artifact is stale: {_repo_rel(path)}")
    else:
        if INVENTORY_PATH.exists():
            previous = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
            if previous.get("source_files") != payload["source_files"]:
                raise RuntimeError(
                    "source file digests changed since Phase 3 baseline; "
                    "explicit approval is required"
                )
            if previous.get("sources") != payload["sources"]:
                raise RuntimeError(
                    "parsed non-Sigma sources changed since Phase 3 baseline; "
                    "explicit approval is required"
                )
            if previous.get("counts") != counts:
                raise RuntimeError("Phase 3 counts changed since baseline")

        changed = 0
        changed += _write_if_changed(INVENTORY_PATH, _json_text(payload))
        changed += _write_if_changed(INVENTORY_REPORT_PATH, report)
        changed += _write_if_changed(RECONCILIATION_PATH, reconciliation)
        payload["artifacts_written"] = changed

    if _source_hashes() != hashes_before:
        raise RuntimeError("Phase 3 modified a source or runtime file")

    prefix = "phase3-check" if args.check else "phase3"
    print(
        f"{prefix}: in={counts['in']} migrated={counts['migrated']} "
        f"merged={counts['merged']} quarantined={counts['quarantined']} "
        f"sigma_loaded={payload['sigma_baseline']['loaded']} "
        f"sources_unchanged=True"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
