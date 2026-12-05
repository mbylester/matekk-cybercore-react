"""Phase 2: normalize curated Sigma schema and metadata without changing logic.

The migration is idempotent. It canonicalizes key order, list-valued metadata,
tag spelling/order, MITRE technique names, and line endings. Detection logic,
``rule_id``, severity, required fields, and MITRE technique IDs are protected
by fingerprint checks.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

from ruamel.yaml.comments import CommentedMap

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from tools.migrate.phase1_tactic_layout import (  # noqa: E402
    ATTACK_PATH,
    BASELINE_PATH,
    RECONCILIATION_PATH,
    RULES_ROOT,
    TACTICS,
    TACTIC_SET,
    _current_rules,
    _discover_rule_paths,
    _load_rule,
    _md,
    _plain,
    _YAML,
)
from tools.migrate.snapshot_fixture_matches import build_snapshot  # noqa: E402

SCHEMA_REPORT_PATH = REPO_ROOT / "reports" / "schema_normalization.md"
FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "fixture_match_baseline.json"
PHASE2_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase2_baseline.json"
PHASE5_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase5_promotion.json"
PHASE5_FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase5_fixture_match_baseline.json"
PHASE6_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase6_closure.json"
PHASE6_FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase6_fixture_match_baseline.json"

CANONICAL_KEYS = (
    "title",
    "id",
    "rule_id",
    "description",
    "status",
    "author",
    "rule_version",
    "confidence",
    "date",
    "modified",
    "license",
    "references",
    "falsepositives",
    "tags",
    "level",
    "severity_override",
    "logsource",
    "detection",
    "correlation",
    "rollup_children",
    "mitre",
    "required_fields",
    "severity_rationale",
    "benign_explanations",
    "tuning",
    "known_evasions",
    "test_events",
    "confidence_rationale",
    "group",
    "group_regex",
)
_TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")


def _load_attack_names() -> dict[str, str]:
    data = json.loads(ATTACK_PATH.read_text(encoding="utf-8"))
    names = {
        str(technique["id"]): str(technique["name"])
        for technique in data.get("techniques", [])
        if isinstance(technique, dict) and technique.get("id") and technique.get("name")
    }
    names.update({"T1074": "Data Staged", "T1074.001": "Local Data Staging"})
    return names


def _protected_fingerprint(data: dict[str, Any]) -> str:
    """Hash everything that must not change: logic, IDs, severity, and fields."""
    clone = dict(data)
    clone.pop("tags", None)
    clone.pop("severity_rationale", None)
    mitre = clone.get("mitre")
    if isinstance(mitre, dict):
        clone["mitre"] = {"id": mitre.get("id")}
    text = json.dumps(_plain(clone), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_tags(tags: Any, mitre_id: str | None) -> list[str]:
    if not isinstance(tags, list):
        raise ValueError("tags must be a list")
    normalized: list[str] = []
    for tag in tags:
        if not isinstance(tag, str):
            raise ValueError("tags must contain strings")
        value = tag.strip().casefold().replace("-", "_")
        if value and value not in normalized:
            normalized.append(value)
    if mitre_id:
        technique_tag = f"attack.{mitre_id.casefold()}"
        if technique_tag not in normalized:
            normalized.insert(0, technique_tag)
    techniques = [tag for tag in normalized if _TECHNIQUE_TAG.match(tag)]
    tactics = [
        tag for tag in normalized if tag.startswith("attack.") and tag[7:] in TACTIC_SET
    ]
    other = [
        tag
        for tag in normalized
        if tag not in techniques and tag not in tactics
    ]
    return [*techniques, *tactics, *other]


def _canonicalize(data: dict[str, Any]) -> CommentedMap:
    ordered = CommentedMap()
    for key in CANONICAL_KEYS:
        if key in data:
            ordered[key] = data[key]
    for key in data:
        if key not in ordered:
            ordered[key] = data[key]
    return ordered


def _dump(data: dict[str, Any]) -> str:
    buffer = io.StringIO()
    _YAML.dump(data, buffer)
    return buffer.getvalue()


def _normalize_rule(
    data: dict[str, Any], attack_names: dict[str, str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    changes: dict[str, Any] = {
        "key_order": False,
        "severity_rationale_wrapped": False,
        "tags_before": None,
        "tags_after": None,
        "mitre_name_before": None,
        "mitre_name_after": None,
    }
    before_keys = tuple(data.keys())
    ordered = _canonicalize(data)
    if tuple(ordered.keys()) != before_keys:
        changes["key_order"] = True

    severity_rationale = ordered.get("severity_rationale")
    if isinstance(severity_rationale, str):
        ordered["severity_rationale"] = [severity_rationale]
        changes["severity_rationale_wrapped"] = True

    mitre = ordered.get("mitre")
    mitre_id = str(mitre.get("id")) if isinstance(mitre, dict) and mitre.get("id") else None
    before_tags = list(ordered.get("tags") or [])
    after_tags = _normalize_tags(before_tags, mitre_id)
    if after_tags != before_tags:
        changes["tags_before"] = before_tags
        changes["tags_after"] = after_tags
        ordered["tags"] = after_tags

    if isinstance(mitre, dict) and mitre_id in attack_names:
        before_name = mitre.get("name")
        after_name = attack_names[mitre_id]
        if before_name != after_name:
            changes["mitre_name_before"] = before_name
            changes["mitre_name_after"] = after_name
            mitre["name"] = after_name

    return ordered, changes


def _load_baseline() -> dict[str, Any]:
    if not BASELINE_PATH.exists():
        raise RuntimeError(f"missing Phase 1 baseline: {BASELINE_PATH}")
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    if baseline.get("version") != 1:
        raise RuntimeError(f"unsupported Phase 1 baseline version: {baseline.get('version')}")
    return baseline


def _fixture_digest() -> str:
    payload = build_snapshot()
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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


def _verify_fixture_snapshot(
    post_promotion: bool = False, post_phase6: bool = False
) -> str:
    phase6 = _phase6_state() if post_phase6 else None
    phase5 = _phase5_state() if post_promotion else None
    if post_phase6 and phase6 is None:
        raise RuntimeError(f"missing Phase 6 baseline: {PHASE6_BASELINE_PATH}")
    path = (
        PHASE6_FIXTURE_BASELINE_PATH
        if phase6
        else PHASE5_FIXTURE_BASELINE_PATH
        if phase5
        else FIXTURE_BASELINE_PATH
    )
    if not path.exists():
        raise RuntimeError(f"missing fixture baseline: {path}")
    expected = json.loads(path.read_text(encoding="utf-8"))
    actual = build_snapshot()
    if actual != expected:
        raise RuntimeError("fixture match snapshot changed during schema normalization")
    text = json.dumps(actual, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if phase6:
        expected_hash = phase6.get("fixture_baseline", {}).get("sha256")
        if digest != expected_hash:
            raise RuntimeError("Phase 6 fixture match snapshot changed")
    return digest


def _gaps(current: dict[int, tuple[Path, dict[str, Any]]]) -> dict[str, Any]:
    attack_data = json.loads(ATTACK_PATH.read_text(encoding="utf-8"))
    known_techniques = {
        str(item.get("id"))
        for item in attack_data.get("techniques", [])
        if isinstance(item, dict) and item.get("id")
    }
    missing_test_events: list[int] = []
    missing_confidence_rationale: list[int] = []
    missing_known_evasions: list[int] = []
    tactic_conflicts: list[dict[str, Any]] = []
    parent_technique_tags: list[dict[str, Any]] = []
    for rule_id, (_path, data) in sorted(current.items()):
        if "test_events" not in data:
            missing_test_events.append(rule_id)
        if "confidence_rationale" not in data:
            missing_confidence_rationale.append(rule_id)
        if "known_evasions" not in data:
            missing_known_evasions.append(rule_id)
        tags = [str(tag) for tag in data.get("tags", [])]
        tactic_tags = [
            tag for tag in tags if tag.startswith("attack.") and tag[7:] in TACTIC_SET
        ]
        if len(tactic_tags) > 1:
            tactic_conflicts.append({"rule_id": rule_id, "tags": tactic_tags})
        for tag in tags:
            if re.fullmatch(r"attack\.t\d{4}", tag):
                parent_technique_tags.append(
                    {"rule_id": rule_id, "tag": tag, "known_technique": tag[7:].upper() in known_techniques}
                )
    return {
        "missing_test_events": missing_test_events,
        "missing_confidence_rationale": missing_confidence_rationale,
        "missing_known_evasions": missing_known_evasions,
        "tactic_conflicts": tactic_conflicts,
        "parent_technique_tags": parent_technique_tags,
    }


def _write_report(
    stats: dict[str, Any],
    gap_data: dict[str, Any],
    baseline: dict[str, Any],
    fixture_hash: str,
) -> None:
    counts = baseline["counts"]
    lines = [
        "# Phase 2 schema normalization",
        "",
        "Normalization is structural. Detection logic, `rule_id`, severity,",
        "`severity_override`, `required_fields`, and MITRE technique IDs are",
        "protected by before/after fingerprints.",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Rules processed | {stats['rules']} |",
        f"| Files rewritten | {stats['files_rewritten']} |",
        f"| Key order normalized | {stats['key_order_normalized']} |",
        f"| `severity_rationale` wrapped as list | {len(stats['severity_rationale_wrapped'])} |",
        f"| Tag lists normalized | {len(stats['tags_normalized'])} |",
        f"| MITRE names aligned to ATT&CK | {len(stats['mitre_names_updated'])} |",
        f"| Line endings normalized to LF | {len(stats['line_endings_normalized'])} |",
        f"| Protected fingerprints unchanged | {stats['protected_fingerprints_unchanged']} |",
        f"| Rules loaded after normalization | {stats['loaded']} |",
        f"| Fixture match snapshot sha256 | `{fixture_hash}` |",
        "",
        "## State distribution preserved from Phase 1",
        "",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "",
        "## Changed rules",
        "",
        "| Rule | Key order | Rationale wrapped | Tags | MITRE name | LF endings |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]
    changed = {
        rule_id: detail
        for rule_id, detail in stats["changes"].items()
        if any(
            (
                detail["key_order"],
                detail["severity_rationale_wrapped"],
                detail["tags_before"] is not None,
                detail["mitre_name_before"] is not None,
                rule_id in stats["line_endings_normalized"],
            )
        )
    }
    for rule_id in sorted(changed):
        detail = changed[rule_id]
        lines.append(
            f"| {rule_id} | {'yes' if detail['key_order'] else '-'} | "
            f"{'yes' if detail['severity_rationale_wrapped'] else '-'} | "
            f"{'yes' if detail['tags_before'] is not None else '-'} | "
            f"{'yes' if detail['mitre_name_before'] is not None else '-'} | "
            f"{'yes' if rule_id in stats['line_endings_normalized'] else '-'} |"
        )
    if not changed:
        lines.append("| - | - | - | - | - | - |")

    lines += [
        "",
        "## Tag rewrites",
        "",
        "| Rule | Before | After |",
        "| ---: | --- | --- |",
    ]
    for item in stats["tags_normalized"]:
        lines.append(
            f"| {item['rule_id']} | {_md(', '.join(item['before']))} | "
            f"{_md(', '.join(item['after']))} |"
        )
    if not stats["tags_normalized"]:
        lines.append("| - | - | - |")

    lines += [
        "",
        "## MITRE name rewrites",
        "",
        "| Rule | Technique | Before | After |",
        "| ---: | --- | --- | --- |",
    ]
    for item in stats["mitre_names_updated"]:
        lines.append(
            f"| {item['rule_id']} | {_md(item['technique'])} | "
            f"{_md(item['before'])} | {_md(item['after'])} |"
        )
    if not stats["mitre_names_updated"]:
        lines.append("| - | - | - | - |")

    lines += [
        "",
        "## Open metadata gaps (not auto-filled)",
        "",
        f"- Missing `test_events`: {len(gap_data['missing_test_events'])} rules "
        f"({_md(', '.join(map(str, gap_data['missing_test_events'])))})",
        f"- Missing `confidence_rationale`: {len(gap_data['missing_confidence_rationale'])} rules",
        f"- Missing `known_evasions`: {len(gap_data['missing_known_evasions'])} rules",
        f"- Multiple tactic tags retained: {len(gap_data['tactic_conflicts'])} rules "
        f"({_md(', '.join(str(item['rule_id']) for item in gap_data['tactic_conflicts']))})",
        "- Parent-technique tags such as `attack.t1056` are retained by design "
        f"({len(gap_data['parent_technique_tags'])} occurrences across "
        f"{len({item['rule_id'] for item in gap_data['parent_technique_tags']})} rules).",
        "",
        "These gaps need an explicit decision or new source content; normalization",
        "did not fabricate rationales, fixtures, or metadata values.",
        "",
    ]
    SCHEMA_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SCHEMA_REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")


def _update_reconciliation(stats: dict[str, Any], fixture_hash: str) -> None:
    text = RECONCILIATION_PATH.read_text(encoding="utf-8")
    start = "<!-- phase2:start -->\n"
    end = "<!-- phase2:end -->\n"
    if start in text:
        text = text.split(start, 1)[0]
    if end in text:
        text = text.split(end, 1)[1]
    section = [
        start.rstrip("\n"),
        "",
        "## Phase 2 schema normalization",
        "",
        f"- Files rewritten: {stats['files_rewritten']}",
        f"- Key order normalized: {stats['key_order_normalized']}",
        f"- `severity_rationale` wrapped as list: {len(stats['severity_rationale_wrapped'])}",
        f"- Tag lists normalized: {len(stats['tags_normalized'])}",
        f"- MITRE names aligned to ATT&CK: {len(stats['mitre_names_updated'])}",
        f"- Line endings normalized to LF: {len(stats['line_endings_normalized'])}",
        "- Detection logic, rule IDs, severity, required fields, and MITRE IDs unchanged",
        f"- Fixture match snapshot unchanged: `{fixture_hash}`",
        f"- Details: `reports/schema_normalization.md`",
        end.rstrip("\n"),
        "",
    ]
    RECONCILIATION_PATH.write_text(
        text.rstrip("\n") + "\n\n" + "\n".join(section), encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify normalization without rewriting files.",
    )
    parser.add_argument(
        "--post-promotion",
        action="store_true",
        help=(
            "In check mode, verify promoted rule paths and fixtures against the "
            "Phase 5 baseline."
        ),
    )
    parser.add_argument(
        "--post-phase6",
        action="store_true",
        help=(
            "In check mode, verify fixtures against the Phase 6 baseline while "
            "preserving Phase 5 promotion checks."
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

    baseline = _load_baseline()
    baseline_by_id = {entry["rule_id"]: entry for entry in baseline["rules"]}
    attack_names = _load_attack_names()
    current = _current_rules()
    if set(current) != set(baseline_by_id):
        raise RuntimeError("rule ID set differs from Phase 1 baseline")

    stats: dict[str, Any] = {
        "rules": len(current),
        "files_rewritten": 0,
        "key_order_normalized": 0,
        "severity_rationale_wrapped": [],
        "tags_normalized": [],
        "mitre_names_updated": [],
        "line_endings_normalized": [],
        "protected_fingerprints_unchanged": True,
        "changes": {},
        "loaded": 0,
    }

    promoted_rules = phase5["promoted"] if phase5 else {}
    for rule_id, (path, data) in sorted(current.items()):
        entry = baseline_by_id[rule_id]
        promoted = promoted_rules.get(str(rule_id))
        expected_rel = (
            _sigma_rules_rel(promoted["path"]) if promoted else entry["target_path"]
        )
        actual_rel = path.relative_to(RULES_ROOT).as_posix()
        if actual_rel != expected_rel:
            raise RuntimeError(f"rule {rule_id}: path {actual_rel} != {expected_rel}")
        if entry["state"] not in {"migrated", "merged", "quarantined"}:
            raise RuntimeError(f"rule {rule_id}: invalid state {entry['state']!r}")
        before_fingerprint = _protected_fingerprint(data)

        ordered, changes = _normalize_rule(data, attack_names)
        after_fingerprint = _protected_fingerprint(ordered)
        if promoted:
            if after_fingerprint != promoted["protected_fingerprint"]:
                raise RuntimeError(f"rule {rule_id}: promoted logic or severity changed")
        elif before_fingerprint != after_fingerprint:
            raise RuntimeError(f"rule {rule_id}: protected metadata changed")
        twice = _normalize_rule(ordered, attack_names)[0]
        if _protected_fingerprint(twice) != after_fingerprint:
            raise RuntimeError(f"rule {rule_id}: in-memory idempotency check failed")
        if tuple(twice.keys()) != tuple(ordered.keys()):
            raise RuntimeError(f"rule {rule_id}: key order is not stable")

        if changes["key_order"]:
            stats["key_order_normalized"] += 1
        if changes["severity_rationale_wrapped"]:
            stats["severity_rationale_wrapped"].append(rule_id)
        if changes["tags_before"] is not None:
            stats["tags_normalized"].append(
                {
                    "rule_id": rule_id,
                    "before": changes["tags_before"],
                    "after": changes["tags_after"],
                }
            )
        if changes["mitre_name_before"] is not None:
            stats["mitre_names_updated"].append(
                {
                    "rule_id": rule_id,
                    "technique": (ordered.get("mitre") or {}).get("id"),
                    "before": changes["mitre_name_before"],
                    "after": changes["mitre_name_after"],
                }
            )
        stats["changes"][rule_id] = changes

        raw = path.read_bytes().decode("utf-8")
        after = _dump(ordered)
        if raw != raw.replace("\r\n", "\n"):
            stats["line_endings_normalized"].append(rule_id)
        if raw != after:
            stats["files_rewritten"] += 1
            if not args.check:
                with path.open("w", encoding="utf-8", newline="") as handle:
                    handle.write(after)

    if not args.check:
        current = _current_rules()
        for rule_id, (_path, data) in current.items():
            if _protected_fingerprint(data) != _protected_fingerprint(
                _normalize_rule(data, attack_names)[0]
            ):
                raise RuntimeError(f"rule {rule_id}: normalization is not idempotent")
            if tuple(data.keys()) != tuple(_canonicalize(data).keys()):
                raise RuntimeError(f"rule {rule_id}: key order is still non-canonical")
            if isinstance(data.get("severity_rationale"), str):
                raise RuntimeError(f"rule {rule_id}: severity_rationale is still a string")
            raw = _path.read_bytes().decode("utf-8")
            if "\r\n" in raw:
                raise RuntimeError(f"rule {rule_id}: CRLF line endings remain")

    from app.rules.sigma_loader import load_sigma_rules  # noqa: PLC0415

    load_sigma_rules.cache_clear()
    stats["loaded"] = len(load_sigma_rules())
    if stats["loaded"] != stats["rules"]:
        raise RuntimeError(f"loader returned {stats['loaded']} rules, expected {stats['rules']}")
    fixture_hash = _verify_fixture_snapshot(
        post_promotion=args.post_promotion, post_phase6=args.post_phase6
    )

    if not args.check:
        if PHASE2_BASELINE_PATH.exists():
            phase2_baseline = json.loads(PHASE2_BASELINE_PATH.read_text(encoding="utf-8"))
            report_stats = phase2_baseline["stats"]
            report_gaps = phase2_baseline["gaps"]
        else:
            report_stats = stats
            report_gaps = _gaps(current)
            PHASE2_BASELINE_PATH.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "generated_by": "backend/tools/migrate/phase2_schema_normalization.py",
                        "stats": report_stats,
                        "gaps": report_gaps,
                    },
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
        _write_report(report_stats, report_gaps, baseline, fixture_hash)
        _update_reconciliation(report_stats, fixture_hash)

    print(
        "phase2: "
        f"rules={stats['rules']} rewritten={stats['files_rewritten']} "
        f"key_order={stats['key_order_normalized']} "
        f"rationales={len(stats['severity_rationale_wrapped'])} "
        f"tags={len(stats['tags_normalized'])} "
        f"mitre_names={len(stats['mitre_names_updated'])} "
        f"lf={len(stats['line_endings_normalized'])} "
        f"loaded={stats['loaded']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
