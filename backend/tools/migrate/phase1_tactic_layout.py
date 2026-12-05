"""Phase 1: move curated Sigma rules into tactic folders and add tactic tags.

The migration is idempotent. Rule detection logic, rule IDs, severity, and all
other metadata are preserved; only file paths and ``tags`` are changed.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

RULES_ROOT = BACKEND_ROOT / "app" / "rules" / "sigma"
ATTACK_PATH = BACKEND_ROOT / "app" / "data" / "attack_v14_techniques.json"
BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase1_baseline.json"
RECONCILIATION_PATH = REPO_ROOT / "reports" / "reconciliation.md"
TACTIC_REVIEW_PATH = REPO_ROOT / "reports" / "tactic_review.md"

TACTICS = (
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
)
TACTIC_SET = set(TACTICS)
LEGACY_TACTIC_DIRS = {"collection", "execution", "reconnaissance"}
QUARANTINE_DIR = "_quarantine"
MANUAL_TACTIC_OVERRIDES = {"T1074": "collection", "T1074.001": "collection"}
TACTIC_TAGS = {f"attack.{tactic}": tactic for tactic in TACTICS}

_YAML = YAML(typ="rt")
_YAML.preserve_quotes = True
_YAML.default_flow_style = False
_YAML.width = 4096
_YAML.indent(mapping=2, sequence=4, offset=2)


def _normalize_tactic(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = re.sub(r"[^a-z0-9]+", "_", value.strip().casefold()).strip("_")
    return normalized or None


def _load_attack_mapping() -> tuple[dict[str, str], dict[str, list[str]]]:
    data = json.loads(ATTACK_PATH.read_text(encoding="utf-8"))
    primary: dict[str, str] = {}
    alternatives: dict[str, list[str]] = {}
    for technique in data.get("techniques", []):
        technique_id = str(technique.get("id", ""))
        if not technique_id:
            continue
        declared = _normalize_tactic(technique.get("tactic"))
        declared_list = [
            tactic
            for tactic in (_normalize_tactic(item) for item in technique.get("tactics", []))
            if tactic in TACTIC_SET
        ]
        chosen = declared if declared in TACTIC_SET else (declared_list[0] if declared_list else None)
        if chosen:
            primary[technique_id] = chosen
            if chosen not in declared_list:
                declared_list.insert(0, chosen)
        alternatives[technique_id] = sorted(set(declared_list))
    for technique_id, tactic in MANUAL_TACTIC_OVERRIDES.items():
        primary.setdefault(technique_id, tactic)
        alternatives.setdefault(technique_id, [tactic])
    return primary, alternatives


def _git(*args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), *args], text=True, encoding="utf-8"
    )


def _tracked_files() -> set[str]:
    return {item for item in _git("ls-files", "-z").split("\0") if item}


def _discover_rule_paths() -> list[Path]:
    return sorted(path for path in RULES_ROOT.rglob("*.y*ml") if path.is_file())


def _load_rule(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        data = _YAML.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: rule must be a YAML mapping")
    return data


def _write_rule(path: Path, data: dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        _YAML.dump(data, handle)


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _logic_fingerprint(data: dict[str, Any]) -> str:
    """Hash everything except tags so the migration cannot alter rule logic."""
    plain = _plain(data)
    plain.pop("tags", None)
    text = json.dumps(plain, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _slug(path: Path, rule_id: int, title: str) -> str:
    match = re.match(rf"^{rule_id}[_-](.+)$", path.stem)
    raw = match.group(1) if match else path.stem
    slug = re.sub(r"[^a-z0-9]+", "_", raw.casefold()).strip("_")
    if not slug:
        slug = re.sub(r"[^a-z0-9]+", "_", title.casefold()).strip("_")
    return slug or f"rule_{rule_id}"


def _relative_to_rules(path: Path) -> str:
    return path.relative_to(RULES_ROOT).as_posix()


def _rule_entries(
    primary: dict[str, str],
    alternatives: dict[str, list[str]],
    tracked: set[str],
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in _discover_rule_paths():
        data = _load_rule(path)
        rule_id = int(data["rule_id"])
        title = str(data["title"])
        mitre = data.get("mitre") if isinstance(data.get("mitre"), dict) else {}
        technique = str(mitre.get("id")) if mitre.get("id") else None
        tactic = primary.get(technique or "") if technique else None
        original_rel = _relative_to_rules(path)
        parts = path.relative_to(RULES_ROOT).parts
        if tactic is None:
            tactic = QUARANTINE_DIR
            state = "quarantined"
        elif len(parts) > 1 and parts[0] in LEGACY_TACTIC_DIRS:
            state = "merged"
        else:
            state = "migrated"
        suffix = path.suffix if path.suffix in {".yml", ".yaml"} else ".yml"
        target_rel = f"{tactic}/{rule_id}_{_slug(path, rule_id, title)}{suffix}"
        raw_tags = data.get("tags") or []
        tags = [tag for tag in raw_tags if isinstance(tag, str)]
        tactic_tag = f"attack.{tactic}" if tactic != QUARANTINE_DIR else None
        entries.append(
            {
                "rule_id": rule_id,
                "title": title,
                "technique": technique,
                "chosen_tactic": tactic,
                "alternate_tactics": alternatives.get(technique or "", []),
                "original_path": original_rel,
                "target_path": target_rel,
                "state": state,
                "tracked": path.relative_to(REPO_ROOT).as_posix() in tracked,
                "existing_tactic_tags": sorted(
                    tag for tag in tags if tag in TACTIC_TAGS
                ),
                "tactic_tag_added": bool(tactic_tag and tactic_tag not in tags),
                "logic_sha256": _logic_fingerprint(data),
            }
        )
    entries.sort(key=lambda entry: entry["rule_id"])
    return entries


def _counts(entries: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "in": len(entries),
        "migrated": sum(entry["state"] == "migrated" for entry in entries),
        "merged": sum(entry["state"] == "merged" for entry in entries),
        "quarantined": sum(entry["state"] == "quarantined" for entry in entries),
        "tracked": sum(entry["tracked"] for entry in entries),
        "untracked_included": sum(not entry["tracked"] for entry in entries),
        "moves": sum(
            entry["original_path"] != entry["target_path"] for entry in entries
        ),
        "tactic_tags_added": sum(entry["tactic_tag_added"] for entry in entries),
    }
    if counts["in"] != counts["migrated"] + counts["merged"] + counts["quarantined"]:
        raise RuntimeError(f"reconciliation count mismatch: {counts}")
    return counts


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _current_rules() -> dict[int, tuple[Path, dict[str, Any]]]:
    current: dict[int, tuple[Path, dict[str, Any]]] = {}
    for path in _discover_rule_paths():
        data = _load_rule(path)
        rule_id = int(data["rule_id"])
        if rule_id in current:
            raise RuntimeError(f"duplicate rule_id {rule_id}")
        current[rule_id] = (path, data)
    return current


def _apply_migration(entries: list[dict[str, Any]], tracked: set[str]) -> None:
    current = _current_rules()
    if len(current) != len(entries):
        raise RuntimeError(
            f"rule count changed: baseline={len(entries)} current={len(current)}"
        )
    targets = [entry["target_path"] for entry in entries]
    if len(targets) != len(set(targets)):
        raise RuntimeError("target rule paths are not unique")

    for entry in sorted(entries, key=lambda item: item["rule_id"]):
        rule_id = entry["rule_id"]
        path, data = current[rule_id]
        if _logic_fingerprint(data) != entry["logic_sha256"]:
            raise RuntimeError(f"rule {rule_id}: logic changed before migration")
        target = RULES_ROOT / entry["target_path"]
        if path != target:
            if target.exists():
                raise RuntimeError(
                    f"rule {rule_id}: target already exists: {entry['target_path']}"
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            source_rel = path.relative_to(REPO_ROOT).as_posix()
            target_rel = target.relative_to(REPO_ROOT).as_posix()
            if source_rel not in tracked:
                subprocess.run(
                    ["git", "-C", str(REPO_ROOT), "add", "-N", source_rel], check=True
                )
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "mv", source_rel, target_rel], check=True
            )
            path = target

        tactic = entry["chosen_tactic"]
        if tactic == QUARANTINE_DIR:
            continue
        tag = f"attack.{tactic}"
        tags = data.get("tags")
        if tags is None:
            data["tags"] = [tag]
            _write_rule(path, data)
        elif isinstance(tags, list):
            if tag not in tags:
                tags.append(tag)
                _write_rule(path, data)
        else:
            raise RuntimeError(f"rule {rule_id}: tags must be a list")


def _normalize_format(entries: list[dict[str, Any]]) -> int:
    """Rewrite rule YAML with the canonical two-space sequence indentation."""
    current = _current_rules()
    rewritten = 0
    for entry in entries:
        path, data = current[entry["rule_id"]]
        before = path.read_bytes().decode("utf-8").replace("\r\n", "\n")
        buffer = io.StringIO()
        _YAML.dump(data, buffer)
        after = buffer.getvalue()
        if not before.endswith("\n"):
            after = after.rstrip("\n")
        if before != after:
            with path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(after)
            rewritten += 1
    return rewritten


def _verify(entries: list[dict[str, Any]]) -> int:
    current = _current_rules()
    if len(current) != len(entries):
        raise RuntimeError(
            f"rule count changed: baseline={len(entries)} current={len(current)}"
        )
    for entry in entries:
        rule_id = entry["rule_id"]
        path, data = current[rule_id]
        actual_path = _relative_to_rules(path)
        if actual_path != entry["target_path"]:
            raise RuntimeError(
                f"rule {rule_id}: expected {entry['target_path']}, found {actual_path}"
            )
        if _logic_fingerprint(data) != entry["logic_sha256"]:
            raise RuntimeError(f"rule {rule_id}: logic fingerprint changed")
        if entry["chosen_tactic"] != QUARANTINE_DIR:
            tag = f"attack.{entry['chosen_tactic']}"
            if tag not in (data.get("tags") or []):
                raise RuntimeError(f"rule {rule_id}: missing tactic tag {tag}")

    from app.rules.sigma_loader import load_sigma_rules  # noqa: PLC0415

    load_sigma_rules.cache_clear()
    loaded = load_sigma_rules()
    if len(loaded) != len(entries):
        raise RuntimeError(f"loader returned {len(loaded)} rules, expected {len(entries)}")
    return len(loaded)


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|")


def _write_reports(
    entries: list[dict[str, Any]],
    counts: dict[str, int],
    loaded: int,
    fixture_status: str,
) -> None:
    reconciliation = [
        "# Phase 1 reconciliation",
        "",
        "in = migrated + merged + quarantined",
        "",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "",
        "## Scope",
        "",
        f"- Tracked baseline rules included: {counts['tracked']}",
        f"- Untracked WIP rules included by user decision: {counts['untracked_included']}",
        "- ATT&CK reference: Enterprise v14.1 (`backend/app/data/attack_v14_techniques.json`)",
        "- Tactic selection: authoritative `tactic` field for `mitre.id`; ATT&CK `tactics` alternatives recorded in `reports/tactic_review.md`",
        "",
        "## Migration result",
        "",
        f"- Rules loaded after migration: {loaded}",
        f"- Files moved with `git mv`: {counts['moves']}",
        f"- `attack.<tactic>` tags added: {counts['tactic_tags_added']}",
        "- Detection logic, `rule_id`, and severity fingerprints unchanged for every rule",
        f"- Fixture match snapshot: {fixture_status}",
        "",
        "## State definitions",
        "",
        "- `migrated`: root-level or `phase3/` rule relocated into the single tactic tree",
        "- `merged`: rule from the split `collection/`, `execution/`, or `reconnaissance/` folders now part of the single tactic tree",
        "- `quarantined`: rule has no usable `mitre.id` tactic mapping and remains under `_quarantine/` pending review",
        "",
    ]
    RECONCILIATION_PATH.parent.mkdir(parents=True, exist_ok=True)
    RECONCILIATION_PATH.write_text("\n".join(reconciliation), encoding="utf-8")

    by_tactic: dict[str, int] = {}
    for entry in entries:
        by_tactic[entry["chosen_tactic"]] = by_tactic.get(entry["chosen_tactic"], 0) + 1

    review: list[str] = [
        "# Phase 1 tactic review",
        "",
        "This report records every rule whose original path did not already match",
        "the ATT&CK-derived tactic folder, every tactic tag added, and every",
        "technique with multiple ATT&CK tactics. The primary tactic comes from",
        "the ATT&CK `tactic` field; alternatives are informational only.",
        "",
        "## Rules by chosen tactic",
        "",
        "| Tactic | Rules |",
        "| --- | ---: |",
    ]
    for tactic in [*TACTICS, QUARANTINE_DIR]:
        if tactic in by_tactic:
            review.append(f"| `{tactic}` | {by_tactic[tactic]} |")
    review += [
        "",
        "## Path and tactic mismatches",
        "",
        "| Rule | Technique | Chosen tactic | Original path | Target path | State |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]
    moved = [
        entry
        for entry in entries
        if entry["original_path"] != entry["target_path"]
    ]
    for entry in moved:
        review.append(
            f"| {entry['rule_id']} | {_md(entry['technique'] or '-')} | "
            f"`{entry['chosen_tactic']}` | `{_md(entry['original_path'])}` | "
            f"`{_md(entry['target_path'])}` | {entry['state']} |"
        )
    if not moved:
        review.append("| - | - | - | - | - | - |")

    conflicts = [
        entry
        for entry in entries
        if entry["existing_tactic_tags"]
        and entry["chosen_tactic"] != QUARANTINE_DIR
        and f"attack.{entry['chosen_tactic']}" not in entry["existing_tactic_tags"]
    ]
    review += [
        "",
        "## Existing tactic tag conflicts",
        "",
        f"Existing `attack.<tactic>` tags that conflict with the chosen tactic: {len(conflicts)}.",
        "",
        "| Rule | Technique | Chosen tactic | Existing tactic tags |",
        "| ---: | --- | --- | --- |",
    ]
    for entry in conflicts:
        review.append(
            f"| {entry['rule_id']} | {_md(entry['technique'] or '-')} | "
            f"`{entry['chosen_tactic']}` | {_md(', '.join(entry['existing_tactic_tags']))} |"
        )
    if not conflicts:
        review.append("| - | - | - | - |")

    review += [
        "",
        "## Tactic tags added",
        "",
        "| Rule | Added tag |",
        "| ---: | --- |",
    ]
    for entry in entries:
        if entry["tactic_tag_added"]:
            review.append(f"| {entry['rule_id']} | `attack.{entry['chosen_tactic']}` |")

    multi = [
        entry
        for entry in entries
        if len(entry["alternate_tactics"]) > 1
    ]
    review += [
        "",
        "## Multi-tactic techniques",
        "",
        f"Techniques with more than one ATT&CK tactic: {len(multi)}.",
        "",
        "| Rule | Technique | Chosen tactic | ATT&CK tactics |",
        "| ---: | --- | --- | --- |",
    ]
    for entry in multi:
        review.append(
            f"| {entry['rule_id']} | {_md(entry['technique'] or '-')} | "
            f"`{entry['chosen_tactic']}` | {_md(', '.join(entry['alternate_tactics']))} |"
        )
    if not multi:
        review.append("| - | - | - | - |")

    quarantined = [entry for entry in entries if entry["state"] == "quarantined"]
    review += [
        "",
        "## Quarantined rules",
        "",
        "| Rule | Title | Original path | Target path |",
        "| ---: | --- | --- | --- |",
    ]
    for entry in quarantined:
        review.append(
            f"| {entry['rule_id']} | {_md(entry['title'])} | "
            f"`{_md(entry['original_path'])}` | `{_md(entry['target_path'])}` |"
        )
    if not quarantined:
        review.append("| - | - | - | - |")

    untracked = [entry for entry in entries if not entry["tracked"]]
    review += [
        "",
        "## Included untracked WIP rules",
        "",
        "These files were untracked at migration start and were included by user decision.",
        "",
        "| Rule | Original path | Target path | State |",
        "| ---: | --- | --- | --- |",
    ]
    for entry in untracked:
        review.append(
            f"| {entry['rule_id']} | `{_md(entry['original_path'])}` | "
            f"`{_md(entry['target_path'])}` | {entry['state']} |"
        )
    if not untracked:
        review.append("| - | - | - | - |")
    review.append("")

    TACTIC_REVIEW_PATH.parent.mkdir(parents=True, exist_ok=True)
    TACTIC_REVIEW_PATH.write_text("\n".join(review), encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture_status(baseline_arg: str, after_arg: str) -> str:
    baseline_path = Path(baseline_arg)
    after_path = Path(after_arg)
    if not baseline_path.is_absolute():
        baseline_path = REPO_ROOT / baseline_path
    if not after_path.is_absolute():
        after_path = REPO_ROOT / after_path
    if not baseline_path.exists() or not after_path.exists():
        return f"pending: {baseline_arg} and {after_arg} must both exist"
    before_hash = _sha256_file(baseline_path)
    after_hash = _sha256_file(after_path)
    if before_hash != after_hash:
        raise RuntimeError(
            "fixture match snapshots differ: "
            f"{baseline_arg}={before_hash} {after_arg}={after_hash}"
        )
    return f"identical (sha256 {before_hash})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--reports-only",
        action="store_true",
        help="Regenerate reports and re-verify an already migrated tree.",
    )
    parser.add_argument(
        "--normalize-format",
        action="store_true",
        help="Rewrite rule YAML with canonical indentation without changing logic.",
    )
    parser.add_argument(
        "--fixture-baseline",
        default="reports/fixture_match_baseline.json",
        help="Pre-migration fixture match snapshot.",
    )
    parser.add_argument(
        "--fixture-after",
        default="reports/fixture_match_after.json",
        help="Post-migration fixture match snapshot.",
    )
    args = parser.parse_args()

    primary, alternatives = _load_attack_mapping()
    tracked = _tracked_files()
    if BASELINE_PATH.exists():
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        if baseline.get("version") != 1:
            raise RuntimeError(f"unsupported baseline version: {baseline.get('version')}")
        entries = baseline["rules"]
    else:
        if args.reports_only:
            raise RuntimeError(f"missing baseline: {BASELINE_PATH}")
        entries = _rule_entries(primary, alternatives, tracked)
        baseline = {
            "version": 1,
            "generated_by": "backend/tools/migrate/phase1_tactic_layout.py",
            "attack_release": json.loads(ATTACK_PATH.read_text(encoding="utf-8")).get("release"),
            "counts": _counts(entries),
            "rules": entries,
        }
        _write_json(BASELINE_PATH, baseline)

    if not args.reports_only:
        _apply_migration(entries, tracked)
    if args.normalize_format:
        print(f"phase1: normalized formatting for {_normalize_format(entries)} rules")
    loaded = _verify(entries)
    fixture_status = _fixture_status(args.fixture_baseline, args.fixture_after)
    _write_reports(entries, baseline["counts"], loaded, fixture_status)

    counts = baseline["counts"]
    print(
        "phase1: "
        f"in={counts['in']} migrated={counts['migrated']} "
        f"merged={counts['merged']} quarantined={counts['quarantined']} "
        f"moves={counts['moves']} tags_added={counts['tactic_tags_added']} "
        f"loaded={loaded}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
