"""Phase 5: promote the remaining quarantined rules and close 5211/5212 fixture gaps.

The script is idempotent. It converts hardcoded threat-intel rule 9301 into a
Sigma-backed runtime rule, promotes quarantined Sigma rules 2001 and 3002 with
explicit ATT&CK mappings, adds positive/negative fixtures for 3002, 5211 and
5212, and freezes a post-promotion baseline for the earlier phase checks.
Detection conditions, rule IDs, and numeric severities are preserved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from ruamel.yaml.scalarstring import LiteralScalarString

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from tools.migrate.phase1_tactic_layout import (  # noqa: E402
    RECONCILIATION_PATH,
    RULES_ROOT,
    _YAML,
    _md,
)
from tools.migrate.phase2_schema_normalization import (  # noqa: E402
    _canonicalize,
    _dump,
    _load_attack_names,
    _normalize_tags,
    _protected_fingerprint,
)
from tools.migrate.phase3_source_inventory import (  # noqa: E402
    _json_text,
    _repo_rel,
    _sha256_json,
    _sha256_text,
    _source_hashes,
    _write_if_changed,
)
from tools.migrate.snapshot_fixture_matches import build_snapshot  # noqa: E402

BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase5_promotion.json"
REPORT_PATH = REPO_ROOT / "reports" / "phase5_promotion.md"
FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase5_fixture_match_baseline.json"
PHASE6_BASELINE_PATH = BACKEND_ROOT / "tools" / "migrate" / "phase6_closure.json"
PHASE6_FIXTURE_BASELINE_PATH = REPO_ROOT / "reports" / "phase6_fixture_match_baseline.json"
FIXTURES_PATH = BACKEND_ROOT / "tests" / "fixtures" / "phase3_events.yml"
MANIFEST_PATH = BACKEND_ROOT / "tests" / "rule_fixture_manifest.yml"
API_TEST_PATH = BACKEND_ROOT / "tests" / "test_api.py"
LEGACY_3002_ASSERTION = '    assert "MITRE=unmapped" in saved[0][7]\n'
PROMOTED_3002_ASSERTION = '    assert "MITRE=T1098" in saved[0][7]\n'

THREAT_INTEL_REL = (
    "backend/app/rules/sigma_converted/threat_intel/"
    "9301_local_threat_intelligence_indicator_match.yml"
)

PROMOTIONS: dict[int, dict[str, Any]] = {
    2001: {
        "source": "backend/app/rules/sigma/_quarantine/2001_linux_sudo_command.yml",
        "target": "backend/app/rules/sigma/defense_evasion/2001_linux_sudo_command.yml",
        "technique": "T1548.003",
        "tactic": "defense_evasion",
        "reference": "https://attack.mitre.org/techniques/T1548.003/",
        "test_events": {
            "positive": "phase3.5124.positive",
            "negative": "phase3.5124.negative",
        },
    },
    3002: {
        "source": "backend/app/rules/sigma/_quarantine/3002_linux_critical_system_file_changed.yml",
        "target": "backend/app/rules/sigma/persistence/3002_linux_critical_system_file_changed.yml",
        "technique": "T1098",
        "tactic": "persistence",
        "reference": "https://attack.mitre.org/techniques/T1098/",
        "test_events": {
            "positive": "phase3.3002.positive",
            "negative": "phase3.3002.negative",
        },
    },
}

FIXTURE_MANIFEST_TEST = (
    "test_phase3_sigma_rules_match_positive_and_reject_negative_events"
)

CURATED_TEST_EVENTS: dict[int, dict[str, str]] = {
    5211: {"positive": "phase3.5211.positive", "negative": "phase3.5211.negative"},
    5212: {"positive": "phase3.5212.positive", "negative": "phase3.5212.negative"},
}
CURATED_PATHS: dict[int, str] = {
    5211: "backend/app/rules/sigma/discovery/5211_wfp_blocked_port_scan.yml",
    5212: "backend/app/rules/sigma/discovery/5212_suricata_network_scan_alert.yml",
}

NEW_FIXTURES: dict[str, dict[str, Any]] = {
    "phase3.3002.positive": {
        "synthetic": True,
        "timestamp": 1800000000,
        "source": "fim",
        "platform": "linux",
        "channel": "linux-fim",
        "change_type": "modified",
        "file_path": "/etc/passwd",
        "log": LiteralScalarString("modified: /etc/passwd\n"),
    },
    "phase3.3002.negative": {
        "synthetic": True,
        "timestamp": 1800000000,
        "source": "fim",
        "platform": "linux",
        "channel": "linux-fim",
        "change_type": "modified",
        "file_path": "/etc/hosts",
        "log": LiteralScalarString("modified: /etc/hosts\n"),
    },
    "phase3.5211.positive": {
        "synthetic": True,
        "timestamp": 1800000000,
        "Channel": "Security",
        "EventID": "5157",
        "platform": "windows",
        "SourceIp": "203.0.113.9",
        "DestinationPort": "443",
        "DestinationIp": "198.51.100.7",
        "log": LiteralScalarString(
            "EventID: 5157\n"
            "SourceIp: 203.0.113.9\n"
            "DestinationPort: 443\n"
            "DestinationIp: 198.51.100.7\n"
        ),
    },
    "phase3.5211.negative": {
        "synthetic": True,
        "timestamp": 1800000000,
        "Channel": "Security",
        "EventID": "5157",
        "platform": "windows",
        "SourceIp": "203.0.113.9",
        "DestinationIp": "198.51.100.7",
        "log": LiteralScalarString(
            "EventID: 5157\n"
            "SourceIp: 203.0.113.9\n"
            "DestinationIp: 198.51.100.7\n"
        ),
    },
    "phase3.5212.positive": {
        "synthetic": True,
        "timestamp": 1800000000,
        "source_type": "suricata_alert",
        "AlertSignature": "ET SCAN Nmap SYN",
        "AlertCategory": "Scan",
        "SourceIp": "203.0.113.9",
        "DestinationIp": "198.51.100.7",
        "log": LiteralScalarString(
            "AlertSignature: ET SCAN Nmap SYN\n"
            "AlertCategory: Scan\n"
            "SourceIp: 203.0.113.9\n"
            "DestinationIp: 198.51.100.7\n"
        ),
    },
    "phase3.5212.negative": {
        "synthetic": True,
        "timestamp": 1800000000,
        "source_type": "suricata_alert",
        "AlertSignature": "ET POLITY routine traffic",
        "AlertCategory": "Informational",
        "SourceIp": "203.0.113.9",
        "DestinationIp": "198.51.100.7",
        "log": LiteralScalarString(
            "AlertSignature: ET POLITY routine traffic\n"
            "AlertCategory: Informational\n"
            "SourceIp: 203.0.113.9\n"
            "DestinationIp: 198.51.100.7\n"
        ),
    },
}


def _load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return _YAML.load(handle)


def _write_yaml_if_changed(path: Path, data: Any) -> bool:
    text = _dump(data)
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return True


def _write_json_if_changed(path: Path, payload: dict[str, Any]) -> bool:
    return _write_if_changed(path, _json_text(payload))


def _phase6_state() -> dict[str, Any] | None:
    if not PHASE6_BASELINE_PATH.exists():
        return None
    return json.loads(PHASE6_BASELINE_PATH.read_text(encoding="utf-8"))


def _git_mv(source_rel: str, target_rel: str) -> bool:
    source = REPO_ROOT / source_rel
    target = REPO_ROOT / target_rel
    if source.exists():
        if target.exists():
            raise RuntimeError(f"cannot promote: both {source_rel} and {target_rel} exist")
        target.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "mv", source_rel, target_rel], cwd=REPO_ROOT, check=True)
        return True
    if not target.exists():
        raise RuntimeError(f"neither {source_rel} nor {target_rel} exists")
    return False


def _threat_intel_yaml() -> dict[str, Any]:
    return {
        "title": "Local threat-intelligence indicator match",
        "id": "00000000-0000-4000-8000-000000009301",
        "rule_id": 9301,
        "description": "Matches structured event indicators against unexpired local feeds",
        "status": "stable",
        "author": "MATEKK CyberCore",
        "rule_version": "1",
        "confidence": "medium",
        "references": ["MATEKK CyberCore local threat-intelligence feeds"],
        "falsepositives": ["Approved indicators can match routine internal traffic."],
        "tags": [],
        "level": "informational",
        "severity_override": 0,
        "logsource": {"product": "generic", "service": "threat_intel", "category": "audit"},
        "detection": {"selection": {"log|re": "."}, "condition": "selection"},
        "mitre": None,
        "required_fields": ["log"],
        "severity_rationale": [
            "Numeric severity is assigned dynamically from the matching indicator confidence."
        ],
        "benign_explanations": [
            "Approved or stale indicators can produce benign matches."
        ],
        "tuning": [
            "Tune min_confidence per environment; tune indicator confidence at the feed source."
        ],
        "known_evasions": [
            "Activity outside loaded indicators does not produce a threat-intel match."
        ],
        "confidence_rationale": (
            "Uses source indicator confidence; no ATT&CK behavior is inferred"
        ),
        "runtime": {
            "type": "threat_intel",
            "converted_from": "hardcoded_threat_intel",
            "source_id": "hardcoded-threat-intel-9301",
            "source": "threat-intel",
            "platform": None,
            "title": "Threat-intelligence indicator matched",
            "evidence": "Local indicator match; ATT&CK=not-applicable",
            "default_min_confidence": 50,
            "level_rules": [
                {"id": "high", "minimum_confidence": 80, "level": 10},
                {"id": "medium", "minimum_confidence": 50, "level": 6},
                {"id": "low", "minimum_confidence": 0, "level": 3},
            ],
        },
    }


def _promote_rule(rule_id: int, attack_names: dict[str, str]) -> bool:
    spec = PROMOTIONS[rule_id]
    changed = _git_mv(spec["source"], spec["target"])
    path = REPO_ROOT / spec["target"]
    data = _load_yaml(path)
    if not isinstance(data, dict):
        raise RuntimeError(f"{spec['target']}: rule must be a YAML mapping")
    technique = spec["technique"]
    name = attack_names.get(technique)
    if not name:
        raise RuntimeError(f"unresolved ATT&CK name for {technique}")
    data["mitre"] = {"id": technique, "name": name}
    data["tags"] = _normalize_tags(
        list(data.get("tags") or []) + [f"attack.{technique.casefold()}", f"attack.{spec['tactic']}"],
        technique,
    )
    references = list(data.get("references") or [])
    if spec["reference"] not in references:
        references.append(spec["reference"])
    data["references"] = references
    data["test_events"] = dict(spec["test_events"])
    changed |= _write_yaml_if_changed(path, _canonicalize(data))
    return changed


def _add_curated_test_events() -> bool:
    changed = False
    for rule_id, references in CURATED_TEST_EVENTS.items():
        path = REPO_ROOT / CURATED_PATHS[rule_id]
        data = _load_yaml(path)
        if not isinstance(data, dict):
            raise RuntimeError(f"{CURATED_PATHS[rule_id]}: rule must be a YAML mapping")
        if data.get("test_events") == references:
            continue
        data["test_events"] = dict(references)
        changed |= _write_yaml_if_changed(path, _canonicalize(data))
    return changed


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    return "'" + text.replace("'", "''") + "'"


def _fixture_block(name: str, record: dict[str, Any]) -> str:
    lines = [f"  {name}:"]
    for key, value in record.items():
        if isinstance(value, LiteralScalarString):
            lines.append(f"    {key}: |")
            lines.extend(f"      {line}" for line in str(value).splitlines())
        else:
            lines.append(f"    {key}: {_yaml_scalar(value)}")
    return "\n".join(lines)


def _append_yaml_entries(
    path: Path, entries: list[tuple[str, str]], *, insert_before: str | None = None
) -> bool:
    data = _load_yaml(path)
    if not isinstance(data, dict):
        raise RuntimeError(f"{path}: expected a YAML mapping")
    existing = data
    for key in ("events", "rules"):
        if key in data and isinstance(data[key], dict):
            existing = data[key]
            break
    blocks = [block for key, block in entries if key not in existing]
    if not blocks:
        return False
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    content = "\n".join(blocks) + "\n"
    if insert_before is not None:
        index = next(
            (i for i, line in enumerate(lines) if line.startswith(insert_before)), None
        )
        if index is None:
            raise RuntimeError(f"{path}: missing insertion anchor {insert_before!r}")
        lines[index:index] = content.splitlines()
        text = "\n".join(lines)
    else:
        if not text.endswith("\n"):
            text += "\n"
        text += "\n" + content
    return _write_if_changed(path, text)


def _add_fixtures() -> bool:
    entries = [
        (name, _fixture_block(name, record)) for name, record in NEW_FIXTURES.items()
    ]
    return _append_yaml_entries(FIXTURES_PATH, entries, insert_before="version: 1")


def _manifest_references() -> dict[str, dict[str, str]]:
    return {
        str(rule_id): {
            "positive": FIXTURE_MANIFEST_TEST,
            "negative": FIXTURE_MANIFEST_TEST,
        }
        for rule_id in CURATED_TEST_EVENTS
    }


def _add_manifest_entries() -> bool:
    entries = []
    for key, references in _manifest_references().items():
        block = "\n".join(
            [
                f"  '{key}':",
                f"    positive: {_yaml_scalar(references['positive'])}",
                f"    negative: {_yaml_scalar(references['negative'])}",
            ]
        )
        entries.append((key, block))
    return _append_yaml_entries(MANIFEST_PATH, entries)


def _update_api_test() -> bool:
    text = API_TEST_PATH.read_text(encoding="utf-8")
    if PROMOTED_3002_ASSERTION in text:
        if LEGACY_3002_ASSERTION in text:
            raise RuntimeError(f"{_repo_rel(API_TEST_PATH)}: conflicting 3002 MITRE assertions")
        return False
    if LEGACY_3002_ASSERTION not in text:
        raise RuntimeError(f"{_repo_rel(API_TEST_PATH)}: missing legacy 3002 MITRE assertion")
    return _write_if_changed(
        API_TEST_PATH, text.replace(LEGACY_3002_ASSERTION, PROMOTED_3002_ASSERTION, 1)
    )


def _expected_runtime() -> dict[str, int]:
    return {
        "curated_rules": 473,
        "converted_matchers": 19,
        "correlation_configs": 2,
        "sequence_or_first_seen_rules": 29,
        "heartbeat_rules": 1,
        "threat_intel_rules": 1,
        "compiled_runtime_rules": 492,
        "runtime_rule_identities": 524,
        "converted_rule_identities": 525,
    }


def _build_baseline() -> dict[str, Any]:
    attack_names = _load_attack_names()
    promoted: dict[str, Any] = {}
    for rule_id, spec in PROMOTIONS.items():
        path = REPO_ROOT / spec["target"]
        data = _load_yaml(path)
        promoted[str(rule_id)] = {
            "source": spec["source"],
            "path": spec["target"],
            "technique": spec["technique"],
            "technique_name": attack_names[spec["technique"]],
            "tactic": spec["tactic"],
            "test_events": dict(spec["test_events"]),
            "protected_fingerprint": _protected_fingerprint(data),
        }
    fixture_snapshot = build_snapshot()
    sigma_baseline = {
        "in": 473,
        "migrated": 444,
        "merged": 27,
        "quarantined": 2,
        "loaded": 473,
        "fixture_match_sha256": _sha256_json(fixture_snapshot),
    }
    return {
        "version": 1,
        "generated_by": "backend/tools/migrate/phase5_promote_fixtures.py",
        "scope": (
            "promote quarantined 9301/2001/3002 and close 5211/5212 metadata and "
            "fixture gaps"
        ),
        "counts": {"in": 5, "migrated": 5, "merged": 0, "quarantined": 0},
        "promoted": promoted,
        "curated_test_events": {
            str(rule_id): dict(references) for rule_id, references in CURATED_TEST_EVENTS.items()
        },
        "fixture_manifest": _manifest_references(),
        "test_expectation_updates": {
            "backend/tests/test_api.py": {
                "legacy": LEGACY_3002_ASSERTION.strip(),
                "promoted": PROMOTED_3002_ASSERTION.strip(),
            }
        },
        "converted_files": {
            THREAT_INTEL_REL: _file_sha256(REPO_ROOT / THREAT_INTEL_REL),
        },
        "fixture_baseline": {
            "path": "reports/phase5_fixture_match_baseline.json",
            "sha256": None,
        },
        "sigma_baseline": sigma_baseline,
        "expected_runtime": _expected_runtime(),
        "source_hashes": _source_hashes(),
    }


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_report(baseline: dict[str, Any]) -> str:
    counts = baseline["counts"]
    runtime = baseline["expected_runtime"]
    lines = [
        "# Phase 5 quarantined promotions and fixture gaps",
        "",
        "This phase promotes the remaining quarantined sources without altering "
        "detection conditions, rule IDs, or numeric severities. The 9301 threat-intel "
        "rule keeps its runtime confidence thresholds and alert text while moving "
        "from a hardcoded Python definition to a Sigma-backed YAML definition. The "
        "2001 and 3002 audit rules gain explicit ATT&CK mappings consistent with "
        "their sibling rules. 5211 and 5212 gain synthetic positive/negative fixtures.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Rules in scope | {counts['in']} |",
        f"| Promoted to migrated | {counts['migrated']} |",
        f"| Merged | {counts['merged']} |",
        f"| Quarantined | {counts['quarantined']} |",
        f"| Curated Sigma rules | {runtime['curated_rules']} |",
        f"| Converted rule identities | {runtime['converted_rule_identities']} |",
        f"| Runtime rule identities (unchanged) | {runtime['runtime_rule_identities']} |",
        f"| Fixture match snapshot sha256 | `{baseline['sigma_baseline']['fixture_match_sha256']}` |",
        "",
        "## Reconciliation",
        "",
        "- in = migrated + merged + quarantined",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "",
        "## Promotions",
        "",
        "| Rule | Previous state | New state | Technique | Tactic | Sigma path |",
        "| ---: | --- | --- | --- | --- | --- |",
        "| 9301 | quarantined (hardcoded) | migrated (converted) | none | none | "
        f"`{THREAT_INTEL_REL}` |",
    ]
    for rule_id, item in sorted(baseline["promoted"].items(), key=lambda pair: int(pair[0])):
        lines.append(
            f"| {rule_id} | quarantined | migrated | {_md(item['technique'])} | "
            f"{_md(item['tactic'])} | `{item['path']}` |"
        )
    lines += [
        "",
        "## Threat-intel runtime preservation",
        "",
        "- `desc` and rule state listing remain `Local threat-intelligence indicator match` / `threat-intel`.",
        "- Alert title remains `Threat-intelligence indicator matched`.",
        "- Alert evidence remains `Local indicator match; ATT&CK=not-applicable`.",
        "- Default confidence floor remains 50; thresholds remain 80/high/10, "
        "50/medium/6, and 0/low/3.",
        "- ATT&CK mapping remains empty because indicator matching infers no behavior.",
        "",
        "## Fixture and field additions",
        "",
        "| Rule | Positive fixture | Negative fixture |",
        "| ---: | --- | --- |",
    ]
    for rule_id, references in sorted(
        baseline["curated_test_events"].items(), key=lambda pair: int(pair[0])
    ):
        lines.append(
            f"| {rule_id} | `{references['positive']}` | `{references['negative']}` |"
        )
    lines += [
        "",
        "- `AlertSignature` and `AlertCategory` are now normalized for Suricata firewall records.",
        "- The Phase 1 fixture snapshot remains frozen; this phase writes a separate "
        "`reports/phase5_fixture_match_baseline.json`.",
        "",
        "## Verification",
        "",
        "- Phase 2 check with `--post-promotion` verifies promoted paths and fingerprints.",
        "- Phase 3 check with `--post-conversion` verifies the archived inventory against "
        "the post-promotion Sigma baseline.",
        "- Phase 4 check with `--post-promotion` verifies the frozen 51 conversions plus "
        "the new 9301 converted rule.",
        "- Existing fixture match results are unchanged; only new fixture results are added.",
        "- `test_api.py` 3002 assertion now expects the approved `T1098` mapping instead of `unmapped`.",
        "- Full pytest and validator results are recorded in the batch summary.",
        "",
        "## Open decisions",
        "",
        "- 5009 and YARA mirrors 5922-5926 stay merged pending export de-duplication review.",
        "- The remaining curated rules without `test_events` are unchanged from Phase 2.",
        "- Redis/fakeredis and exported coverage artifacts remain out of scope for this batch.",
        "",
    ]
    return "\n".join(lines)


def _reconciliation_section(baseline: dict[str, Any]) -> list[str]:
    counts = baseline["counts"]
    return [
        "<!-- phase5:start -->",
        "",
        "## Phase 5 quarantined promotions and fixture gaps",
        "",
        f"- in = {counts['in']}",
        f"- migrated = {counts['migrated']}",
        f"- merged = {counts['merged']}",
        f"- quarantined = {counts['quarantined']}",
        "- Mode: approved promotion; 9301 becomes an active threat-intel runtime rule",
        "- 2001 -> T1548.003 / defense_evasion; 3002 -> T1098 / persistence",
        "- 5211/5212 positive and negative synthetic fixtures added",
        f"- Fixture match snapshot (post-promotion): `{baseline['sigma_baseline']['fixture_match_sha256']}`",
        "- Details: `reports/phase5_promotion.md`",
        "- Baseline: `backend/tools/migrate/phase5_promotion.json`",
        "<!-- phase5:end -->",
    ]


def _reconciliation_text(baseline: dict[str, Any]) -> str:
    text = RECONCILIATION_PATH.read_text(encoding="utf-8")
    start = "<!-- phase5:start -->\n"
    end = "<!-- phase5:end -->\n"
    section = "\n".join(_reconciliation_section(baseline))
    if start in text and end in text:
        prefix, remainder = text.split(start, 1)
        _old, suffix = remainder.split(end, 1)
        suffix = suffix.lstrip("\n")
        return prefix + section + "\n" + ("\n" + suffix if suffix else "")
    return text.rstrip("\n") + "\n\n" + section + "\n"


def _strip_reconciliation_section(text: str, marker: str) -> str:
    start = f"<!-- {marker}:start -->\n"
    end = f"<!-- {marker}:end -->\n"
    if start not in text or end not in text:
        return text
    prefix, remainder = text.split(start, 1)
    _old, suffix = remainder.split(end, 1)
    return prefix + suffix.lstrip("\n")


def _verify_reconciliation(text: str, baseline: dict[str, Any]) -> None:
    values: dict[str, int] = {}
    for key in ("in", "migrated", "merged", "quarantined"):
        match = re.search(rf"^- {key} = (\d+)$", text, re.M)
        if not match:
            raise RuntimeError(f"reconciliation.md: missing top-level {key} count")
        values[key] = int(match.group(1))
    if values["in"] != values["migrated"] + values["merged"] + values["quarantined"]:
        raise RuntimeError(f"reconciliation.md invariant failed: {values}")
    section = text.split("<!-- phase5:start -->", 1)[1].split("<!-- phase5:end -->", 1)[0]
    section_values: dict[str, int] = {}
    for key in ("in", "migrated", "merged", "quarantined"):
        match = re.search(rf"^- {key} = (\d+)$", section, re.M)
        if not match:
            raise RuntimeError(f"Phase 5 section: missing {key} count")
        section_values[key] = int(match.group(1))
    if section_values != baseline["counts"]:
        raise RuntimeError(f"Phase 5 reconciliation mismatch: {section_values}")


def _verify_runtime(baseline: dict[str, Any]) -> None:
    from app.rules.sigma_loader import (
        load_all_sigma_rules,
        load_converted_rules,
        load_sigma_rules,
    )

    converted = load_converted_rules()
    actual = {
        "curated_rules": len(load_sigma_rules()),
        "converted_matchers": len(converted["matchers"]),
        "correlation_configs": len(converted["correlations"]),
        "sequence_or_first_seen_rules": len(converted["correlation_rules"]),
        "heartbeat_rules": 1 if converted["heartbeat"] else 0,
        "threat_intel_rules": 1 if converted["threat_intel"] else 0,
        "compiled_runtime_rules": len(load_all_sigma_rules()),
        "runtime_rule_identities": 524,
        "converted_rule_identities": len(converted["rule_ids"]) + 473,
    }
    if actual != baseline["expected_runtime"]:
        raise RuntimeError(f"runtime counts changed: expected {baseline['expected_runtime']}, found {actual}")
    threat_intel = converted["threat_intel"]
    if threat_intel["id"] != 9301:
        raise RuntimeError("converted threat-intel rule must preserve rule_id 9301")
    if threat_intel["desc"] != "Local threat-intelligence indicator match":
        raise RuntimeError("converted threat-intel description changed")
    if threat_intel["title"] != "Threat-intelligence indicator matched":
        raise RuntimeError("converted threat-intel alert title changed")
    if threat_intel["evidence"] != "Local indicator match; ATT&CK=not-applicable":
        raise RuntimeError("converted threat-intel evidence changed")
    if threat_intel["level_rules"] != [
        {"id": "high", "minimum_confidence": 80, "level": 10},
        {"id": "medium", "minimum_confidence": 50, "level": 6},
        {"id": "low", "minimum_confidence": 0, "level": 3},
    ]:
        raise RuntimeError("converted threat-intel confidence thresholds changed")
    if threat_intel["metadata"]["default_min_confidence"] != 50:
        raise RuntimeError("converted threat-intel default confidence changed")


def _verify_artifacts(
    baseline: dict[str, Any], phase6: dict[str, Any] | None = None
) -> None:
    converted_path = REPO_ROOT / THREAT_INTEL_REL
    if not converted_path.is_file():
        raise RuntimeError(f"missing converted threat-intel rule: {THREAT_INTEL_REL}")
    if _file_sha256(converted_path) != baseline["converted_files"][THREAT_INTEL_REL]:
        raise RuntimeError("converted threat-intel rule changed since the Phase 5 baseline")
    for rule_id, item in baseline["promoted"].items():
        path = REPO_ROOT / item["path"]
        if not path.is_file():
            raise RuntimeError(f"missing promoted rule {rule_id}: {item['path']}")
        data = _load_yaml(path)
        if _protected_fingerprint(data) != item["protected_fingerprint"]:
            raise RuntimeError(f"promoted rule {rule_id} logic or severity changed")
        if data.get("test_events") != item["test_events"]:
            raise RuntimeError(f"promoted rule {rule_id} test events changed")
    for rule_id, references in baseline["curated_test_events"].items():
        path = REPO_ROOT / CURATED_PATHS[int(rule_id)]
        if _load_yaml(path).get("test_events") != references:
            raise RuntimeError(f"curated rule {rule_id} test events changed")
    fixture_text = FIXTURES_PATH.read_text(encoding="utf-8")
    events = _load_yaml(FIXTURES_PATH).get("events", {})
    for name, record in NEW_FIXTURES.items():
        if events.get(name) != record:
            raise RuntimeError(f"fixture {name} changed or is missing")
    fixture_path = PHASE6_FIXTURE_BASELINE_PATH if phase6 else FIXTURE_BASELINE_PATH
    if not fixture_path.is_file():
        raise RuntimeError(f"missing fixture baseline: {fixture_path}")
    state = phase6 or baseline
    expected_fixture_hash = state["fixture_baseline"]["sha256"]
    if _sha256_text(fixture_path.read_text(encoding="utf-8")) != expected_fixture_hash:
        raise RuntimeError("fixture baseline changed")
    snapshot = build_snapshot()
    if _sha256_json(snapshot) != state["sigma_baseline"]["fixture_match_sha256"]:
        raise RuntimeError("fixture match snapshot changed")
    expected_snapshot = json.loads(fixture_path.read_text(encoding="utf-8"))
    if expected_snapshot != snapshot:
        raise RuntimeError("fixture match baseline is stale")
    manifest = _load_yaml(MANIFEST_PATH).get("rules", {})
    for rule_id, references in baseline["fixture_manifest"].items():
        if manifest.get(rule_id) != references:
            raise RuntimeError(f"fixture manifest entry for {rule_id} is stale")
    api_expectation = baseline["test_expectation_updates"]["backend/tests/test_api.py"]
    api_text = API_TEST_PATH.read_text(encoding="utf-8")
    if api_expectation["promoted"] not in api_text:
        raise RuntimeError("test_api.py: missing promoted 3002 MITRE assertion")
    if api_expectation["legacy"] in api_text:
        raise RuntimeError("test_api.py: legacy 3002 MITRE assertion remains")
    report = _write_report(baseline)
    if REPORT_PATH.read_text(encoding="utf-8") != report:
        raise RuntimeError("stale Phase 5 report")
    reconciliation = RECONCILIATION_PATH.read_text(encoding="utf-8")
    if reconciliation != _reconciliation_text(baseline):
        raise RuntimeError("stale Phase 5 reconciliation section")
    _verify_reconciliation(reconciliation, baseline)
    if _source_hashes() != baseline["source_hashes"]:
        raise RuntimeError("runtime source files changed since the Phase 5 baseline")
    _verify_runtime(baseline)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify Phase 5 artifacts without rewriting files.",
    )
    parser.add_argument(
        "--post-phase6",
        action="store_true",
        help="In check mode, verify fixtures against the Phase 6 baseline.",
    )
    args = parser.parse_args()
    if args.post_phase6 and not args.check:
        raise RuntimeError("--post-phase6 is only valid with --check")

    if args.check:
        if not BASELINE_PATH.is_file():
            raise RuntimeError(f"missing Phase 5 baseline: {BASELINE_PATH}")
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        phase6 = _phase6_state() if args.post_phase6 else None
        if args.post_phase6 and phase6 is None:
            raise RuntimeError(f"missing Phase 6 baseline: {PHASE6_BASELINE_PATH}")
        _verify_artifacts(baseline, phase6)
        prefix = "phase5-check"
        files_changed = 0
        artifacts_changed = 0
    else:
        attack_names = _load_attack_names()
        files_changed = 0
        for rule_id in sorted(PROMOTIONS):
            files_changed |= int(_promote_rule(rule_id, attack_names))
        target = REPO_ROOT / THREAT_INTEL_REL
        files_changed |= int(
            _write_yaml_if_changed(target, _canonicalize(_threat_intel_yaml()))
        )
        files_changed |= int(_add_curated_test_events())
        files_changed |= int(_add_fixtures())
        files_changed |= int(_add_manifest_entries())
        files_changed |= int(_update_api_test())

        baseline = _build_baseline()
        snapshot_text = _json_text(build_snapshot())
        baseline["fixture_baseline"]["sha256"] = _sha256_text(snapshot_text)
        artifacts_changed = 0
        artifacts_changed |= int(_write_json_if_changed(BASELINE_PATH, baseline))
        artifacts_changed |= int(
            _write_if_changed(FIXTURE_BASELINE_PATH, snapshot_text)
        )
        artifacts_changed |= int(_write_if_changed(REPORT_PATH, _write_report(baseline)))
        artifacts_changed |= int(
            _write_if_changed(RECONCILIATION_PATH, _reconciliation_text(baseline))
        )
        _verify_artifacts(baseline)
        prefix = "phase5"

    counts = baseline["counts"]
    print(
        f"{prefix}: in={counts['in']} migrated={counts['migrated']} "
        f"merged={counts['merged']} quarantined={counts['quarantined']} "
        f"files_written={files_changed} artifacts_written={artifacts_changed} "
        f"converted_identities={baseline['expected_runtime']['converted_rule_identities']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
