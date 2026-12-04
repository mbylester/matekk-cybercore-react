"""Lint curated Sigma YAML and report profile/source/field availability."""
from __future__ import annotations

import json
import argparse
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.rules.sigma_loader import (  # noqa: E402
    SigmaRuleError,
    _read_yaml,
    compile_sigma_rule,
    normalized_field_name,
    validate_with_pysigma,
)

SERVICES = {
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "security": "Security",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "system": "System",
    "auth": "linux-auth",
    "auditd": "linux-auditd",
    "journal": "linux-journal",
    "cron": "linux-cron",
    "syslog": "linux-syslog",
    "process": "linux-process",
    "fim": "linux-fim",
    "firewall": "firewall",
    "webserver": "web_server",
    "dns": "dns",
    "email": "email",
}


def read_profiles() -> dict[str, dict[str, set[str]]]:
    try:
        from ruamel.yaml import YAML
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("ruamel.yaml is required") from exc
    yaml = YAML(typ="safe")
    mapping_path = ROOT.parent / "collector" / "telemetry-to-technique.yml"
    mapping = yaml.load(mapping_path)
    if not isinstance(mapping, dict) or not isinstance(mapping.get("profiles"), dict):
        raise ValueError(f"{mapping_path} must define a profiles mapping")
    profile_aliases = {
        "default": "windows",
        "lab": "windows_lab",
        "linux": "linux",
    }
    profiles = {}
    for name, profile_name in profile_aliases.items():
        profile = mapping["profiles"].get(profile_name)
        config_name = profile.get("config") if isinstance(profile, dict) else None
        if not isinstance(config_name, str) or not config_name:
            raise ValueError(
                f"{mapping_path} profile {profile_name!r} has no collector config"
            )
        data = yaml.load(ROOT.parent / "collector" / config_name)
        channels: dict[str, set[str]] = {}
        tag_channels: dict[str, list[str]] = {}
        generic_sources: set[str] = set()
        for item in data.get("pipeline", {}).get("inputs", []):
            input_tag = item.get("tag")
            input_channels = [
                part.strip()
                for part in str(item.get("channels", "")).split(",")
                if part.strip()
            ]
            tag_channels.setdefault(input_tag, []).extend(
                channel.casefold() for channel in input_channels
            )
            for channel in input_channels:
                channels.setdefault(channel.casefold(), set())

        for filter_config in data.get("pipeline", {}).get("filters", []):
            if filter_config.get("name") != "record_modifier":
                continue
            input_tag = filter_config.get("match")
            if input_tag not in tag_channels or tag_channels[input_tag]:
                continue
            for record in filter_config.get("record", []):
                key, _, value = str(record).partition(" ")
                if key.casefold() == "channel" and value.strip():
                    channel = value.strip().casefold()
                    tag_channels[input_tag].append(channel)
                    channels.setdefault(channel, set())
                elif key.casefold() == "source_type" and value.strip():
                    generic_sources.add(value.strip().casefold())

        event_ids: dict[str, set[str]] = {key: set() for key in channels}
        filters = data.get("pipeline", {}).get("filters", [])
        for item in data.get("pipeline", {}).get("inputs", []):
            event_ids_for_tag: set[str] = set()
            for flt in filters:
                if flt.get("name") == "grep" and flt.get("match") == item.get("tag"):
                    for expression in flt.get("regex", []):
                        if isinstance(expression, str) and expression.startswith("EventID "):
                            event_ids_for_tag.update(re.findall(r"\d+", expression.split(" ", 1)[1]))
            for channel in tag_channels.get(item.get("tag"), []):
                if event_ids_for_tag:
                    event_ids.setdefault(channel, set()).update(event_ids_for_tag)
                else:
                    # No EventID grep filter means the input accepts any ID.
                    event_ids.setdefault(channel, set()).add("*")
        for source_type in generic_sources:
            event_ids.setdefault(source_type, set()).add("*")
        profiles[name] = event_ids
    return profiles


def selectors(data: dict[str, Any]) -> tuple[set[str], set[str]]:
    found_fields: set[str] = set()
    event_ids: set[str] = set()
    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                field = key.split("|", 1)[0].casefold()
                found_fields.add(field)
                if field in {"eventid", "event_id"}:
                    vals = child if isinstance(child, list) else [child]
                    event_ids.update(str(x) for x in vals)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
    for selector in data.get("detection", {}).values():
        if selector is not None:
            walk(selector)
    return found_fields, event_ids


def validate() -> dict[str, Any]:
    profiles = read_profiles()
    results = []
    failures = []
    attack_reference_path = ROOT / "app/data/attack_v14_techniques.json"
    try:
        attack_reference = json.loads(
            attack_reference_path.read_text(encoding="utf-8")
        )
        if (
            attack_reference.get("version") != "14"
            or attack_reference.get("release") != "14.1"
        ):
            raise ValueError("ATT&CK reference must be Enterprise v14.1")
        attack_ids = {
            str(technique["id"])
            for technique in attack_reference.get("techniques", [])
            if isinstance(technique, dict) and technique.get("id")
        }
        # T1074 was restored from the current ATT&CK reference; the bundled v14 snapshot omits it.
        attack_ids.update({"T1074", "T1074.001"})
    except (OSError, ValueError, TypeError) as exc:
        attack_ids = set()
        failures.append(f"{attack_reference_path}: invalid ATT&CK v14 reference: {exc}")

    manifest_path = ROOT / "tests/rule_fixture_manifest.yml"
    try:
        from ruamel.yaml import YAML
        fixture_manifest = YAML(typ="safe").load(manifest_path)
        fixtures = fixture_manifest.get("rules", {})
    except Exception as exc:
        fixtures = {}
        failures.append(f"{manifest_path}: invalid fixture manifest: {exc}")
    fixture_ids = {int(key) for key in fixtures}
    known_tests = set()
    for test_file in (ROOT / "tests").glob("test_*.py"):
        known_tests.update(re.findall(r"(?m)^def (test_[A-Za-z0-9_]+)\(", test_file.read_text(encoding="utf-8")))
    for rule_id, pair in fixtures.items():
        if not isinstance(pair, dict):
            failures.append(f"fixture manifest rule {rule_id} must declare positive/negative tests")
            continue
        for kind in ("positive", "negative"):
            name = pair.get(kind)
            if not isinstance(name, str) or name not in known_tests:
                failures.append(f"fixture manifest rule {rule_id} references missing {kind} test {name!r}")
    event_fixture_path = ROOT / "tests/fixtures/phase3_events.yml"
    try:
        from ruamel.yaml import YAML
        event_fixture_data = YAML(typ="safe").load(event_fixture_path)
        event_fixtures = event_fixture_data.get("events", {})
        collection_fixture_path = ROOT / "tests/fixtures/collection_events.yml"
        collection_fixture_data = YAML(typ="safe").load(collection_fixture_path)
        event_fixtures.update(collection_fixture_data.get("events", {}))
    except Exception as exc:
        event_fixtures = {}
        failures.append(f"{event_fixture_path}: invalid event fixture catalog: {exc}")

    for path in sorted((ROOT / "app/rules/sigma").rglob("*.y*ml")):
        raw = _read_yaml(path)
        for field in ("author", "rule_version", "confidence", "references", "falsepositives", "tags"):
            if field not in raw:
                failures.append(f"{path}: missing required lifecycle metadata {field}")
        mitre = raw.get("mitre")
        if isinstance(mitre, dict) and f"attack.{str(mitre.get('id', '')).casefold()}" not in raw.get("tags", []):
            failures.append(f"{path}: ATT&CK tags must include attack.{str(mitre.get('id', '')).casefold()}")
        if isinstance(mitre, dict) and mitre.get("id") not in attack_ids:
            failures.append(
                f"{path}: ATT&CK technique {mitre.get('id')!r} is not in Enterprise v14.1"
            )
        try:
            compile_sigma_rule(raw, path)
            validate_with_pysigma(path)
        except SigmaRuleError as exc:
            failures.append(str(exc))
            continue
        rule_id = int(raw["rule_id"])
        if rule_id >= 5001:
            if not isinstance(mitre, dict) or mitre.get("id") not in attack_ids:
                failures.append(
                    f"{path}: Phase 3 rules need a valid Enterprise v14.1 technique mapping"
                )
            for field in (
                "description",
                "detection",
                "required_fields",
                "severity_rationale",
                "benign_explanations",
                "tuning",
                "known_evasions",
                "confidence_rationale",
                "test_events",
            ):
                if field not in raw:
                    failures.append(f"{path}: missing Phase 3 metadata {field}")
            if not isinstance(raw.get("description"), str) or not raw["description"].strip():
                failures.append(f"{path}: Phase 3 description must be a non-empty string")
            if not isinstance(raw.get("detection"), dict) or not raw["detection"]:
                failures.append(f"{path}: Phase 3 rules need non-empty detection logic")
            required_fields = raw.get("required_fields")
            if not isinstance(required_fields, list) or not required_fields or not all(
                isinstance(field, str) and field.strip() for field in required_fields
            ):
                failures.append(f"{path}: Phase 3 rules need required event fields")
            for field in (
                "severity_rationale",
                "confidence_rationale",
            ):
                value = raw.get(field)
                valid_string = isinstance(value, str) and value.strip()
                valid_list = isinstance(value, list) and value and all(
                    isinstance(item, str) and item.strip() for item in value
                )
                if not (valid_string or valid_list):
                    failures.append(f"{path}: {field} must contain non-empty reasoning")
            for field in (
                "benign_explanations",
                "tuning",
                "known_evasions",
            ):
                value = raw.get(field)
                if not isinstance(value, list) or not value or not all(
                    isinstance(item, str) and item.strip() for item in value
                ):
                    failures.append(f"{path}: {field} must contain non-empty strings")
            if raw.get("confidence") not in {"low", "medium", "high"}:
                failures.append(
                    f"{path}: confidence must be low, medium, or high"
                )
            references = raw.get("references")
            if not isinstance(references, list) or not references:
                failures.append(f"{path}: Phase 3 rules need at least one reference")
            test_events = raw.get("test_events", {})
            if (
                not isinstance(test_events, dict)
                or set(test_events) != {"positive", "negative"}
            ):
                failures.append(
                    f"{path}: Phase 3 rules need positive and negative event fixture references"
                )
            else:
                for kind, reference in test_events.items():
                    if not isinstance(reference, str) or reference not in event_fixtures:
                        failures.append(
                            f"{path}: {kind} event fixture {reference!r} is missing"
                        )
                    elif (
                        not isinstance(event_fixtures[reference], dict)
                        or event_fixtures[reference].get("synthetic") is not True
                    ):
                        failures.append(
                            f"{path}: {kind} event fixture {reference!r} must be synthetic"
                        )
        fixture = fixtures.get(rule_id, fixtures.get(str(rule_id), {}))
        if not isinstance(fixture, dict) or not fixture.get("positive") or not fixture.get("negative"):
            failures.append(f"{path}: rule {rule_id} needs positive and negative fixture references")
        logsource = raw["logsource"]
        services = logsource["service"] if isinstance(logsource["service"], list) else [logsource["service"]]
        expected_channels = {
            SERVICES[service].casefold()
            for service in services
            if service in SERVICES
        }
        used_fields, event_ids = selectors(raw)
        used_fields.update(str(field).casefold() for field in raw.get("required_fields", []))
        mapped_fields = {
            field: normalized_field_name(field) for field in sorted(used_fields)
        }
        missing_fields = sorted(
            field for field, normalized in mapped_fields.items() if normalized is None
        )
        if missing_fields:
            failures.append(
                f"{path}: fields missing normalized mappings: "
                + ", ".join(missing_fields)
            )
        available = {}
        for profile, channel_map in profiles.items():
            channel_present = bool(expected_channels) and any(channel in channel_map for channel in expected_channels)
            if event_ids and channel_present:
                channel_present = any(
                    "*" in channel_map.get(channel, set())
                    or event_ids <= channel_map.get(channel, set())
                    for channel in expected_channels
                )
            available[profile] = channel_present
        results.append({
            "file": path.relative_to(ROOT).as_posix(),
            "rule_id": rule_id,
            "title": raw["title"],
            "status": raw.get("status", "experimental"),
            "fields": sorted(used_fields),
            "mapped_fields": mapped_fields,
            "missing_fields": missing_fields,
            "unknown_fields": missing_fields,
            "event_ids": sorted(event_ids),
            "source_available": available,
            "runnable_profiles": [
                name
                for name, present in available.items()
                if present and not missing_fields
            ],
            "cannot_run_reason": (
                "; ".join(
                    reason
                    for reason in (
                        (
                            "fields missing normalized mappings: "
                            + ", ".join(missing_fields)
                        )
                        if missing_fields
                        else None,
                        (
                            "required log source/event ID is not configured in the checked-in collector profiles"
                        )
                        if not any(available.values())
                        else None,
                    )
                    if reason
                )
                or None
            ),
        })
    loaded_ids = {row["rule_id"] for row in results}
    missing_fixture_ids = loaded_ids - fixture_ids
    if missing_fixture_ids:
        failures.append(
            "fixture manifest is missing entries for loaded Sigma rules; "
            f"missing={sorted(missing_fixture_ids)}"
        )
    return {
        "rules": results,
        "errors": failures,
        "summary": {
            "total": len(results),
            "errors": len(failures),
            "runnable_default": sum(
                "default" in row["runnable_profiles"] for row in results
            ),
            "runnable_lab": sum(
                "lab" in row["runnable_profiles"] for row in results
            ),
            "runnable_linux": sum(
                "linux" in row["runnable_profiles"] for row in results
            ),
        },
    }


if __name__ == "__main__":
    report = validate()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, help="also write the availability report JSON")
    args = parser.parse_args()
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    raise SystemExit(1 if report["errors"] else 0)
