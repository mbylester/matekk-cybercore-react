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

from app.rules.rule_lifecycle import default_enabled  # noqa: E402
from app.rules.sigma_loader import (  # noqa: E402
    SigmaRuleError,
    _read_yaml,
    compile_sigma_rule,
    load_converted_rules,
    normalized_field_name,
    validate_with_pysigma,
)
from app.services.collector_profile import load_collector_config, lua_source_types  # noqa: E402

SERVICES = {
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "security": "Security",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "system": "System",
    "windows_etw": "windows-silketw",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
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
    "suricata": "suricata",
    "suricata_alert": "suricata_alert",
    "suricata_flow": "suricata_flow",
    "zeek": "zeek",
    "yara": "yara",
    "aws_cloudtrail": "aws_cloudtrail",
    "m365_audit": "m365_audit",
    "threat_intel": "threat-intel",
}
CONVERTED_RUNTIME_TYPES = (
    "matcher",
    "sequence",
    "count_group",
    "event_transition",
    "first_seen",
    "heartbeat",
    "threat_intel",
)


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
        "ndr": "ndr",
        "cloud": "cloud",
        "yara": "yara",
        "windows_etw": "windows_etw",
        "threat_intel": "threat_intel",
    }
    profiles = {}
    for name, profile_name in profile_aliases.items():
        profile = mapping["profiles"].get(profile_name)
        config_name = profile.get("config") if isinstance(profile, dict) else None
        if config_name is None:
            data = {"pipeline": {"inputs": [], "filters": []}}
        else:
            if not isinstance(config_name, str) or not config_name:
                raise ValueError(
                    f"{mapping_path} profile {profile_name!r} has no collector config"
                )
            config_path = ROOT.parent / "collector" / config_name
            data = load_collector_config(config_path)
        channels: dict[str, set[str]] = {}
        tag_channels: dict[str, list[str]] = {}
        generic_sources = set(
            str(source).casefold()
            for source in profile.get("source_types", [])
        )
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
            if filter_config.get("name") == "lua":
                script = filter_config.get("script")
                if isinstance(script, str):
                    generic_sources.update(lua_source_types(script, config_path))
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
    detection = data.get("detection", {})
    if not isinstance(detection, dict):
        return found_fields, event_ids
    for selector in detection.values():
        if selector is not None:
            walk(selector)
    return found_fields, event_ids


def _rule_result(
    path: Path,
    raw: dict[str, Any],
    profiles: dict[str, dict[str, set[str]]],
    *,
    runtime_type: str | None = None,
) -> dict[str, Any]:
    logsource = raw["logsource"]
    services = logsource["service"] if isinstance(logsource["service"], list) else [logsource["service"]]
    expected_channels = {
        SERVICES[service].casefold()
        for service in services
        if service in SERVICES
    }
    used_fields, event_ids = selectors(raw)
    required_fields = raw.get("required_fields", [])
    if isinstance(required_fields, list):
        used_fields.update(str(field).casefold() for field in required_fields)
    mapped_fields = {
        field: normalized_field_name(field) for field in sorted(used_fields)
    }
    missing_fields = sorted(
        field for field, normalized in mapped_fields.items() if normalized is None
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
    converted = runtime_type is not None
    return {
        "file": path.relative_to(ROOT).as_posix(),
        "rule_id": raw["rule_id"],
        "title": raw["title"],
        "status": raw.get("status", "experimental"),
        "default_enabled": {
            environment: default_enabled(raw["rule_id"], environment)
            for environment in ("dev", "test", "prod")
        },
        "rule_set": "converted" if converted else "curated",
        "runtime_type": runtime_type,
        "validation": (
            "sigma+runtime" if runtime_type == "matcher"
            else "runtime" if converted
            else "sigma"
        ),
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
    }


def _converted_metadata_errors(raw: dict[str, Any], path: Path) -> list[str]:
    errors = []
    title = raw.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append(f"{path}: title must be a non-empty string")
    rule_id = raw.get("rule_id")
    if type(rule_id) is not int or rule_id < 1:
        errors.append(f"{path}: rule_id must be a positive integer")
    logsource = raw.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        errors.append(f"{path}: logsource must be a non-empty mapping")
    else:
        for field in ("product", "category"):
            value = logsource.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{path}: logsource.{field} must be a non-empty string")
        service = logsource.get("service")
        valid_service = isinstance(service, str) and bool(service.strip())
        valid_services = isinstance(service, list) and bool(service) and all(
            isinstance(item, str) and item.strip() for item in service
        )
        if not (valid_service or valid_services):
            errors.append(f"{path}: logsource.service must be a non-empty string or string list")
    runtime = raw.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("type") not in CONVERTED_RUNTIME_TYPES:
        errors.append(
            f"{path}: runtime.type must be one of {', '.join(CONVERTED_RUNTIME_TYPES)}"
        )
    required_fields = raw.get("required_fields")
    if not isinstance(required_fields, list) or not required_fields or not all(
        isinstance(field, str) and field.strip() for field in required_fields
    ):
        errors.append(f"{path}: required_fields must be a non-empty string list")
    return errors


def _test_event_errors(
    raw: dict[str, Any], path: Path, event_fixtures: dict[str, Any]
) -> list[str]:
    """Check that a rule names one attack and one benign synthetic sample."""
    test_events = raw.get("test_events", {})
    if not isinstance(test_events, dict) or set(test_events) != {"positive", "negative"}:
        return [f"{path}: rules need positive and negative event fixture references"]
    errors = []
    for kind, reference in test_events.items():
        if not isinstance(reference, str) or reference not in event_fixtures:
            errors.append(f"{path}: {kind} event fixture {reference!r} is missing")
        elif (
            not isinstance(event_fixtures[reference], dict)
            or event_fixtures[reference].get("synthetic") is not True
        ):
            errors.append(f"{path}: {kind} event fixture {reference!r} must be synthetic")
    return errors


def _rule_logic(raw: dict[str, Any]) -> str:
    """Return the parts of a rule that decide which events it matches."""
    return json.dumps(
        [raw.get(key) for key in ("logsource", "detection", "correlation")]
        + [{key: value for key, value in (raw.get("runtime") or {}).items() if key != "source_id"}],
        sort_keys=True,
        default=str,
    )


def validate() -> dict[str, Any]:
    profiles = read_profiles()
    results = []
    failures = []
    loaded_ids: dict[int, str] = {}
    active_logic: dict[str, int] = {}

    def add_result(result: dict[str, Any], raw: dict[str, Any]) -> None:
        # Stateful required_fields are interpreted by their runtime, not by the
        # ordinary Sigma field-mapping pipeline. Keep mapping gaps in the report.
        if result["missing_fields"] and result["validation"] != "runtime":
            failures.append(
                f"{ROOT / result['file']}: fields missing normalized mappings: "
                + ", ".join(result["missing_fields"])
            )
        rule_id = result["rule_id"]
        if rule_id in loaded_ids:
            failures.append(
                f"{result['file']}: duplicate rule_id {rule_id}; "
                f"already loaded from {loaded_ids[rule_id]}"
            )
            return
        loaded_ids[rule_id] = result["file"]
        results.append(result)
        if result["status"] != "deprecated":
            twin = active_logic.setdefault(_rule_logic(raw), rule_id)
            if twin != rule_id:
                failures.append(
                    f"{result['file']}: rule {rule_id} has the same logic as rule {twin}, "
                    "so only one of them can fire; merge them or deprecate one"
                )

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
        converted_fixture_path = ROOT / "tests/fixtures/converted_events.yml"
        converted_fixture_data = YAML(typ="safe").load(converted_fixture_path)
        event_fixtures.update(converted_fixture_data.get("events", {}))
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
            failures.extend(_test_event_errors(raw, path, event_fixtures))
        fixture = fixtures.get(rule_id, fixtures.get(str(rule_id), {}))
        if not isinstance(fixture, dict) or not fixture.get("positive") or not fixture.get("negative"):
            failures.append(f"{path}: rule {rule_id} needs positive and negative fixture references")
        add_result(_rule_result(path, raw, profiles), raw)
    try:
        load_converted_rules()
    except SigmaRuleError as exc:
        failures.append(str(exc))
    for path in sorted((ROOT / "app/rules/sigma_converted").rglob("*.yml")):
        try:
            raw = _read_yaml(path)
        except SigmaRuleError as exc:
            failures.append(str(exc))
            continue
        metadata_errors = _converted_metadata_errors(raw, path)
        if metadata_errors:
            failures.extend(metadata_errors)
            continue
        failures.extend(_test_event_errors(raw, path, event_fixtures))
        runtime_type = raw["runtime"]["type"]
        if runtime_type == "matcher":
            try:
                compile_sigma_rule(raw, path)
                validate_with_pysigma(path)
            except SigmaRuleError as exc:
                failures.append(str(exc))
                continue
        add_result(_rule_result(path, raw, profiles, runtime_type=runtime_type), raw)
    missing_fixture_ids = {
        row["rule_id"] for row in results if row["rule_set"] == "curated"
    } - fixture_ids
    if missing_fixture_ids:
        failures.append(
            "fixture manifest is missing entries for loaded Sigma rules; "
            f"missing={sorted(missing_fixture_ids)}"
        )
    converted_results = [row for row in results if row["rule_set"] == "converted"]
    return {
        "rules": results,
        "errors": failures,
        "summary": {
            "total": len(results),
            "errors": len(failures),
            "converted": len(converted_results),
            "converted_by_runtime": {
                kind: sum(row["runtime_type"] == kind for row in converted_results)
                for kind in CONVERTED_RUNTIME_TYPES
            },
            **{
                f"runnable_{name}": sum(
                    name in row["runnable_profiles"] for row in results
                )
                for name in profiles
            },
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
