"""Metadata and runtime builders for converted Sigma-backed rules."""
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from .sigma_compiler import compile_sigma_rule, load_sigma_rules
from .sigma_schema import (
    _CONVERTED_RULES_DIR,
    _LEVELS,
    SigmaRuleError,
    _as_string_list,
    _read_yaml,
)


def _converted_rule_id(data: dict[str, Any], path: Path) -> int:
    rule_id = data.get("rule_id")
    if type(rule_id) is not int or rule_id < 1:
        raise SigmaRuleError(f"{path}: rule_id must be a positive integer")
    return rule_id


def _converted_level(data: dict[str, Any], path: Path) -> int:
    value = data.get("severity_override", data.get("level"))
    if isinstance(value, str):
        try:
            value = _LEVELS[value.casefold()]
        except KeyError as exc:
            raise SigmaRuleError(f"{path}: unsupported severity level {value!r}") from exc
    if type(value) is not int or not 0 <= value <= 15:
        raise SigmaRuleError(f"{path}: converted severity must be an integer 0..15")
    return value


def _converted_mitre(data: dict[str, Any], path: Path) -> dict[str, str]:
    mitre = data.get("mitre")
    if (
        not isinstance(mitre, dict)
        or not isinstance(mitre.get("id"), str)
        or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", mitre["id"])
        or not isinstance(mitre.get("name"), str)
        or not mitre["name"].strip()
    ):
        raise SigmaRuleError(f"{path}: mitre requires an ATT&CK id and name")
    return dict(mitre)


def _converted_text(data: dict[str, Any], key: str, path: Path) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SigmaRuleError(f"{path}: {key} must be a non-empty string")
    return value


def _converted_techniques(
    data: dict[str, Any], runtime: dict[str, Any], mitre: dict[str, str], path: Path
) -> list[str]:
    values = runtime.get("mitre", [mitre["id"]])
    if not isinstance(values, list) or not values or not all(
        isinstance(item, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", item)
        for item in values
    ):
        raise SigmaRuleError(f"{path}: runtime.mitre must list ATT&CK technique IDs")
    return list(values)


def _converted_correlation_config(
    data: dict[str, Any],
    runtime: dict[str, Any],
    mitre: dict[str, str],
    level: int,
    path: Path,
) -> tuple[str, dict[str, Any]]:
    group = _converted_text(runtime, "group", path)
    count = runtime.get("count")
    window = runtime.get("window")
    if type(count) is not int or count < 2:
        raise SigmaRuleError(f"{path}: runtime.count must be an integer >= 2")
    if type(window) is not int or window < 1:
        raise SigmaRuleError(f"{path}: runtime.window must be a positive integer")
    config: dict[str, Any] = {
        "id": _converted_rule_id(data, path),
        "level": level,
        "count": count,
        "window": window,
        "desc": _converted_text(data, "title", path),
        "source": _converted_text(runtime, "source", path),
        "platform": _converted_text(runtime, "platform", path),
        "required_fields": _as_string_list(
            data.get("required_fields"), path, "required_fields"
        ),
        "mitre": mitre,
    }
    if runtime.get("type") == "event_transition":
        failure = runtime.get("failure_event_id")
        success = runtime.get("success_event_id")
        if not isinstance(failure, str) or not failure.strip():
            raise SigmaRuleError(f"{path}: runtime.failure_event_id must be a string")
        if not isinstance(success, str) or not success.strip():
            raise SigmaRuleError(f"{path}: runtime.success_event_id must be a string")
        config["failure_event_id"] = failure
        config["success_event_id"] = success
        config["group_fields"] = _as_string_list(
            runtime.get("group_fields"), path, "runtime.group_fields"
        )
    return group, config


def _converted_threat_intel(
    data: dict[str, Any], runtime: dict[str, Any], path: Path
) -> dict[str, Any]:
    """Build the runtime config for the converted threat-intel indicator rule."""
    level_rules = runtime.get("level_rules")
    if (
        not isinstance(level_rules, list)
        or not level_rules
        or not all(
            isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and item["id"].strip()
            and type(item.get("minimum_confidence")) is int
            and 0 <= item["minimum_confidence"] <= 100
            and type(item.get("level")) is int
            and 0 <= item["level"] <= 15
            for item in level_rules
        )
    ):
        raise SigmaRuleError(f"{path}: invalid threat-intel level_rules")
    ordered = sorted(
        level_rules, key=lambda item: item["minimum_confidence"], reverse=True
    )
    if ordered[-1]["minimum_confidence"] != 0:
        raise SigmaRuleError(f"{path}: threat-intel level_rules need a zero threshold")
    default_minimum = runtime.get("default_min_confidence")
    if type(default_minimum) is not int or not 0 <= default_minimum <= 100:
        raise SigmaRuleError(f"{path}: invalid threat-intel default_min_confidence")
    return {
        "id": _converted_rule_id(data, path),
        "desc": _converted_text(data, "title", path),
        "source": _converted_text(runtime, "source", path),
        "platform": runtime.get("platform"),
        "title": _converted_text(runtime, "title", path),
        "evidence": _converted_text(runtime, "evidence", path),
        "level_rules": [
            {
                "id": item["id"],
                "minimum_confidence": item["minimum_confidence"],
                "level": item["level"],
            }
            for item in ordered
        ],
        "metadata": {
            "description": _converted_text(data, "description", path),
            "mitre": [],
            "status": _converted_text(data, "status", path),
            "confidence": _converted_text(data, "confidence", path),
            "confidence_rationale": _converted_text(
                data, "confidence_rationale", path
            ),
            "default_min_confidence": default_minimum,
        },
    }


def _converted_correlation_rule(
    data: dict[str, Any],
    runtime: dict[str, Any],
    techniques: list[str],
    level: int,
    path: Path,
) -> dict[str, Any]:
    kind = runtime["type"]
    rule: dict[str, Any] = {
        "id": _converted_rule_id(data, path),
        "type": kind,
        "title": _converted_text(data, "title", path),
        "description": _converted_text(data, "description", path),
        "level": level,
        "mitre": techniques,
    }
    if kind == "sequence":
        stages = runtime.get("stages")
        window = runtime.get("within_seconds")
        group_by = runtime.get("group_by")
        if (
            not isinstance(stages, list)
            or len(stages) < 2
            or not all(type(item) is int and item > 0 for item in stages)
            or type(window) is not int
            or not 1 <= window <= 86_400
            or group_by != "hostname"
        ):
            raise SigmaRuleError(f"{path}: invalid sequence runtime definition")
        rule.update({"stages": list(stages), "within_seconds": window, "group_by": group_by})
        return rule
    source_ids = runtime.get("source_rule_ids")
    field = runtime.get("field")
    scope = runtime.get("scope")
    if (
        not isinstance(source_ids, list)
        or not source_ids
        or not all(type(item) is int and item > 0 for item in source_ids)
        or not isinstance(field, str)
        or not field.strip()
        or scope != "hostname"
    ):
        raise SigmaRuleError(f"{path}: invalid first_seen runtime definition")
    rule.update(
        {
            "source_rule_ids": list(source_ids),
            "field": field,
            "scope": scope,
        }
    )
    return rule


@lru_cache(maxsize=1)
def load_converted_rules() -> dict[str, Any]:
    """Load Phase 4 Sigma-backed runtime rules generated from former sources."""
    if not _CONVERTED_RULES_DIR.is_dir():
        raise SigmaRuleError(f"{_CONVERTED_RULES_DIR}: converted rules directory does not exist")
    paths = sorted(_CONVERTED_RULES_DIR.rglob("*.y*ml"))
    if not paths:
        raise SigmaRuleError(f"{_CONVERTED_RULES_DIR}: no converted Sigma YAML rules found")

    matchers: list[dict[str, Any]] = []
    correlations: dict[str, dict[str, Any]] = {}
    correlation_rules: list[dict[str, Any]] = []
    heartbeat: dict[str, Any] | None = None
    threat_intel: dict[str, Any] | None = None
    used_ids: set[int] = set()

    for path in paths:
        data = _read_yaml(path)
        runtime = data.get("runtime")
        if not isinstance(runtime, dict):
            raise SigmaRuleError(f"{path}: converted rule requires a runtime mapping")
        rule_id = _converted_rule_id(data, path)
        if rule_id in used_ids:
            raise SigmaRuleError(f"{path}: duplicate converted rule_id {rule_id}")
        used_ids.add(rule_id)
        level = _converted_level(data, path)
        kind = runtime.get("type")
        if kind == "threat_intel":
            # Indicator matching infers no ATT&CK behavior, so this runtime kind
            # intentionally has no technique mapping.
            mitre = {"id": "", "name": ""}
            techniques = []
        else:
            mitre = _converted_mitre(data, path)
            techniques = _converted_techniques(data, runtime, mitre, path)

        if kind == "matcher":
            matchers.append(compile_sigma_rule(data, path))
        elif kind in {"count_group", "event_transition"}:
            group, config = _converted_correlation_config(
                data, runtime, mitre, level, path
            )
            if group in correlations:
                raise SigmaRuleError(f"{path}: duplicate correlation group {group}")
            correlations[group] = config
        elif kind in {"sequence", "first_seen"}:
            correlation_rules.append(
                _converted_correlation_rule(data, runtime, techniques, level, path)
            )
        elif kind == "threat_intel":
            if threat_intel is not None:
                raise SigmaRuleError(f"{path}: only one threat-intel rule is supported")
            threat_intel = _converted_threat_intel(data, runtime, path)
        elif kind == "heartbeat":
            if heartbeat is not None:
                raise SigmaRuleError(f"{path}: only one heartbeat rule is supported")
            silence_threshold = runtime.get("silence_threshold")
            heartbeat_max_age = runtime.get("heartbeat_max_age")
            evidence_template = runtime.get("evidence_template")
            if not isinstance(silence_threshold, (int, float)) or silence_threshold <= 0:
                raise SigmaRuleError(f"{path}: invalid heartbeat silence_threshold")
            if not isinstance(heartbeat_max_age, (int, float)) or heartbeat_max_age <= 0:
                raise SigmaRuleError(f"{path}: invalid heartbeat_max_age")
            if not isinstance(evidence_template, str) or not evidence_template.strip():
                raise SigmaRuleError(f"{path}: heartbeat evidence_template must be a string")
            heartbeat = {
                "id": rule_id,
                "title": _converted_text(data, "title", path),
                "description": _converted_text(data, "description", path),
                "level": level,
                "mitre": tuple(techniques),
                "silence_threshold": float(silence_threshold),
                "heartbeat_max_age": float(heartbeat_max_age),
                "evidence_template": evidence_template,
            }
        else:
            raise SigmaRuleError(f"{path}: unsupported runtime type {kind!r}")

    curated_ids = {rule["id"] for rule in load_sigma_rules()}
    overlap = sorted(used_ids & curated_ids)
    if overlap:
        raise SigmaRuleError(
            "converted rules duplicate curated rule IDs: "
            + ", ".join(map(str, overlap))
        )
    if heartbeat is None:
        raise SigmaRuleError(f"{_CONVERTED_RULES_DIR}: missing heartbeat rule")
    if threat_intel is None:
        raise SigmaRuleError(f"{_CONVERTED_RULES_DIR}: missing threat-intel rule")
    # Preserve the legacy catalog order so "first matching rule wins" stays stable.
    matchers.sort(key=lambda rule: rule["id"])
    correlation_rules.sort(key=lambda rule: rule["id"])
    correlations = dict(
        sorted(correlations.items(), key=lambda item: item[1]["id"])
    )
    return {
        "matchers": matchers,
        "correlations": correlations,
        "correlation_rules": correlation_rules,
        "heartbeat": heartbeat,
        "threat_intel": threat_intel,
        "rule_ids": sorted(used_ids),
    }
