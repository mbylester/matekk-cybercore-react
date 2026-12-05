"""Compile and load the documented, deliberately limited Sigma YAML subset."""
import logging
import re
from functools import lru_cache
from io import StringIO
from pathlib import Path
from typing import Any

from ..models.detection import Event
from .field_mapping import _command_field_variants, _matches_value, event_field_value
from .sigma_schema import (
    _CATEGORIES,
    _CONDITION_TOKEN,
    _GENERIC_SERVICES,
    _LEVELS,
    _LINUX_SERVICES,
    _SERVICES,
    _SUPPORTED_TOP_LEVEL,
    _TIMEFRAME,
    _VALUE_OPERATORS,
    _WINDOWS_SERVICES,
    SigmaRuleError,
    _YAML,
    _as_string_list,
    _read_yaml,
)

logger = logging.getLogger(__name__)


def _compile_selector(
    selector: Any, path: Path, selector_name: str
):
    if isinstance(selector, list):
        if not selector or not all(isinstance(item, dict) for item in selector):
            raise SigmaRuleError(
                f"{path}: selector {selector_name} must be a mapping or list of mappings"
            )
        compiled = [
            _compile_selector(item, path, selector_name) for item in selector
        ]
        return lambda event: any(matcher(event) for matcher in compiled)
    if not isinstance(selector, dict) or not selector:
        raise SigmaRuleError(
            f"{path}: selector {selector_name} must be a non-empty mapping"
        )

    field_matchers = []
    for expression, expected in selector.items():
        if not isinstance(expression, str):
            raise SigmaRuleError(
                f"{path}: field names in selector {selector_name} must be strings"
            )
        parts = expression.split("|")
        if len(parts) > 2 or not parts[0]:
            raise SigmaRuleError(f"{path}: unsupported field modifier {expression!r}")
        operator = parts[1] if len(parts) == 2 else "equals"
        if operator not in _VALUE_OPERATORS:
            raise SigmaRuleError(
                f"{path}: unsupported field modifier {operator!r} in {expression!r}"
            )
        if isinstance(expected, (dict, list)) and operator != "equals":
            if not isinstance(expected, list):
                raise SigmaRuleError(
                    f"{path}: {expression} expects a scalar or list of scalar values"
                )
        field_name = parts[0]
        field_matchers.append(
            lambda event, field_name=field_name, expected=expected, operator=operator:
            _matches_value(
                _command_field_variants(field_name, event_field_value(event, field_name)),
                expected,
                operator,
                path,
            )
        )
    return lambda event: all(matcher(event) for matcher in field_matchers)


def _compile_condition(condition: Any, selectors: dict[str, Any], path: Path):
    if not isinstance(condition, str) or not condition.strip():
        raise SigmaRuleError(f"{path}: detection.condition must be a non-empty string")
    tokens = []
    cursor = 0
    for match in _CONDITION_TOKEN.finditer(condition):
        if condition[cursor:match.start()].strip():
            raise SigmaRuleError(
                f"{path}: unsupported condition syntax near "
                f"{condition[cursor:match.start()]!r}"
            )
        token = match.group(0)
        tokens.append(token.lower() if token.lower() in {"and", "or", "not"} else token)
        cursor = match.end()
    if condition[cursor:].strip():
        raise SigmaRuleError(
            f"{path}: unsupported condition syntax near {condition[cursor:]!r}"
        )

    index = 0

    def parse_primary():
        nonlocal index
        if index >= len(tokens):
            raise SigmaRuleError(f"{path}: incomplete condition")
        token = tokens[index]
        if token == "not":
            index += 1
            child = parse_primary()
            return lambda event: not child(event)
        if token == "(":
            index += 1
            child = parse_or()
            if index >= len(tokens) or tokens[index] != ")":
                raise SigmaRuleError(f"{path}: unclosed condition parenthesis")
            index += 1
            return child
        if token in {"and", "or", ")"}:
            raise SigmaRuleError(f"{path}: unexpected condition token {token!r}")
        index += 1
        if token not in selectors:
            raise SigmaRuleError(
                f"{path}: condition references unknown selector {token!r}"
            )
        return selectors[token]

    def parse_and():
        nonlocal index
        left = parse_primary()
        while index < len(tokens) and tokens[index] == "and":
            index += 1
            right = parse_primary()
            previous = left
            left = lambda event, previous=previous, right=right: (
                previous(event) and right(event)
            )
        return left

    def parse_or():
        nonlocal index
        left = parse_and()
        while index < len(tokens) and tokens[index] == "or":
            index += 1
            right = parse_and()
            previous = left
            left = lambda event, previous=previous, right=right: (
                previous(event) or right(event)
            )
        return left

    matcher = parse_or()
    if index != len(tokens):
        raise SigmaRuleError(f"{path}: unexpected condition token {tokens[index]!r}")
    return matcher


def _timeframe_seconds(value: Any, path: Path) -> int:
    if not isinstance(value, str):
        raise SigmaRuleError(f"{path}: correlation.timeframe must be a duration string")
    match = _TIMEFRAME.fullmatch(value)
    if not match:
        raise SigmaRuleError(
            f"{path}: timeframe must use a positive integer followed by s, m, h, or d"
        )
    amount = int(match.group(1))
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]


def compile_sigma_rule(data: dict[str, Any], path: Path) -> dict[str, Any]:
    unsupported = set(data) - _SUPPORTED_TOP_LEVEL
    if unsupported:
        names = ", ".join(sorted(unsupported))
        raise SigmaRuleError(f"{path}: unsupported top-level field(s): {names}")

    required = (
        "title",
        "rule_id",
        "description",
        "level",
        "logsource",
        "detection",
        "required_fields",
        "severity_rationale",
        "benign_explanations",
        "tuning",
    )
    missing = [key for key in required if key not in data]
    if missing:
        raise SigmaRuleError(f"{path}: missing required field(s): {', '.join(missing)}")
    if not isinstance(data["rule_id"], int) or data["rule_id"] < 1:
        raise SigmaRuleError(f"{path}: rule_id must be a positive integer")
    if data.get("status", "experimental") not in {
        "experimental", "testing", "stable", "deprecated", "test"
    }:
        raise SigmaRuleError(f"{path}: status must be experimental/testing/stable/deprecated")
    confidence = data.get("confidence", "medium")
    if confidence not in {"low", "medium", "high"}:
        raise SigmaRuleError(f"{path}: confidence must be low, medium, or high")
    level = data["level"]
    if isinstance(level, str):
        try:
            level = _LEVELS[level.casefold()]
        except KeyError as exc:
            raise SigmaRuleError(f"{path}: unsupported severity level {level!r}") from exc
    level = data.get("severity_override", level)
    if not isinstance(level, int) or not 0 <= level <= 15:
        raise SigmaRuleError(f"{path}: level must be a Sigma level or integer 0..15")

    logsource = data["logsource"]
    if not isinstance(logsource, dict) or set(logsource) - {
        "product",
        "service",
        "category",
    }:
        raise SigmaRuleError(f"{path}: logsource supports product, service, category")
    product = logsource.get("product")
    if product not in {"windows", "linux", "generic"}:
        raise SigmaRuleError(f"{path}: logsource.product must be windows, linux, or generic")
    service = logsource.get("service")
    category = logsource.get("category")
    services = [service] if isinstance(service, str) else service
    allowed_services = (
        _WINDOWS_SERVICES if product == "windows"
        else _LINUX_SERVICES if product == "linux"
        else _GENERIC_SERVICES
    )
    if (
        not isinstance(services, list)
        or not services
        or not all(item in allowed_services for item in services)
        or category not in _CATEGORIES
    ):
        raise SigmaRuleError(
            f"{path}: unsupported or missing Windows logsource service/category"
        )

    detection = data["detection"]
    if (
        not isinstance(detection, dict)
        or "condition" not in detection
        or not all(isinstance(key, str) for key in detection)
    ):
        raise SigmaRuleError(f"{path}: detection must be a mapping of selectors and condition")
    selector_data = {key: value for key, value in detection.items() if key != "condition"}
    if not selector_data:
        raise SigmaRuleError(f"{path}: detection requires at least one selector")
    selectors = {
        name: _compile_selector(value, path, name)
        for name, value in selector_data.items()
    }
    condition_matcher = _compile_condition(
        detection.get("condition"), selectors, path
    )
    required_fields = _as_string_list(data["required_fields"], path, "required_fields")
    mitre = data.get("mitre")
    if mitre is not None and (
        not isinstance(mitre, dict)
        or not isinstance(mitre.get("id"), str)
        or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", mitre["id"])
        or not isinstance(mitre.get("name"), str)
    ):
        raise SigmaRuleError(f"{path}: mitre requires an ATT&CK id and name")
    for key in ("severity_rationale", "benign_explanations", "tuning"):
        _as_string_list(data[key], path, key)
    confidence_rationale = _as_string_list(
        data.get(
            "confidence_rationale",
            ["Confidence reflects behavior specificity and available event context."],
        ),
        path,
        "confidence_rationale",
    )
    known_evasions = _as_string_list(
        data.get("known_evasions", ["Not documented"]), path, "known_evasions"
    )
    test_events = data.get("test_events")
    if test_events is not None and (
        not isinstance(test_events, dict)
        or set(test_events) != {"positive", "negative"}
        or not all(isinstance(value, str) and value.strip() for value in test_events.values())
    ):
        raise SigmaRuleError(
            f"{path}: test_events must reference positive and negative fixture IDs"
        )
    rollup_children = data.get("rollup_children", [])
    if not isinstance(rollup_children, list) or not all(
        isinstance(rule_id, int) and not isinstance(rule_id, bool) and rule_id > 0
        for rule_id in rollup_children
    ):
        raise SigmaRuleError(f"{path}: rollup_children must be a positive integer list")
    for key in ("references", "falsepositives", "tags"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise SigmaRuleError(f"{path}: {key} must be a string list")
    if not isinstance(data.get("author", "MATEKK CyberCore"), str) or not data.get("author", "MATEKK CyberCore").strip():
        raise SigmaRuleError(f"{path}: author must be a non-empty string")
    if not isinstance(data.get("rule_version", "1"), str) or not data.get("rule_version", "1").strip():
        raise SigmaRuleError(f"{path}: rule_version must be a non-empty string")

    channels = {_SERVICES[item] for item in services}
    source = _CATEGORIES[category]
    platform = product

    def matcher(event: Event) -> bool:
        if event.platform != platform or event.source != source:
            return False
        if platform == "windows" and (event.channel or "").casefold() not in channels:
            return False
        if platform == "generic" and (getattr(event, "source_type", "") or "").casefold() not in channels:
            return False
        return condition_matcher(event)

    aggregation = None
    if "correlation" in data:
        correlation = data["correlation"]
        if (
            not isinstance(correlation, dict)
            or set(correlation) not in (
                {"field", "count", "timeframe"},
                {"field", "count", "timeframe", "distinct_field"},
            )
        ):
            raise SigmaRuleError(
                f"{path}: correlation supports field, count, timeframe, and optional distinct_field"
            )
        field = correlation["field"]
        count = correlation["count"]
        if not isinstance(field, str) or not field:
            raise SigmaRuleError(f"{path}: correlation.field must be a field name")
        if not isinstance(count, int) or count < 2:
            raise SigmaRuleError(f"{path}: correlation.count must be an integer >= 2")
        aggregation = {
            "field": field,
            "count": count,
            "window": _timeframe_seconds(correlation["timeframe"], path),
        }
        if "distinct_field" in correlation:
            distinct_field = correlation["distinct_field"]
            if not isinstance(distinct_field, str) or not distinct_field:
                raise SigmaRuleError(f"{path}: correlation.distinct_field must be a field name")
            aggregation["distinct_field"] = distinct_field

    return {
        "id": data["rule_id"],
        "tags": data.get("tags", []),
        "level": level,
        "source": source,
        "platform": platform,
        "desc": data["title"],
        "matcher": matcher,
        "evidence_builder": lambda event: _evidence(
            event, data["title"], mitre["id"] if mitre else None,
            required_fields, data.get("author", "MATEKK CyberCore"),
        ),
        "metadata": {
            "sigma_id": data.get("id"),
            "title": data["title"],
            "status": data.get("status", "experimental"),
            "confidence": confidence,
            "confidence_rationale": confidence_rationale,
            "author": data.get("author", "MATEKK CyberCore"),
            "version": data.get("rule_version", "1"),
            "license": data.get("license"),
            "references": data.get("references", []),
            "logsource": logsource,
            "mitre": mitre,
            "required_fields": required_fields,
            "severity_rationale": _as_string_list(
                data["severity_rationale"], path, "severity_rationale"
            ),
            "benign_explanations": _as_string_list(
                data["benign_explanations"], path, "benign_explanations"
            ),
            "tuning": _as_string_list(data["tuning"], path, "tuning"),
            "known_evasions": known_evasions,
            "test_events": test_events,
            "rollup_children": rollup_children,
        },
        "aggregation": aggregation,
        "group": data.get("group"),
        "group_regex": re.compile(data["group_regex"], re.IGNORECASE) if data.get("group_regex") else None,
    }


def _evidence(
    event: Event, title: str, mitre_id: str | None, required_fields: list[str], author: str
) -> str:
    matched = []
    seen = set()
    evidence_fields = required_fields + [
        "Image",
        "ParentImage",
        "CommandLine",
        "ParentCommandLine",
        "ProcessId",
        "ParentProcessId",
        "ProcessGuid",
        "ParentProcessGuid",
        "User",
        "SubjectUserName",
        "TargetUserName",
        "IpAddress",
        "SourceNetworkAddress",
        "SourceIp",
        "DestinationIp",
        "UserAgent",
        "AlertSignature",
        "AlertCategory",
        "URL",
        "URLPath",
        "GrantedAccess",
        "TargetImage",
        "CallTrace",
        "ScriptBlockId",
    ]
    for name in evidence_fields:
        normalized_name = name.casefold()
        if normalized_name in seen:
            continue
        value = event_field_value(event, name)
        if value is None:
            continue
        seen.add(normalized_name)
        label = "TargetGroupSID" if normalized_name == "targetsid" else name
        matched.append(f"{label}={value}")
    return (
        f"Rule={title}; Author={author}; MITRE={mitre_id or 'unmapped'}; EventID={event.event_id or ''}; "
        f"Event ID {event.event_id or ''}; "
        f"Channel={event.channel or ''}; MatchedFields={'; '.join(matched)}; "
        f"Message={event.log}"
    )


def _select_sigma_rule_candidates(
    rules_directory: Path,
) -> list[tuple[Path, dict[str, Any]]]:
    paths = sorted(rules_directory.rglob("*.y*ml"))
    if not paths:
        raise SigmaRuleError(f"{rules_directory}: no Sigma YAML rules found")

    candidates = []
    for path in paths:
        data = _read_yaml(path)
        candidates.append((path, data))

    def candidate_rank(candidate: tuple[Path, dict[str, Any]]) -> tuple[Any, ...]:
        candidate_path, candidate_data = candidate
        relative_parts = candidate_path.relative_to(rules_directory).parts
        rule_id = candidate_data.get("rule_id")
        return (
            "phase3" in relative_parts,
            candidate_path.parent == rules_directory,
            -(rule_id if isinstance(rule_id, int) and not isinstance(rule_id, bool) else 0),
            str(candidate_path),
        )

    by_sigma_id: dict[str, tuple[Path, dict[str, Any]]] = {}
    conflicting_copies = 0
    for path, data in candidates:
        sigma_id = data.get("id")
        if not isinstance(sigma_id, str):
            continue
        previous = by_sigma_id.get(sigma_id)
        if previous is None:
            by_sigma_id[sigma_id] = (path, data)
            continue

        _, previous_data = previous
        if (
            previous_data.get("detection") != data.get("detection")
            or previous_data.get("logsource") != data.get("logsource")
        ):
            conflicting_copies += 1

        if candidate_rank((path, data)) < candidate_rank(previous):
            by_sigma_id[sigma_id] = (path, data)

    selected_paths = {path for path, _ in by_sigma_id.values()}
    selected_paths.update(
        path for path, data in candidates if not isinstance(data.get("id"), str)
    )
    skipped_copies = len(candidates) - len(selected_paths)
    if skipped_copies:
        logger.info(
            "Skipped %d mirrored Sigma rule file(s) with matching UUIDs",
            skipped_copies,
        )
    if conflicting_copies:
        logger.warning(
            "Selected canonical files for %d duplicate Sigma rule copy/copies "
            "with different detection sources",
            conflicting_copies,
        )

    return [candidate for candidate in candidates if candidate[0] in selected_paths]


@lru_cache(maxsize=8)
def load_sigma_rules(directory: Path | None = None) -> list[dict[str, Any]]:
    rules_directory = directory or Path(__file__).with_name("sigma")
    if not rules_directory.is_dir():
        raise SigmaRuleError(f"{rules_directory}: Sigma rules directory does not exist")
    compiled = []
    used_ids = set()
    for path, data in _select_sigma_rule_candidates(rules_directory):
        validate_with_pysigma(path)
        rule = compile_sigma_rule(data, path)
        if rule["id"] in used_ids:
            raise SigmaRuleError(f"{path}: duplicate rule_id {rule['id']}")
        used_ids.add(rule["id"])
        compiled.append(rule)
    return compiled


def validate_with_pysigma(path: Path) -> None:
    """Validate the standard Sigma portion using pySigma when installed.

    Project-specific operational metadata is intentionally excluded before
    parsing. The local compiler below remains the supported runtime evaluator.
    """
    try:
        from sigma.rule import SigmaRule
    except ImportError as exc:
        raise SigmaRuleError("pySigma is required for rule validation; install backend requirements") from exc
    data = _read_yaml(path)
    standard_keys = {
        "title", "id", "status", "level", "logsource", "detection",
        "tags", "references", "author", "date", "modified", "fields",
        "falsepositives",
    }
    standard = {key: value for key, value in data.items() if key in standard_keys}
    if standard.get("status") == "testing":
        standard["status"] = "test"  # Sigma's canonical status spelling.
    service = standard.get("logsource", {}).get("service")
    if isinstance(service, list):
        # The runtime schema permits alternative channels; validate the shared
        # portable detection against each declared service independently.
        for candidate in service:
            variant = dict(standard)
            variant["logsource"] = {**standard["logsource"], "service": candidate}
            _parse_standard_sigma(variant, path)
        return
    _parse_standard_sigma(standard, path)


def _parse_standard_sigma(standard: dict[str, Any], path: Path) -> None:
    try:
        from sigma.rule import SigmaRule
        from sigma.processing.pipeline import ProcessingPipeline
        rendered = StringIO()
        _YAML.dump(standard, rendered)
        parsed_rule = SigmaRule.from_yaml(rendered.getvalue())
        pipeline_text = Path(__file__).with_name("field_mapping.yml").read_text(encoding="utf-8")
        pipeline = ProcessingPipeline.from_yaml(pipeline_text)
        pipeline.apply(parsed_rule)
    except Exception as exc:
        raise SigmaRuleError(f"{path}: pySigma parse failed: {exc}") from exc
