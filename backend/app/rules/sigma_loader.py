"""Compile the documented, deliberately limited Sigma YAML subset."""
import base64
import binascii
import re
from functools import lru_cache
from io import StringIO
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from ..models.detection import Event, FimEvent, NormalizedEvent, ProcessEvent

_NORMALIZED_FIELDS = {
    name.casefold()
    for model in (NormalizedEvent, FimEvent, ProcessEvent)
    for name in model.model_fields
}

_YAML = YAML(typ="safe")
_YAML.default_flow_style = False
_CONVERTED_RULES_DIR = Path(__file__).with_name("sigma_converted")
_SUPPORTED_TOP_LEVEL = {
    "title",
    "id",
    "rule_id",
    "description",
    "status",
    "level",
    "logsource",
    "detection",
    "mitre",
    "required_fields",
    "severity_rationale",
    "benign_explanations",
    "tuning",
    "correlation",
    "tags",
    "references",
    "author",
    "date",
    "modified",
    "falsepositives",
    "confidence",
    "confidence_rationale",
    "rule_version",
    "group",
    "group_regex",
    "license",
    "severity_override",
    "known_evasions",
    "test_events",
    "rollup_children",
    "runtime",
}
_LEVELS = {"informational": 1, "low": 3, "medium": 6, "high": 10, "critical": 13}
_SERVICES = {
    "sysmon": "microsoft-windows-sysmon/operational",
    "security": "security",
    "powershell": "microsoft-windows-powershell/operational",
    "system": "system",
    "auth": "linux-auth",
    "auditd": "linux-auditd",
    "journal": "linux-journal",
    "cron": "linux-cron",
    "syslog": "linux-syslog",
    "process": "linux-process",
    "fim": "linux-fim",
    "webserver": "web_server",
    "dns": "dns",
    "email": "email",
    "firewall": "firewall",
}
_WINDOWS_SERVICES = {"sysmon", "security", "powershell", "system"}
_LINUX_SERVICES = {"auth", "auditd", "journal", "cron", "syslog", "process", "fim"}
_GENERIC_SERVICES = {"webserver", "dns", "email", "firewall"}
_CATEGORIES = {
    "process_creation": "process",
    "process_access": "log",
    "image_load": "log",
    "create_remote_thread": "log",
    "network_connection": "log",
    "authentication": "log",
    "account_management": "log",
    "group_management": "log",
    "ps_script": "log",
    "service_installation": "log",
    "scheduled_task": "log",
    "system_clear": "log",
    "file_event": "fim",
    "registry_event": "log",
    "dns_query": "log",
    "audit": "log",
    "web_access": "log",
    "email": "log",
    "firewall": "firewall",
}
_VALUE_OPERATORS = {"equals", "contains", "startswith", "endswith", "re"}
_CONDITION_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[()]")
_TIMEFRAME = re.compile(r"^([1-9][0-9]*)([smhd])$")


class SigmaRuleError(ValueError):
    """A rule is invalid or uses constructs outside the supported subset."""


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            data = _YAML.load(file)
    except Exception as exc:
        raise SigmaRuleError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise SigmaRuleError(f"{path}: rule must be a YAML mapping")
    return data


@lru_cache(maxsize=1)
def load_field_mapping() -> dict[str, str]:
    path = Path(__file__).with_name("field_mapping.yml")
    pipeline = _read_yaml(path)
    transformations = pipeline.get("transformations")
    if not isinstance(transformations, list):
        raise SigmaRuleError(f"{path}: transformations must be a list")
    mappings = [
        item.get("mapping")
        for item in transformations
        if isinstance(item, dict) and item.get("type") == "field_name_mapping"
    ]
    if len(mappings) != 1 or not isinstance(mappings[0], dict):
        raise SigmaRuleError(
            f"{path}: expected exactly one field_name_mapping transformation"
        )
    mapping = mappings[0]
    if not all(
        isinstance(source, str)
        and source.strip()
        and isinstance(target, str)
        and target.strip()
        for source, target in mapping.items()
    ):
        raise SigmaRuleError(f"{path}: field mappings must contain non-empty strings")
    return {source.casefold(): target for source, target in mapping.items()}


def normalized_field_name(field: str) -> str | None:
    if not isinstance(field, str) or not field.strip():
        return None
    normalized = load_field_mapping().get(field.casefold())
    if normalized is not None:
        return normalized
    return field.casefold() if field.casefold() in _NORMALIZED_FIELDS else None


def _as_string_list(value: Any, path: Path, field: str) -> list[str]:
    if isinstance(value, str) and value.strip():
        return [value]
    if isinstance(value, list) and value and all(
        isinstance(item, str) and item.strip() for item in value
    ):
        return value
    raise SigmaRuleError(f"{path}: {field} must be a non-empty string or string list")


def event_field_value(event: Event, field: str) -> Any:
    event_fields = getattr(event, "fields", {}) or {}
    normalized_name = normalized_field_name(field)
    if normalized_name is None:
        return None
    for candidate in (field, normalized_name):
        if candidate in event_fields:
            return event_fields[candidate]
        for key, value in event_fields.items():
            if isinstance(key, str) and key.casefold() == candidate.casefold():
                return value
    return getattr(event, normalized_name, None)


_COMMAND_NORMALIZE_FIELDS = {
    "commandline",
    "command_line",
    "scriptblocktext",
    "script_block_text",
}
_MAX_COMMAND_DECODE_LEN = 65_536
_ENC_CMD_RE = re.compile(
    r"(?:^|\s)-(?:e|ec|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")


def _command_field_variants(field_name: str, value: Any) -> Any:
    """Return raw plus bounded deobfuscated/decoded command variants without mutating the event."""
    if not isinstance(value, str) or field_name.casefold() not in _COMMAND_NORMALIZE_FIELDS:
        return value
    variants = [value]
    cleaned: str | None = None
    if "^" in value or "`" in value or "  " in value:
        candidate = _WHITESPACE_RE.sub(" ", value.replace("^", "").replace("`", "")).strip()
        if candidate and candidate != value:
            cleaned = candidate
            variants.append(candidate)
    scan_text = cleaned or value
    if len(scan_text) <= _MAX_COMMAND_DECODE_LEN:
        match = _ENC_CMD_RE.search(scan_text)
        if match:
            try:
                raw_bytes = base64.b64decode(match.group(1), validate=True)
                decoded = raw_bytes.decode("utf-16-le").strip("\x00 ").strip()
            except (binascii.Error, UnicodeDecodeError, ValueError):
                decoded = ""
            if decoded and all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
                variants.append(decoded)
    return variants if len(variants) > 1 else value


def _matches_value(actual: Any, expected: Any, operator: str, path: Path) -> bool:
    actual_values = actual if isinstance(actual, list) else [actual]
    expected_values = expected if isinstance(expected, list) else [expected]
    for expected_item in expected_values:
        if isinstance(expected_item, (dict, list)):
            raise SigmaRuleError(
                f"{path}: nested values are not supported for {operator}"
            )
        if operator == "re":
            try:
                pattern = re.compile(str(expected_item), re.IGNORECASE)
            except re.error as exc:
                raise SigmaRuleError(f"{path}: invalid regular expression: {exc}") from exc
        for actual_item in actual_values:
            if actual_item is None:
                continue
            actual_text = str(actual_item)
            expected_text = str(expected_item)
            if operator == "equals":
                matched = actual_text.casefold() == expected_text.casefold()
            elif operator == "contains":
                matched = expected_text.casefold() in actual_text.casefold()
            elif operator == "startswith":
                matched = actual_text.casefold().startswith(expected_text.casefold())
            elif operator == "endswith":
                matched = actual_text.casefold().endswith(expected_text.casefold())
            else:
                matched = bool(pattern.search(actual_text))
            if matched:
                return True
    return False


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


@lru_cache(maxsize=8)
def load_sigma_rules(directory: Path | None = None) -> list[dict[str, Any]]:
    rules_directory = directory or Path(__file__).with_name("sigma")
    if not rules_directory.is_dir():
        raise SigmaRuleError(f"{rules_directory}: Sigma rules directory does not exist")
    compiled = []
    used_ids = set()
    paths = sorted(rules_directory.rglob("*.y*ml"))
    if not paths:
        raise SigmaRuleError(f"{rules_directory}: no Sigma YAML rules found")
    for path in paths:
        validate_with_pysigma(path)
        rule = compile_sigma_rule(_read_yaml(path), path)
        if rule["id"] in used_ids:
            raise SigmaRuleError(f"{path}: duplicate rule_id {rule['id']}")
        used_ids.add(rule["id"])
        compiled.append(rule)
    return compiled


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


@lru_cache(maxsize=8)
def load_all_sigma_rules() -> list[dict[str, Any]]:
    """Return converted matcher rules first, then the curated Sigma catalog."""
    return [*load_converted_rules()["matchers"], *load_sigma_rules()]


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
