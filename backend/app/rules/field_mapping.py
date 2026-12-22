"""Normalized event fields, command variants, and Sigma value matching."""
import base64
import binascii
import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..models.detection import Event, FimEvent, NormalizedEvent, ProcessEvent
from .sigma_schema import SigmaRuleError, _read_yaml

_NORMALIZED_FIELDS = {
    name.casefold()
    for model in (NormalizedEvent, FimEvent, ProcessEvent)
    for name in model.model_fields
}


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
        pattern = None
        network = None
        if operator == "re":
            try:
                pattern = re.compile(str(expected_item), re.IGNORECASE)
            except re.error as exc:
                raise SigmaRuleError(f"{path}: invalid regular expression: {exc}") from exc
        elif operator == "cidr":
            try:
                network = ipaddress.ip_network(str(expected_item), strict=False)
            except ValueError as exc:
                raise SigmaRuleError(f"{path}: invalid CIDR value {expected_item!r}: {exc}") from exc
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
            elif operator == "cidr":
                try:
                    matched = ipaddress.ip_address(actual_text.strip()) in network
                except ValueError:
                    matched = False
            else:
                matched = bool(pattern.search(actual_text))
            if matched:
                return True
    return False
