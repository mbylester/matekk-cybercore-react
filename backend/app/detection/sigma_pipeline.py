"""Sigma rule loading and compilation helpers.

This module provides a thin integration point for pySigma. It keeps the
backend usable when pySigma is not installed by falling back to a small
YAML-based parser for the subset of Sigma rules this project supports.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    import sigma  # type: ignore
    PYSIGMA_AVAILABLE = True
except Exception:  # noqa: BLE001
    sigma = None  # type: ignore
    PYSIGMA_AVAILABLE = False

# Field mapping from Sigma's common field names to this project's normalized schema.
SIGMA_FIELD_MAP = {
    "CommandLine": "command_line",
    "Image": "process_name",
    "ParentImage": "parent_process_name",
    "TargetFilename": "file_path",
    "IpAddress": "src_ip",
    "DestinationIp": "dst_ip",
    "DestinationPort": "dst_port",
    "User": "user",
    "ScriptBlockText": "script_block_text",
}


def load_sigma_rule(path: str | Path) -> dict[str, Any]:
    """Load a Sigma rule YAML file into a dictionary."""
    import yaml

    with Path(path).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def compile_to_python(rule: dict[str, Any]) -> str:
    """Compile a minimal Sigma rule into a Python predicate string."""
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    lines = ["def match(event):", "    # Auto-generated from Sigma rule", "    result = True"]
    for name, criteria in selections.items():
        if isinstance(criteria, dict):
            for field, value in criteria.items():
                mapped = SIGMA_FIELD_MAP.get(field, field.lower())
                lines.append(f"    if event.get({mapped!r}) != {value!r}: result = False")
    lines.append("    return result")
    return "\n".join(lines)


def validate_rule(rule: dict[str, Any]) -> list[str]:
    errors = []
    if "title" not in rule:
        errors.append("missing title")
    if "detection" not in rule:
        errors.append("missing detection")
    if not PYSIGMA_AVAILABLE:
        errors.append("pySigma not installed; using fallback parser")
    return errors
