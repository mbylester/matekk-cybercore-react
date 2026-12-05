"""Helpers for reading source types and native includes in collector profiles."""
from __future__ import annotations

from copy import deepcopy
import os
from pathlib import Path
import re
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

_LUA_SOURCE_TYPE = re.compile(
    r"""record\.source_type\s*=\s*["']([^"']+)["']"""
)


def _merge_config(target: dict[str, Any], source: dict[str, Any], path: Path) -> None:
    for key, value in source.items():
        if key not in target:
            target[key] = deepcopy(value)
        elif isinstance(target[key], dict) and isinstance(value, dict):
            _merge_config(target[key], value, path)
        elif isinstance(target[key], list) and isinstance(value, list):
            target[key].extend(deepcopy(value))
        elif target[key] != value:
            raise ValueError(f"{path}: conflicting configuration value for {key}")


def load_collector_config(path: Path, _stack: tuple[Path, ...] = ()) -> dict[str, Any]:
    """Load a Fluent Bit YAML profile and merge its native includes."""
    resolved = path.resolve()
    if resolved in _stack:
        raise ValueError(f"{resolved}: circular Fluent Bit include")
    try:
        with resolved.open(encoding="utf-8") as file:
            data = YAML(typ="safe").load(file)
    except (OSError, YAMLError) as exc:
        raise RuntimeError(f"Unable to load collector configuration {resolved}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{resolved} must contain a YAML mapping")
    includes = data.pop("includes", [])
    if not isinstance(includes, list) or not all(
        isinstance(item, str) and item.strip() for item in includes
    ):
        raise ValueError(f"{resolved}: includes must be a list of filenames")
    for include in includes:
        include_path = Path(include)
        if not include_path.is_absolute():
            include_path = resolved.parent / include_path
        _merge_config(data, load_collector_config(include_path, (*_stack, resolved)), resolved)
    return data


def _repo_root(config_path: Path) -> Path:
    override = os.environ.get("MATEKK_ROOT")
    if override:
        return Path(override)
    return config_path.resolve().parent.parent


def lua_source_types(script: str, config_path: Path) -> set[str]:
    """Return literal ``record.source_type`` values assigned by a Lua script.

    Fluent Bit profiles may set source types dynamically in Lua instead of a
    ``record_modifier``. This static read keeps the rule validator and coverage
    inventory aligned with that configuration without executing the script.
    """
    resolved = script.replace("${MATEKK_ROOT}", str(_repo_root(config_path)))
    path = Path(resolved.replace("\\", "/"))
    if not path.is_absolute():
        path = config_path.parent / path
    if not path.is_file():
        return set()
    text = path.read_text(encoding="utf-8", errors="replace")
    return {value.casefold() for value in _LUA_SOURCE_TYPE.findall(text)}
