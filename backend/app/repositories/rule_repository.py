"""Cached runtime access to persisted per-environment rule state."""
from __future__ import annotations

import os
import time
from typing import Any

from ..core.config import DETECTION_ENVIRONMENT, DETECTION_ENVIRONMENTS
from ..rules.rule_lifecycle import default_enabled, rule_status
from . import database
from ..rules.sigma_loader import event_field_value

_CACHE_SECONDS = 5.0
_cache: dict[str, tuple[float, dict[str, dict[str, Any]]]] = {}


def normalize_environment(environment: str | None = None) -> str:
    value = (
        os.getenv("DETECTION_ENVIRONMENT", DETECTION_ENVIRONMENT)
        if environment is None
        else environment
    )
    if not isinstance(value, str):
        raise ValueError("environment must be dev, test, or prod")
    normalized = value.strip().casefold()
    if normalized not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    return normalized


def current_environment() -> str:
    return normalize_environment()


def get_states(environment: str | None = None) -> dict[str, dict[str, Any]]:
    selected = normalize_environment(environment)
    now = time.monotonic()
    cached = _cache.get(selected)
    if cached and now - cached[0] < _CACHE_SECONDS:
        return cached[1]
    states = database.get_detection_rule_states(selected)
    _cache[selected] = (now, states)
    return states


def is_enabled(rule_id: int, environment: str | None = None) -> bool:
    selected = normalize_environment(environment)
    state = get_states(selected).get(str(int(rule_id)))
    if state and isinstance(state.get("enabled"), bool):
        return state["enabled"]
    return default_enabled(rule_id, selected)


def lifecycle_state(rule_id: int, environment: str | None = None) -> dict[str, Any]:
    selected = normalize_environment(environment)
    state = get_states(selected).get(str(int(rule_id)), {})
    overridden = isinstance(state.get("enabled"), bool)
    return {
        "status": rule_status(rule_id),
        "default_enabled": default_enabled(rule_id, selected),
        "overridden": overridden,
        "enabled": is_enabled(rule_id, selected),
    }


def tuning_for(rule_id: int, environment: str | None = None) -> dict[str, Any]:
    state = get_states(environment).get(str(int(rule_id)), {})
    tuning = state.get("tuning", {})
    return tuning if isinstance(tuning, dict) else {}


def is_allowlisted(rule_id: int, event: Any, environment: str | None = None) -> bool:
    allowlist = tuning_for(rule_id, environment).get("allowlist", {})
    entries = allowlist if isinstance(allowlist, list) else [allowlist]
    for entry in entries:
        if not isinstance(entry, dict) or not entry:
            continue
        matches = True
        for field, values in entry.items():
            if not isinstance(values, list):
                values = [values]
            actual = event_field_value(event, str(field))
            if actual is None or str(actual).casefold() not in {
                str(value).casefold() for value in values
            }:
                matches = False
                break
        if matches:
            return True
    return False


def set_state(
    rule_id: int,
    environment: str,
    enabled: bool,
    tuning: dict[str, Any],
    reason: str,
    actor: dict[str, Any],
):
    environment = normalize_environment(environment)
    saved = database.set_detection_rule_state(
        rule_id, environment, enabled, tuning, reason, actor
    )
    _cache.pop(environment, None)
    return saved
