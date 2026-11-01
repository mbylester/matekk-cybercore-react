"""Cached runtime access to persisted per-environment rule state."""
from __future__ import annotations

import os
import time
from typing import Any

from . import database
from ..rules.sigma_loader import event_field_value

_CACHE_SECONDS = 5.0
_cache: dict[str, tuple[float, dict[str, dict[str, Any]]]] = {}


def current_environment() -> str:
    value = os.getenv("DETECTION_ENVIRONMENT", "default").strip()
    return value[:64] or "default"


def get_states(environment: str | None = None) -> dict[str, dict[str, Any]]:
    selected = environment or current_environment()
    now = time.monotonic()
    cached = _cache.get(selected)
    if cached and now - cached[0] < _CACHE_SECONDS:
        return cached[1]
    try:
        states = database.get_detection_rule_states(selected)
    except Exception:  # noqa: BLE001
        # Keep detections available if persisted tuning state is temporarily
        # unavailable; defaults are enabled. The API reports write failures.
        states = {}
    _cache[selected] = (now, states)
    return states


def is_enabled(rule_id: int, environment: str | None = None) -> bool:
    state = get_states(environment).get(str(int(rule_id)))
    return bool(state.get("enabled", True)) if state else True


def tuning_for(rule_id: int, environment: str | None = None) -> dict[str, Any]:
    state = get_states(environment).get(str(int(rule_id)), {})
    tuning = state.get("tuning", {})
    return tuning if isinstance(tuning, dict) else {}


def is_allowlisted(rule_id: int, event: Any, environment: str | None = None) -> bool:
    allowlist = tuning_for(rule_id, environment).get("allowlist", {})
    if not isinstance(allowlist, dict):
        return False
    for field, values in allowlist.items():
        if not isinstance(values, list):
            continue
        actual = event_field_value(event, str(field))
        if actual is not None and str(actual).casefold() in {
            str(value).casefold() for value in values
        }:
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
    saved = database.set_detection_rule_state(
        rule_id, environment, enabled, tuning, reason, actor
    )
    _cache.pop(environment, None)
    return saved
