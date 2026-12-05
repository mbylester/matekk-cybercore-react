"""Compatibility facade for Sigma schema, compilation, and converted rules."""
from functools import lru_cache
from typing import Any

from .converted_rules import load_converted_rules
from .field_mapping import (
    event_field_value,
    load_field_mapping,
    normalized_field_name,
)
from .sigma_compiler import (
    compile_sigma_rule,
    load_sigma_rules,
    validate_with_pysigma,
)
from .sigma_schema import SigmaRuleError, _read_yaml

__all__ = [
    "SigmaRuleError",
    "_read_yaml",
    "compile_sigma_rule",
    "event_field_value",
    "load_all_sigma_rules",
    "load_converted_rules",
    "load_field_mapping",
    "load_sigma_rules",
    "normalized_field_name",
    "validate_with_pysigma",
]


@lru_cache(maxsize=8)
def load_all_sigma_rules() -> list[dict[str, Any]]:
    """Return converted matcher rules first, then the curated Sigma catalog."""
    return [*load_converted_rules()["matchers"], *load_sigma_rules()]
