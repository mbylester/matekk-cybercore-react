"""Environment-aware defaults for rule lifecycle status."""
from functools import lru_cache
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

_RULES_DIR = Path(__file__).resolve().parent
_DEFAULTS = {
    "dev": {"experimental": True, "testing": True, "stable": True, "deprecated": False},
    "test": {"experimental": False, "testing": True, "stable": True, "deprecated": False},
    "prod": {"experimental": False, "testing": False, "stable": True, "deprecated": False},
}


@lru_cache(maxsize=1)
def rule_statuses() -> dict[int, str]:
    yaml = YAML(typ="safe")
    statuses: dict[int, str] = {}
    for directory in ("sigma", "sigma_converted"):
        for path in sorted((_RULES_DIR / directory).rglob("*.y*ml")):
            with path.open(encoding="utf-8") as stream:
                data: Any = yaml.load(stream)
            if not isinstance(data, dict):
                raise ValueError(f"{path}: rule must be a YAML mapping")
            rule_id = data.get("rule_id")
            if type(rule_id) is not int or rule_id < 1:
                raise ValueError(f"{path}: rule_id must be a positive integer")
            if rule_id in statuses:
                raise ValueError(f"{path}: duplicate rule_id {rule_id}")
            status = str(data.get("status", "experimental")).casefold()
            statuses[rule_id] = "testing" if status == "test" else status
    return statuses


def rule_status(rule_id: int) -> str:
    return rule_statuses().get(int(rule_id), "unknown")


def default_enabled(rule_id: int, environment: str) -> bool:
    if environment not in _DEFAULTS:
        raise ValueError("environment must be dev, test, or prod")
    return _DEFAULTS[environment].get(rule_status(rule_id), False)
