from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class Connector(ABC):
    name: str
    title: str
    credential_fields: tuple[str, ...] = ()
    allowed_config_fields: tuple[str, ...] = ()
    actions: dict[str, dict[str, Any]] = {}

    @abstractmethod
    async def test_connection(self, config: dict[str, Any], credentials: dict[str, str]) -> dict[str, Any]:
        """Check service connectivity without exposing credentials or response bodies."""

    @abstractmethod
    async def execute(self, action: str, params: dict[str, Any], config: dict[str, Any],
                      credentials: dict[str, str]) -> dict[str, Any]:
        """Execute a declared action and return a credential-free result."""

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "title": self.title,
                "credential_fields": list(self.credential_fields),
                "config_fields": list(self.allowed_config_fields), "actions": self.actions}

    def validate_action(self, action: str, params: dict[str, Any]) -> None:
        spec = self.actions.get(action)
        if spec is None:
            raise ValueError("unsupported connector action")
        for name, field in spec.get("parameters", {}).items():
            if field.get("required") and params.get(name) in (None, ""):
                raise ValueError(f"parameter '{name}' is required")
            value = params.get(name)
            if value is not None and field.get("type") == "string" and not isinstance(value, str):
                raise ValueError(f"parameter '{name}' must be a string")

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        if set(config) - set(self.allowed_config_fields):
            raise ValueError("connector config contains unsupported fields")
        if any(not isinstance(value, str) for value in config.values()):
            raise ValueError("connector config values must be strings")
        return config
