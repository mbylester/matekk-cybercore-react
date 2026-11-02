"""SOAR connector plugins with explicit action and credential declarations."""
from .registry import get_connector, list_connectors

__all__ = ["get_connector", "list_connectors"]
