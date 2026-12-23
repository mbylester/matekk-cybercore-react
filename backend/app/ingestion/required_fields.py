"""Find events that lack the fields their detection rules read.

Custom senders choose their own field names and message text, so a small mistake
means a rule never fires and nothing says why. An incomplete event is still
saved and analysed; it is flagged, counted, and named in the ingest response.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Iterable

from ..models.detection import Event
from ..rules.sigma_loader import event_field_value, load_sigma_rules
from ..services.metrics import record_incomplete_events

# Rule field names every event of a source type needs.
REQUIRED_FIELDS = {
    "web_server": ("SourceIp", "URL", "HTTPStatus"),
    "dns": ("SourceIp", "DNSQuery"),
    "firewall": ("SourceIp", "DestinationIp", "Direction", "FirewallActionClass"),
}
# The project's own collector writes these in a fixed format.
_COLLECTOR_PARSERS = {"windows_firewall_w3c", "windows_eventlog"}
_MARKER = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_KEY = re.compile(r"([A-Za-z][\w.-]*)=")


def _contains_values(selection: Any) -> list[str]:
    if not isinstance(selection, dict) or set(selection) != {"log|contains"}:
        return []
    values = selection["log|contains"]
    return [str(value) for value in (values if isinstance(values, list) else [values])]


@lru_cache(maxsize=1)
def _marker_details() -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Map each firewall text marker to the keys and texts its rules look for.

    These rules match a marker, such as ``NDR_FLOOD``, together with a detail,
    such as ``flood_type=direct_syn_udp``.
    """
    details: dict[str, tuple[set[str], set[str]]] = {}
    for rule in load_sigma_rules():
        if rule["metadata"]["logsource"]["service"] != "firewall":
            continue
        selections = [_contains_values(item) for item in rule["detection"].values()]
        markers = [
            values[0] for values in selections
            if len(values) == 1 and _MARKER.fullmatch(values[0])
        ]
        if len(markers) != 1:
            continue
        keys, texts = details.setdefault(markers[0], (set(), set()))
        for value in (value for values in selections for value in values):
            if value == markers[0]:
                continue
            found = _KEY.findall(value)
            keys.update(found)
            if not found:
                texts.add(value.casefold())
    return {
        marker: (frozenset(keys), frozenset(texts))
        for marker, (keys, texts) in details.items()
        if keys
    }


def _missing_marker_detail(log: str) -> list[str] | None:
    """Return the missing detail of a marker event, or None without a marker."""
    marker = next(
        (word for word in _MARKER.findall(log) if word in _marker_details()), None
    )
    if marker is None:
        return None
    keys, texts = _marker_details()[marker]
    lowered = log.casefold()
    if keys.intersection(_KEY.findall(log)) or any(text in lowered for text in texts):
        return []
    return [" or ".join(sorted(keys))]


def missing_fields(event: Event) -> list[str]:
    """Return the fields this event needs for its rules but does not have."""
    required = REQUIRED_FIELDS.get(event.source_type or "")
    if required is None or event.parser_name in _COLLECTOR_PARSERS:
        return []
    if event.source_type == "firewall":
        detail = _missing_marker_detail(event.log)
        if detail is not None:
            return detail
    return [name for name in required if event_field_value(event, name) in (None, "")]


def flag_incomplete_events(events: Iterable[Event]) -> dict[str, Any]:
    """Flag incomplete events and return what the sender should be told."""
    count = 0
    by_source: dict[str, set[str]] = {}
    for event in events:
        event.missing_fields = missing_fields(event) or None
        if event.missing_fields:
            count += 1
            by_source.setdefault(str(event.source_type), set()).update(event.missing_fields)
            record_incomplete_events(str(event.source_type))
    if not count:
        return {}
    return {
        "incomplete": count,
        "missing_fields": {source: sorted(names) for source, names in sorted(by_source.items())},
    }
