from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..repositories import database
from .search_fields import SEARCH_FIELD_DEFINITIONS, SEARCH_TIME_RANGES


def _normalize_value(field: str, value: Any) -> Any:
    definition = SEARCH_FIELD_DEFINITIONS[field]
    field_type = definition["type"]
    if field_type == "datetime":
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("timestamp filters must be ISO-8601 values") from exc
        else:
            raise ValueError("timestamp filters must be ISO-8601 values")
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    if field_type in {"number"}:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{field} filters must be numeric")
        if field == "event_id" and (not isinstance(value, int) or value < 0 or value > 2147483647):
            raise ValueError("event_id filters must be a non-negative integer")
        if field == "alert_level" and (not isinstance(value, int) or value < 0 or value > 100):
            raise ValueError("alert_level filters must be an integer from 0 to 100")
        return value
    if not isinstance(value, str):
        raise ValueError(f"{field} filters must be strings")
    normalized = value.strip()
    if not normalized or len(normalized) > 256:
        raise ValueError(f"{field} values must contain 1 to 256 characters")
    if field_type == "ip":
        try:
            return str(ipaddress.ip_address(normalized))
        except ValueError as exc:
            raise ValueError(f"{field} filters must contain a valid IP address") from exc
    return normalized


class SearchFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1, max_length=32)
    operator: str = Field(min_length=1, max_length=32)
    value: Any

    @model_validator(mode="after")
    def validate_filter(self):
        definition = SEARCH_FIELD_DEFINITIONS.get(self.field)
        if definition is None:
            raise ValueError(f"unsupported search field: {self.field}")
        if self.operator not in definition["operators"]:
            raise ValueError(f"unsupported operator for {self.field}: {self.operator}")
        if self.operator == "in":
            if not isinstance(self.value, list) or not 1 <= len(self.value) <= 25:
                raise ValueError("in-list filters require 1 to 25 values")
            self.value = [_normalize_value(self.field, value) for value in self.value]
        else:
            self.value = _normalize_value(self.field, self.value)
        return self


class SearchFilterGroup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    logic: Literal["and", "or"] = "and"
    filters: list[SearchFilter] = Field(min_length=1, max_length=20)


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str | None = Field(default=None, max_length=512)
    query: str = Field(default="", max_length=512)
    filters: list[SearchFilter] = Field(default_factory=list, max_length=20)
    logic: Literal["and", "or"] = "and"
    groups: list[SearchFilterGroup] = Field(default_factory=list, max_length=5)
    time_range: Literal["1h", "6h", "24h", "7d", "30d"] | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    hostname: str | None = Field(default=None, max_length=128)
    agent_id: str | None = Field(default=None, max_length=64)
    source_type: str | None = Field(default=None, max_length=32)
    event_id: str | None = Field(default=None, max_length=64)
    record_type: Literal["all", "events", "alerts"] = "all"
    attack_types: Literal[
        "recon", "lateral_movement", "privilege_escalation", "exfiltration"
    ] | None = None
    limit: int = Field(default=50, ge=1, le=1000)
    offset: int = Field(default=0, ge=0, le=10000)

    @field_validator("start_time", "end_time")
    @classmethod
    def normalize_search_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    @model_validator(mode="after")
    def validate_search(self):
        if self.start_time and self.end_time:
            if self.start_time >= self.end_time:
                raise ValueError("start_time must be earlier than end_time")
            if self.end_time - self.start_time > timedelta(days=90):
                raise ValueError("search window cannot exceed 90 days")
        if len(self.filters) + sum(len(group.filters) for group in self.groups) > 20:
            raise ValueError("a query can contain at most 20 filter rows")
        query = self.text if self.text is not None else self.query
        if (
            self.record_type in {"all", "events"}
            and query.strip()
            and len(query.strip()) < 3
        ):
            raise ValueError("free-text event searches require at least 3 characters")
        return self


def normalize_saved_query(query: str | dict[str, Any] | SearchRequest) -> dict[str, Any]:
    if isinstance(query, str):
        normalized = SearchRequest(text=query.strip())
    elif isinstance(query, SearchRequest):
        normalized = query
    elif isinstance(query, dict):
        normalized = SearchRequest.model_validate(query)
    else:
        raise ValueError("query must be a string or structured query object")
    return normalized.model_dump(mode="json", exclude_none=True)


def resolve_search_window(
    request: SearchRequest,
    *,
    now: datetime | None = None,
    lookback_minutes: int | None = None,
) -> tuple[datetime, datetime]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if lookback_minutes is not None:
        if not 1 <= lookback_minutes <= 90 * 24 * 60:
            raise ValueError("lookback_minutes must be between 1 and 129600")
        return current - timedelta(minutes=lookback_minutes), current
    if request.start_time is not None and request.end_time is not None:
        return request.start_time, request.end_time
    if request.time_range:
        return current - timedelta(minutes=SEARCH_TIME_RANGES[request.time_range]), current
    end_time = request.end_time or current
    start_time = request.start_time or end_time - timedelta(hours=24)
    return start_time, end_time


def execute_search(
    request: SearchRequest,
    *,
    lookback_minutes: int | None = None,
    timeout_seconds: int | None = None,
) -> dict[str, Any]:
    start_time, end_time = resolve_search_window(
        request,
        lookback_minutes=lookback_minutes,
    )
    if start_time >= end_time:
        raise ValueError("start_time must be earlier than end_time")
    if end_time - start_time > timedelta(days=90):
        raise ValueError("search window cannot exceed 90 days")
    return database.search_records(
        query=(request.text if request.text is not None else request.query),
        start_time=start_time,
        end_time=end_time,
        hostname=request.hostname,
        agent_id=request.agent_id,
        source_type=request.source_type,
        event_id=request.event_id,
        record_type=request.record_type,
        attack_types=request.attack_types,
        filters=[item.model_dump(mode="python") for item in request.filters],
        logic=request.logic,
        groups=[
            {
                "logic": group.logic,
                "filters": [item.model_dump(mode="python") for item in group.filters],
            }
            for group in request.groups
        ],
        limit=request.limit,
        offset=request.offset,
        timeout_seconds=timeout_seconds,
    )


def search_field_metadata() -> list[dict[str, Any]]:
    return [
        {"name": name, **definition}
        for name, definition in SEARCH_FIELD_DEFINITIONS.items()
    ]
