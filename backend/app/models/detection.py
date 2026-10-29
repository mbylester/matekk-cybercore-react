import time
from datetime import datetime, timezone
from typing import Annotated, Any, Literal, Union

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator


class DetectionEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    ts: float = Field(
        default_factory=time.time,
        validation_alias=AliasChoices("ts", "timestamp", "time"),
    )
    log: str = Field(validation_alias=AliasChoices("log", "message"))
    level: str = ""
    platform: Literal["windows", "linux"] | None = None
    event_id: str | None = None
    channel: str | None = None
    provider: str | None = None
    event_time: datetime | None = None
    ingest_time: datetime | None = None
    fields: dict[str, Any] = Field(default_factory=dict)
    synthetic: bool = False
    logon_type: str | None = None
    ip_address: str | None = None
    target_user_name: str | None = None

    @field_validator("ts", mode="before")
    @classmethod
    def parse_timestamp(cls, value):
        if isinstance(value, str):
            try:
                return float(value)
            except ValueError:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.timestamp()
        return value

    @field_validator("event_time", "ingest_time", mode="before")
    @classmethod
    def parse_utc_datetime(cls, value):
        if value is None:
            return None
        if isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class LogEvent(DetectionEvent):
    source: Literal["log"]


class FimEvent(DetectionEvent):
    source: Literal["fim"]
    file_path: str | None = None
    change_type: str | None = None
    user: str | None = None

    @model_validator(mode="before")
    @classmethod
    def build_log_message(cls, values):
        if isinstance(values, dict) and not values.get("log") and not values.get("message"):
            change_type = values.get("change_type")
            file_path = values.get("file_path")
            if change_type and file_path:
                values["log"] = f"{change_type}: {file_path}"
        return values


class ProcessEvent(DetectionEvent):
    source: Literal["process"]
    process_name: str | None = None
    command_line: str | None = None
    pid: int | None = None
    parent_process_name: str | None = None
    parent_process_id: int | None = None
    parent_command_line: str | None = None
    process_guid: str | None = None
    parent_process_guid: str | None = None
    user: str | None = None
    action: str | None = None

    @model_validator(mode="before")
    @classmethod
    def build_log_message(cls, values):
        if isinstance(values, dict) and not values.get("log") and not values.get("message"):
            values["log"] = values.get("command_line") or values.get("command") or values.get("process_name", "")
        return values


Event = Annotated[Union[LogEvent, FimEvent, ProcessEvent], Field(discriminator="source")]


class Batch(BaseModel):
    """A bounded batch of normalized detection events."""

    agent_id: str
    hostname: str
    events: list[Event] = Field(max_length=500)
