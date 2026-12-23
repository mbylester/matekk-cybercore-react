import time
from datetime import datetime, timezone
from typing import Annotated, Any, Literal, Union

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

class NormalizedEvent(BaseModel):
    """Common normalized event fields shared by every input type."""

    model_config = ConfigDict(extra="allow")

    event_time: float = Field(
        default_factory=time.time,
        validation_alias=AliasChoices("event_time", "ts", "timestamp", "time"),
        allow_inf_nan=False,
    )
    log: str = Field(validation_alias=AliasChoices("log", "message"))
    level: str = ""
    source_type: Literal[
        "log", "fim", "process", "syslog", "firewall", "web_server", "dns", "email",
        "network_inventory", "suricata", "suricata_alert", "suricata_flow", "zeek",
        "yara", "aws_cloudtrail", "m365_audit",
    ] | None = None
    hostname: str | None = None
    host_ip: str | None = None
    event_id: str | int | None = None
    channel: str | None = None
    platform: str | None = None
    provider: str | None = None
    user_sid: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)
    synthetic: bool = False
    user: str | None = None
    target_user_name: str | None = None
    logon_type: str | None = None
    ip_address: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    action: str | None = None
    alert_eligible: bool = True
    firewall_action_class: Literal["allowed", "blocked", "unknown"] | None = None
    parser_name: str = "unspecified"
    parser_version: str = "1.1.0"
    raw_event: dict[str, Any] | None = None
    # Set by the ingest API, never by the sender.
    missing_fields: list[str] | None = None

    @property
    def ts(self) -> float:
        """Compatibility accessor for the detection engine and stored alerts."""
        return self.event_time

    @field_validator("event_time", mode="before")
    @classmethod
    def parse_timestamp(cls, value: Any) -> Any:
        if isinstance(value, str):
            try:
                return float(value)
            except ValueError:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.timestamp()
        return value

    @field_validator("event_id", mode="before")
    @classmethod
    def parse_numeric_event_id(cls, value: Any) -> Any:
        if isinstance(value, str) and value.isdigit():
            return int(value)
        return value

    @model_validator(mode="after")
    def default_source_type(self):
        source = getattr(self, "source", None)
        if self.source_type is None and source is not None:
            self.source_type = source
        return self


# Backward-compatible name for callers that used the former base model.
DetectionEvent = NormalizedEvent


class LogEvent(NormalizedEvent):
    source: Literal["log"]


class FimEvent(NormalizedEvent):
    source: Literal["fim"]
    file_path: str | None = None
    change_type: str | None = None

    @model_validator(mode="before")
    @classmethod
    def build_log_message(cls, values: Any) -> Any:
        if isinstance(values, dict):
            values = dict(values)
            if not values.get("log") and not values.get("message"):
                change_type = values.get("change_type")
                file_path = values.get("file_path")
                if change_type and file_path:
                    values["log"] = f"{change_type}: {file_path}"
        return values


class ProcessEvent(NormalizedEvent):
    source: Literal["process"]
    process_name: str | None = None
    command_line: str | None = None
    pid: int | None = None

    @model_validator(mode="before")
    @classmethod
    def build_log_message(cls, values: Any) -> Any:
        if isinstance(values, dict):
            values = dict(values)
            if not values.get("log") and not values.get("message"):
                values["log"] = (
                    values.get("command_line")
                    or values.get("command")
                    or values.get("process_name", "")
                )
        return values


Event = Annotated[Union[LogEvent, FimEvent, ProcessEvent], Field(discriminator="source")]


class Batch(BaseModel):
    """A bounded batch of normalized detection events."""

    agent_id: str
    hostname: str
    events: list[Event] = Field(max_length=500)
