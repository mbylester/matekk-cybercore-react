import time

from pydantic import BaseModel, Field

class Event(BaseModel):
    """Event model for detection engine."""
    ts: float = Field(default_factory=time.time)
    source: str = Field(pattern="^(log|fim|process)$")
    log: str


class Batch(BaseModel):
    """Batch of events for detection     engine."""
    agent_id: str
    hostname: str
    events: list[Event]