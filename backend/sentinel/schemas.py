from typing import Any, Literal

from pydantic import BaseModel, Field

IngestFormat = Literal["syslog", "nginx", "windows", "wazuh", "generic"]


class IngestBatch(BaseModel):
    format: IngestFormat
    host: str = Field(default="", max_length=128)
    lines: list[str] = Field(default_factory=list, max_length=5000)
    records: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)


class IngestResult(BaseModel):
    events: int
    alerts: int
    skipped: int = 0


class IncidentUpdate(BaseModel):
    status: str | None = None
    assignee: str | None = Field(default=None, max_length=128)
    resolution: str = Field(default="", max_length=4000)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
