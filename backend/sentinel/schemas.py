from typing import Any, Literal

from pydantic import BaseModel, Field

IngestFormat = Literal["syslog", "nginx", "windows", "wazuh", "generic"]


class IngestBatch(BaseModel):
    format: IngestFormat
    host: str = Field(default="", max_length=128)
    lines: list[str] = Field(default_factory=list, max_length=5000)
    records: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)
    # Mesmo valor em cada reenvio do lote: a API grava uma vez só.
    batch_id: str = Field(default="", max_length=64)
    # Fuso do servidor de origem, para o syslog que não informa o seu.
    utc_offset_min: int = Field(default=0, ge=-840, le=840)


class IngestResult(BaseModel):
    events: int
    alerts: int
    skipped: int = 0
    duplicate: bool = False


class IncidentUpdate(BaseModel):
    status: str | None = None
    assignee: str | None = Field(default=None, max_length=128)
    resolution: str = Field(default="", max_length=4000)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
