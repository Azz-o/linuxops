from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

AuditSource = Literal["api", "cli"]
AuditOutcome = Literal["success", "denied", "failed"]


class MetricSampleRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    recorded_at: datetime
    cpu_percent: float
    load_1m: float
    load_5m: float
    load_15m: float
    ram_percent: float
    swap_percent: float
    zombie_count: int


class DiskSampleRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    recorded_at: datetime
    mountpoint: str
    usage_percent: float
    inode_percent: float
    read_only: bool


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: int | None = None
    recorded_at: datetime
    source: AuditSource
    client_ip: str
    unit: str
    action: str
    outcome: AuditOutcome
    detail: str

