from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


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

