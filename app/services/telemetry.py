from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.collectors.base import SystemCollector
from app.collectors.models import ResourceSnapshot, SystemInventory
from app.database.models import DiskSampleRecord, MetricSampleRecord
from app.database.repository import LinuxOpsRepository

HistoryWindow = Literal["1h", "6h", "24h", "72h"]

WINDOW_TO_HOURS: dict[HistoryWindow, int] = {
    "1h": 1,
    "6h": 6,
    "24h": 24,
    "72h": 72,
}


class HistoryResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    window: HistoryWindow
    samples: list[MetricSampleRecord]
    disks: list[DiskSampleRecord]


class TelemetryService:
    """Read-only system inventory, live snapshots, and SQLite metric history."""

    def __init__(self, collector: SystemCollector, repository: LinuxOpsRepository) -> None:
        self._collector = collector
        self._repo = repository

    def get_inventory(self) -> SystemInventory:
        return self._collector.get_inventory()

    def get_current_snapshot(self, top_n: int = 5) -> ResourceSnapshot:
        bounded_top_n = min(max(top_n, 1), 50)
        return self._collector.get_resource_snapshot(top_n=bounded_top_n)

    def get_history(
        self,
        window: HistoryWindow = "1h",
        mountpoint: str | None = None,
    ) -> HistoryResponse:
        hours = WINDOW_TO_HOURS[window]
        return HistoryResponse(
            window=window,
            samples=self._repo.get_metric_history(window_hours=hours),
            disks=self._repo.get_disk_history(window_hours=hours, mountpoint=mountpoint),
        )

