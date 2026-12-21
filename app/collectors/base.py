from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, Protocol, runtime_checkable

from app.collectors.models import (
    LogEntry,
    LogQuery,
    ResourceSnapshot,
    ServiceAction,
    ServiceActionResult,
    ServiceUnit,
    SystemInventory,
)

ServiceFilter = Literal["all", "failed", "watched"]


@runtime_checkable
class SystemCollector(Protocol):
    """Host telemetry and allowlisted service-control contract."""

    def get_inventory(self) -> SystemInventory: ...

    def get_resource_snapshot(self, top_n: int = 5) -> ResourceSnapshot: ...

    def list_services(
        self,
        watched_services: Sequence[str] = (),
        state: ServiceFilter = "all",
    ) -> list[ServiceUnit]: ...

    def query_logs(self, query: LogQuery) -> list[LogEntry]: ...

    def execute_service_action(
        self,
        unit: str,
        action: ServiceAction,
    ) -> ServiceActionResult: ...

