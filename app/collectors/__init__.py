from app.collectors.base import ServiceFilter, SystemCollector
from app.collectors.linux import LinuxCollector
from app.collectors.models import (
    DiskUsage,
    LogEntry,
    LogLevel,
    LogQuery,
    ProcessInfo,
    ResourceSnapshot,
    ServiceAction,
    ServiceActionResult,
    ServiceUnit,
    SystemInventory,
    canonical_service_unit,
)
from app.collectors.simulated import SimulatedCollector
from app.config import CollectorMode


def create_collector(mode: CollectorMode) -> SystemCollector:
    """Instantiate the configured system collector."""
    if mode == "simulated":
        return SimulatedCollector()
    return LinuxCollector()


__all__ = [
    "DiskUsage",
    "LinuxCollector",
    "LogEntry",
    "LogLevel",
    "LogQuery",
    "ProcessInfo",
    "ResourceSnapshot",
    "ServiceAction",
    "ServiceActionResult",
    "ServiceFilter",
    "ServiceUnit",
    "SimulatedCollector",
    "SystemCollector",
    "SystemInventory",
    "canonical_service_unit",
    "create_collector",
]

