from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

UNIT_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$")

NON_SERVICE_UNIT_SUFFIXES: tuple[str, ...] = (
    ".automount",
    ".device",
    ".mount",
    ".path",
    ".scope",
    ".slice",
    ".socket",
    ".swap",
    ".target",
    ".timer",
)

ServiceAction = Literal["restart", "reload"]

LogLevel = Literal[
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug",
]

LOG_LEVEL_TO_PRIORITY: dict[LogLevel, int] = {
    "emerg": 0,
    "alert": 1,
    "crit": 2,
    "err": 3,
    "warning": 4,
    "notice": 5,
    "info": 6,
    "debug": 7,
}


def validate_unit_name(value: str) -> str:
    """Validate a systemd unit name and block CLI flag injection."""
    cleaned = value.strip()
    if not UNIT_NAME_PATTERN.match(cleaned):
        msg = f"Invalid systemd unit name: {value!r}"
        raise ValueError(msg)
    return cleaned


def canonical_service_unit(value: str) -> str:
    """Validate and normalize a systemd service name to '<name>.service'."""
    cleaned = validate_unit_name(value)
    if cleaned.endswith(NON_SERVICE_UNIT_SUFFIXES):
        msg = f"Only .service units are supported for control actions: {value!r}"
        raise ValueError(msg)
    if cleaned.endswith(".service"):
        return cleaned
    return f"{cleaned}.service"


def normalize_unit_base(name: str) -> str:
    """Strip a trailing .service suffix for consistent watched-unit matching."""
    return name[:-8] if name.endswith(".service") else name


class SystemInventory(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    os_name: str
    os_version: str
    kernel: str
    arch: str
    cpu_model: str
    cpu_cores_physical: int = Field(ge=1)
    cpu_cores_logical: int = Field(ge=1)
    ram_total_bytes: int = Field(ge=0)
    swap_total_bytes: int = Field(ge=0)
    boot_time: datetime
    uptime_seconds: int = Field(ge=0)
    primary_ip: str


class DiskUsage(BaseModel):
    model_config = ConfigDict(frozen=True)

    mountpoint: str
    device: str
    fstype: str
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    usage_percent: float = Field(ge=0.0, le=100.0)
    inodes_total: int = Field(ge=0)
    inodes_used: int = Field(ge=0)
    inode_percent: float = Field(ge=0.0, le=100.0)
    read_only: bool = False


class ProcessInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    pid: int = Field(ge=1)
    name: str
    username: str
    cpu_percent: float = Field(ge=0.0)
    mem_percent: float = Field(ge=0.0, le=100.0)
    status: str


class ResourceSnapshot(BaseModel):
    model_config = ConfigDict(frozen=True)

    recorded_at: datetime
    cpu_percent: float = Field(ge=0.0, le=100.0)
    load_1m: float = Field(ge=0.0)
    load_5m: float = Field(ge=0.0)
    load_15m: float = Field(ge=0.0)
    ram_percent: float = Field(ge=0.0, le=100.0)
    ram_used_bytes: int = Field(ge=0)
    swap_percent: float = Field(ge=0.0, le=100.0)
    disks: list[DiskUsage] = Field(default_factory=list)
    top_processes: list[ProcessInfo] = Field(default_factory=list)
    zombie_count: int = Field(default=0, ge=0)


class ServiceUnit(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    load_state: str
    active_state: str
    sub_state: str
    enabled_state: str
    description: str
    memory_bytes: int | None = Field(default=None, ge=0)
    active_since: datetime | None = None
    watched: bool = False


class ServiceActionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    unit: str
    action: ServiceAction
    success: bool
    detail: str
    executed_at: datetime


class LogEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    unit: str
    pid: int | None = Field(default=None, ge=1)
    priority: int = Field(ge=0, le=7)
    level: LogLevel
    message: str


class LogQuery(BaseModel):
    model_config = ConfigDict(frozen=True)

    unit: str | None = None
    level: LogLevel | None = None
    since_minutes: int = Field(default=60, ge=1, le=10080)
    search: str | None = None
    limit: int = Field(default=100, ge=1, le=500)

    @field_validator("unit")
    @classmethod
    def _validate_unit(cls, value: str | None) -> str | None:
        if value is None or value.strip() == "":
            return None
        return validate_unit_name(value)

    @field_validator("search")
    @classmethod
    def _clean_search(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

