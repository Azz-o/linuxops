from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AlertSeverity = Literal["warning", "critical"]
AlertStatus = Literal["OPEN", "RESOLVED"]
AlertMetric = Literal[
    "cpu_percent",
    "ram_percent",
    "disk_percent",
    "inode_percent",
    "disk_readonly",
    "service_failed",
    "zombie_count",
]


class AlertRule(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_key: str
    metric: AlertMetric
    threshold: float = Field(ge=0.0)
    sustained_polls: int = Field(default=3, ge=1, le=60)
    severity: AlertSeverity = "warning"
    enabled: bool = True


class AlertEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: int | None = None
    rule_key: str
    metric: AlertMetric
    target: str
    severity: AlertSeverity
    status: AlertStatus
    threshold: float
    observed_value: float
    consecutive_hits: int = Field(ge=1)
    opened_at: datetime
    resolved_at: datetime | None = None
    message: str


class EvaluationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    opened: list[AlertEvent] = Field(default_factory=list)
    resolved: list[AlertEvent] = Field(default_factory=list)
    active_count: int = Field(default=0, ge=0)


DEFAULT_ALERT_RULES: tuple[AlertRule, ...] = (
    AlertRule(
        rule_key="cpu_high",
        metric="cpu_percent",
        threshold=85.0,
        sustained_polls=3,
        severity="warning",
    ),
    AlertRule(
        rule_key="ram_high",
        metric="ram_percent",
        threshold=85.0,
        sustained_polls=3,
        severity="warning",
    ),
    AlertRule(
        rule_key="disk_high",
        metric="disk_percent",
        threshold=85.0,
        sustained_polls=3,
        severity="warning",
    ),
    AlertRule(
        rule_key="inode_high",
        metric="inode_percent",
        threshold=85.0,
        sustained_polls=3,
        severity="warning",
    ),
    AlertRule(
        rule_key="disk_readonly",
        metric="disk_readonly",
        threshold=1.0,
        sustained_polls=1,
        severity="critical",
    ),
    AlertRule(
        rule_key="service_failed",
        metric="service_failed",
        threshold=1.0,
        sustained_polls=1,
        severity="critical",
    ),
    AlertRule(
        rule_key="zombies_present",
        metric="zombie_count",
        threshold=1.0,
        sustained_polls=3,
        severity="warning",
    ),
)

