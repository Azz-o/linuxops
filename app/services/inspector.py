from __future__ import annotations

from collections.abc import Callable

from pydantic import BaseModel, ConfigDict

from app.collectors.base import ServiceFilter, SystemCollector
from app.collectors.models import ServiceUnit
from app.config import AppConfig


class ServiceSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    total: int
    active: int
    failed: int
    watched: int
    watched_failed: int


class ServicesResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    state_filter: ServiceFilter
    summary: ServiceSummary
    units: list[ServiceUnit]


class ServiceInspector:
    """Inspects systemd units and summarizes watched and failed services."""

    def __init__(
        self,
        collector: SystemCollector,
        get_config: Callable[[], AppConfig],
    ) -> None:
        self._collector = collector
        self._get_config = get_config

    def list_services(self, state: ServiceFilter = "all") -> ServicesResponse:
        watched = self._get_config().watched_services
        all_units = self._collector.list_services(watched_services=watched, state="all")

        summary = ServiceSummary(
            total=len(all_units),
            active=sum(1 for u in all_units if u.active_state == "active"),
            failed=sum(1 for u in all_units if u.active_state == "failed"),
            watched=sum(1 for u in all_units if u.watched),
            watched_failed=sum(1 for u in all_units if u.watched and u.active_state == "failed"),
        )

        if state == "failed":
            filtered = [u for u in all_units if u.active_state == "failed"]
        elif state == "watched":
            filtered = [u for u in all_units if u.watched]
        else:
            filtered = all_units

        return ServicesResponse(state_filter=state, summary=summary, units=filtered)

