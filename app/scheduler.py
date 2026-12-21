from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict

from app.alerts.engine import AlertEngine
from app.collectors.base import SystemCollector
from app.collectors.models import ResourceSnapshot
from app.config import AppConfig
from app.database.repository import LinuxOpsRepository

logger = logging.getLogger(__name__)


class SchedulerStatus(BaseModel):
    model_config = ConfigDict(frozen=True)

    running: bool
    poll_count: int
    last_poll_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    last_error_at: datetime | None = None
    last_pruned_count: int = 0
    active_alerts: int = 0


class TelemetryScheduler:
    """Periodic host polling, SQLite retention pruning, and alert evaluation."""

    def __init__(
        self,
        collector: SystemCollector,
        repository: LinuxOpsRepository,
        alert_engine: AlertEngine,
        get_config: Callable[[], AppConfig],
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._collector = collector
        self._repo = repository
        self._alerts = alert_engine
        self._get_config = get_config
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

        self._running = False
        self._poll_count = 0
        self._last_poll_at: datetime | None = None
        self._last_success_at: datetime | None = None
        self._last_error: str | None = None
        self._last_error_at: datetime | None = None
        self._last_pruned_count = 0
        self._active_alerts = 0

    def status(self) -> SchedulerStatus:
        return SchedulerStatus(
            running=self._running,
            poll_count=self._poll_count,
            last_poll_at=self._last_poll_at,
            last_success_at=self._last_success_at,
            last_error=self._last_error,
            last_error_at=self._last_error_at,
            last_pruned_count=self._last_pruned_count,
            active_alerts=self._active_alerts,
        )

    def run_once(self) -> ResourceSnapshot | None:
        """Execute a single collection, persistence, pruning, and alert cycle."""
        now = self._now_fn()
        self._poll_count += 1
        self._last_poll_at = now

        try:
            cfg = self._get_config()
            snapshot = self._collector.get_resource_snapshot(top_n=5)
            services = self._collector.list_services(
                watched_services=cfg.watched_services,
                state="watched",
            )
            self._repo.save_snapshot(snapshot)
            pruned = self._repo.prune_old_samples(retention_hours=cfg.retention_hours, now=now)
            eval_result = self._alerts.evaluate(snapshot, services=services)

            self._last_success_at = now
            self._last_error = None
            self._last_pruned_count = pruned
            self._active_alerts = eval_result.active_count
            return snapshot
        except Exception as exc:
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._last_error_at = now
            logger.exception("Telemetry poll cycle failed")
            return None

    async def _loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            await asyncio.to_thread(self.run_once)
            interval = self._get_config().poll_interval_sec
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)

    async def start(self) -> None:
        if self._running:
            return
        self._stop_event = asyncio.Event()
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="linuxops-telemetry-scheduler")

    async def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

