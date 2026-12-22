from __future__ import annotations

import os
from collections.abc import Mapping

import httpx

from app.alerts.engine import AlertEngine
from app.alerts.webhooks import WebhookNotifier
from app.collectors import create_collector
from app.collectors.base import SystemCollector
from app.config import AppConfig
from app.database.repository import LinuxOpsRepository
from app.scheduler import TelemetryScheduler
from app.services.alerts import AlertService
from app.services.control import ControlService
from app.services.diagnostics import DiagnosticsService
from app.services.inspector import ServiceInspector
from app.services.interop import PiNocInteropService
from app.services.logs import LogAnalyzerService
from app.services.prometheus import PrometheusService
from app.services.telemetry import TelemetryService


class LinuxOpsRuntime:
    """Holds initialized services, repository, collector, notifier, and live config state."""

    def __init__(
        self,
        environ: Mapping[str, str] | None = None,
        collector: SystemCollector | None = None,
        notifier: WebhookNotifier | None = None,
        netwatch_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._environ: dict[str, str] = dict(os.environ if environ is None else environ)
        bootstrap_cfg = AppConfig.from_env(environ=self._environ)

        self.repository = LinuxOpsRepository(bootstrap_cfg.db_path)
        self.repository.initialize()

        db_overrides = self.repository.get_settings()
        self._config = AppConfig.from_env(environ=self._environ, db_overrides=db_overrides)

        self.collector: SystemCollector = collector or create_collector(self._config.collector_mode)
        self.alert_engine = AlertEngine(self.repository)
        self.notifier = notifier or WebhookNotifier(self.get_config)

        self.telemetry = TelemetryService(self.collector, self.repository)
        self.inspector = ServiceInspector(self.collector, self.get_config)
        self.logs = LogAnalyzerService(self.collector)
        self.control = ControlService(
            collector=self.collector,
            repository=self.repository,
            get_config=self.get_config,
        )
        self.alerts = AlertService(
            repository=self.repository,
            environ=self._environ,
            get_config=self.get_config,
            set_config=self.set_config,
        )
        self.scheduler = TelemetryScheduler(
            collector=self.collector,
            repository=self.repository,
            alert_engine=self.alert_engine,
            get_config=self.get_config,
            notifier=self.notifier,
        )
        self.prometheus = PrometheusService(
            telemetry=self.telemetry,
            inspector=self.inspector,
            alerts=self.alerts,
            scheduler=self.scheduler,
            get_config=self.get_config,
        )
        self.diagnostics = DiagnosticsService(
            telemetry=self.telemetry,
            inspector=self.inspector,
            logs=self.logs,
            alerts=self.alerts,
            control=self.control,
            scheduler=self.scheduler,
            get_config=self.get_config,
        )
        self.interop = PiNocInteropService(
            telemetry=self.telemetry,
            inspector=self.inspector,
            alerts=self.alerts,
            scheduler=self.scheduler,
            get_config=self.get_config,
            transport=netwatch_transport,
        )

    def get_config(self) -> AppConfig:
        return self._config

    def set_config(self, config: AppConfig) -> None:
        self._config = config

