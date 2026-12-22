from __future__ import annotations

from collections.abc import Callable, Mapping

from pydantic import BaseModel, ConfigDict, Field

from app.alerts.models import AlertEvent, AlertRule
from app.config import RUNTIME_DB_FIELDS, AppConfig
from app.database.repository import AlertFilter, LinuxOpsRepository


class SettingLockedError(Exception):
    """Raised when attempting to modify a setting pinned by an environment variable."""

    def __init__(self, field_name: str) -> None:
        self.field_name = field_name
        super().__init__(f"Setting '{field_name}' is locked by an environment variable.")


class RuleNotFoundError(Exception):
    """Raised when patching an alert rule key that does not exist."""

    def __init__(self, rule_key: str) -> None:
        self.rule_key = rule_key
        super().__init__(f"Alert rule '{rule_key}' was not found.")


class AlertsResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status_filter: AlertFilter
    count: int
    open_count: int
    alerts: list[AlertEvent]


class AlertRulePatch(BaseModel):
    rule_key: str
    threshold: float | None = Field(default=None, ge=0.0)
    sustained_polls: int | None = Field(default=None, ge=1, le=60)
    enabled: bool | None = None


class SettingsPatch(BaseModel):
    poll_interval_sec: int | None = None
    retention_hours: int | None = None
    watched_services: list[str] | None = None
    alert_rules: list[AlertRulePatch] | None = None


class SettingsView(BaseModel):
    model_config = ConfigDict(frozen=True)

    collector_mode: str
    poll_interval_sec: int
    retention_hours: int
    watched_services: list[str]
    locked_by_env: dict[str, bool]
    alert_rules: list[AlertRule]
    control_enabled: bool
    control_allowlist: list[str]
    webhook_configured: bool
    webhook_format: str
    metrics_enabled: bool
    netwatch_configured: bool


class AlertService:
    """Manages alert queries, alert rule updates, and precedence-aware runtime settings."""

    def __init__(
        self,
        repository: LinuxOpsRepository,
        environ: Mapping[str, str],
        get_config: Callable[[], AppConfig],
        set_config: Callable[[AppConfig], None],
    ) -> None:
        self._repo = repository
        self._environ = dict(environ)
        self._get_config = get_config
        self._set_config = set_config

    def list_alerts(self, status: AlertFilter = "all", limit: int = 100) -> AlertsResponse:
        bounded_limit = min(max(limit, 1), 500)
        alerts = self._repo.list_alerts(status=status, limit=bounded_limit)
        open_count = len(self._repo.list_alerts(status="open", limit=500))
        return AlertsResponse(
            status_filter=status,
            count=len(alerts),
            open_count=open_count,
            alerts=alerts,
        )

    def get_settings(self) -> SettingsView:
        cfg = self._get_config()
        locked_map = {field: cfg.is_locked(field) for field in sorted(RUNTIME_DB_FIELDS)}
        return SettingsView(
            collector_mode=cfg.collector_mode,
            poll_interval_sec=cfg.poll_interval_sec,
            retention_hours=cfg.retention_hours,
            watched_services=list(cfg.watched_services),
            locked_by_env=locked_map,
            alert_rules=self._repo.list_alert_rules(),
            control_enabled=cfg.control_enabled,
            control_allowlist=list(cfg.control_allowlist),
            webhook_configured=bool(cfg.webhook_url),
            webhook_format=cfg.webhook_format,
            metrics_enabled=cfg.metrics_enabled,
            netwatch_configured=bool(cfg.netwatch_url),
        )

    def update_settings(self, patch: SettingsPatch) -> SettingsView:
        cfg = self._get_config()
        pending_db: dict[str, str] = {}

        if patch.poll_interval_sec is not None:
            if cfg.is_locked("poll_interval_sec"):
                raise SettingLockedError("poll_interval_sec")
            pending_db["poll_interval_sec"] = str(patch.poll_interval_sec)

        if patch.retention_hours is not None:
            if cfg.is_locked("retention_hours"):
                raise SettingLockedError("retention_hours")
            pending_db["retention_hours"] = str(patch.retention_hours)

        if patch.watched_services is not None:
            if cfg.is_locked("watched_services"):
                raise SettingLockedError("watched_services")
            pending_db["watched_services"] = ",".join(patch.watched_services)

        if pending_db:
            merged_db = {**self._repo.get_settings(), **pending_db}
            validated_cfg = AppConfig.from_env(environ=self._environ, db_overrides=merged_db)
        else:
            validated_cfg = cfg

        if patch.alert_rules:
            known_keys = {rule.rule_key for rule in self._repo.list_alert_rules()}
            for rule_patch in patch.alert_rules:
                if rule_patch.rule_key not in known_keys:
                    raise RuleNotFoundError(rule_patch.rule_key)

        for key, value in pending_db.items():
            self._repo.set_setting(key, value)
        if pending_db:
            self._set_config(validated_cfg)

        if patch.alert_rules:
            for rule_patch in patch.alert_rules:
                self._repo.update_alert_rule(
                    rule_patch.rule_key,
                    threshold=rule_patch.threshold,
                    sustained_polls=rule_patch.sustained_polls,
                    enabled=rule_patch.enabled,
                )

        return self.get_settings()

