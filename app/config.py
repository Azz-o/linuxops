from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.collectors.models import canonical_service_unit, validate_unit_name

CollectorMode = Literal["linux", "simulated"]
WebhookFormat = Literal["generic", "discord", "telegram"]

DEFAULT_WATCHED_SERVICES: tuple[str, ...] = ("ssh", "cron", "systemd-journald")

ENV_VAR_MAP: dict[str, str] = {
    "collector_mode": "LINUXOPS_COLLECTOR_MODE",
    "db_path": "LINUXOPS_DB_PATH",
    "host": "LINUXOPS_HOST",
    "port": "LINUXOPS_PORT",
    "poll_interval_sec": "LINUXOPS_POLL_INTERVAL_SEC",
    "retention_hours": "LINUXOPS_RETENTION_HOURS",
    "watched_services": "LINUXOPS_WATCHED_SERVICES",
    "api_token": "LINUXOPS_API_TOKEN",
    "control_allowlist": "LINUXOPS_CONTROL_ALLOWLIST",
    "webhook_url": "LINUXOPS_WEBHOOK_URL",
    "webhook_format": "LINUXOPS_WEBHOOK_FORMAT",
    "webhook_timeout_sec": "LINUXOPS_WEBHOOK_TIMEOUT_SEC",
    "telegram_chat_id": "LINUXOPS_TELEGRAM_CHAT_ID",
    "metrics_enabled": "LINUXOPS_METRICS_ENABLED",
    "netwatch_url": "LINUXOPS_NETWATCH_URL",
    "netwatch_timeout_sec": "LINUXOPS_NETWATCH_TIMEOUT_SEC",
}

RUNTIME_DB_FIELDS: frozenset[str] = frozenset(
    {"poll_interval_sec", "retention_hours", "watched_services"}
)


def _split_csv(raw: str | tuple[str, ...] | list[str]) -> list[str]:
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    return [str(part).strip() for part in raw if str(part).strip()]


def _parse_watched_services(raw: str | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    return tuple(validate_unit_name(item) for item in _split_csv(raw))


def _parse_control_allowlist(raw: str | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in _split_csv(raw):
        canonical = canonical_service_unit(item)
        if canonical not in seen:
            seen.add(canonical)
            ordered.append(canonical)
    return tuple(ordered)


class AppConfig(BaseModel):
    """Resolved runtime configuration with ENV > SQLite > Default precedence."""

    model_config = ConfigDict(frozen=True)

    collector_mode: CollectorMode = "linux"
    db_path: Path = Path("./data/linuxops.db")
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    poll_interval_sec: int = Field(default=15, ge=5, le=3600)
    retention_hours: int = Field(default=72, ge=1, le=720)
    watched_services: tuple[str, ...] = DEFAULT_WATCHED_SERVICES

    # Env-only security, notification, and interop settings (never mutable via SQLite/API)
    api_token: str | None = Field(default=None, repr=False)
    control_allowlist: tuple[str, ...] = ()
    webhook_url: str | None = Field(default=None, repr=False)
    webhook_format: WebhookFormat = "generic"
    webhook_timeout_sec: float = Field(default=5.0, ge=1.0, le=30.0)
    telegram_chat_id: str | None = None
    metrics_enabled: bool = True
    netwatch_url: str | None = Field(default=None, repr=False)
    netwatch_timeout_sec: float = Field(default=3.0, ge=1.0, le=15.0)

    env_locked_fields: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("watched_services", mode="before")
    @classmethod
    def _validate_watched_services(
        cls, value: str | tuple[str, ...] | list[str]
    ) -> tuple[str, ...]:
        return _parse_watched_services(value)

    @field_validator("control_allowlist", mode="before")
    @classmethod
    def _validate_control_allowlist(
        cls, value: str | tuple[str, ...] | list[str]
    ) -> tuple[str, ...]:
        return _parse_control_allowlist(value)

    @field_validator("webhook_url", "netwatch_url")
    @classmethod
    def _validate_http_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        if not cleaned:
            return None
        if not cleaned.startswith(("http://", "https://")):
            msg = "Configured URL must start with http:// or https://"
            raise ValueError(msg)
        return cleaned

    @property
    def control_enabled(self) -> bool:
        """Fail closed: API control requires both a token and an allowlist."""
        return bool(self.api_token and self.control_allowlist)

    def is_locked(self, field_name: str) -> bool:
        return field_name in self.env_locked_fields

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        db_overrides: Mapping[str, Any] | None = None,
    ) -> AppConfig:
        env = os.environ if environ is None else environ
        db = db_overrides or {}

        resolved: dict[str, Any] = {}
        locked: set[str] = set()

        for field_name, env_var in ENV_VAR_MAP.items():
            raw_env = env.get(env_var)
            if raw_env is not None and raw_env.strip() != "":
                resolved[field_name] = raw_env.strip()
                locked.add(field_name)
            elif field_name in RUNTIME_DB_FIELDS and field_name in db:
                resolved[field_name] = db[field_name]

        resolved["env_locked_fields"] = frozenset(locked)
        return cls(**resolved)

