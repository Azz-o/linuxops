from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.collectors.models import validate_unit_name

CollectorMode = Literal["linux", "simulated"]

DEFAULT_WATCHED_SERVICES: tuple[str, ...] = ("ssh", "cron", "systemd-journald")

ENV_VAR_MAP: dict[str, str] = {
    "collector_mode": "LINUXOPS_COLLECTOR_MODE",
    "db_path": "LINUXOPS_DB_PATH",
    "host": "LINUXOPS_HOST",
    "port": "LINUXOPS_PORT",
    "poll_interval_sec": "LINUXOPS_POLL_INTERVAL_SEC",
    "retention_hours": "LINUXOPS_RETENTION_HOURS",
    "watched_services": "LINUXOPS_WATCHED_SERVICES",
}

RUNTIME_DB_FIELDS: frozenset[str] = frozenset(
    {"poll_interval_sec", "retention_hours", "watched_services"}
)


def _parse_watched_services(raw: str | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        items = [str(part).strip() for part in raw if str(part).strip()]
    return tuple(validate_unit_name(item) for item in items)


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
    env_locked_fields: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("watched_services", mode="before")
    @classmethod
    def _validate_watched_services(
        cls, value: str | tuple[str, ...] | list[str]
    ) -> tuple[str, ...]:
        return _parse_watched_services(value)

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

